package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAltchaChallengeSolveVerifyAndReplayGuard(t *testing.T) {
	_, st, _ := testServer(t)
	eng := newAltchaEngine(st, nil)
	ctx := context.Background()

	ch, err := eng.CreateChallenge(ctx, 5_000)
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}
	if ch.Algorithm != "SHA-256" || ch.MaxNumber != 5_000 || ch.Challenge == "" || ch.Signature == "" {
		t.Fatalf("unexpected challenge shape: %+v", ch)
	}

	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		t.Fatalf("SolveAltchaChallenge: %v", err)
	}

	// 1. Valid verification passes once.
	ok, err := eng.Verify(ctx, tok, 5_000)
	if err != nil || !ok {
		t.Fatalf("expected valid altcha token to pass, got ok=%v err=%v", ok, err)
	}

	// 2. Immediate replay of the exact same token MUST be rejected.
	ok, err = eng.Verify(ctx, tok, 5_000)
	if err != nil || ok {
		t.Fatalf("expected replayed altcha token to be rejected, got ok=%v err=%v", ok, err)
	}
}

func TestAltchaRejectsTamperedExpiredAndDowngradedDifficulty(t *testing.T) {
	_, st, _ := testServer(t)
	eng := newAltchaEngine(st, nil)
	ctx := context.Background()

	// 1. Low-difficulty challenge hoarded before adaptive escalation MUST be rejected when higher tier required.
	ch, err := eng.CreateChallenge(ctx, 50_000)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := eng.Verify(ctx, tok, 150_000); err != nil || ok {
		t.Fatalf("expected hoarded low-difficulty token to be rejected when min=150000, got ok=%v err=%v", ok, err)
	}
	// Because it was rejected BEFORE replay consumption, verifying at its own tier still works once.
	if ok, err := eng.Verify(ctx, tok, 50_000); err != nil || !ok {
		t.Fatalf("expected valid token at matching tier 50000 to pass, got ok=%v err=%v", ok, err)
	}

	// 2. Tampered signature MUST be rejected.
	ch2, _ := eng.CreateChallenge(ctx, 5_000)
	tok2, _ := SolveAltchaChallenge(ch2)
	raw, _ := base64.StdEncoding.DecodeString(tok2)
	var p AltchaPayload
	_ = json.Unmarshal(raw, &p)
	p.Signature = "0000" + p.Signature[4:]
	badSigRaw, _ := json.Marshal(p)
	if ok, err := eng.Verify(ctx, base64.StdEncoding.EncodeToString(badSigRaw), 5_000); err != nil || ok {
		t.Fatalf("expected tampered signature rejected, got ok=%v err=%v", ok, err)
	}

	// 3. Expired challenge with valid signature MUST be rejected.
	key, _ := eng.loadOrCreateHMACKey(ctx)
	expSalt := fmt.Sprintf("0123456789abcdef01234567?expires=%d&max=5000", time.Now().Add(-30*time.Second).Unix())
	sum := sha256.Sum256([]byte(expSalt + strconv.Itoa(1234)))
	expCh := hex.EncodeToString(sum[:])
	expPayload, _ := json.Marshal(AltchaPayload{
		Algorithm: "SHA-256",
		Challenge: expCh,
		Number:    1234,
		Salt:      expSalt,
		Signature: eng.signChallenge(key, expCh),
	})
	if ok, err := eng.Verify(ctx, base64.StdEncoding.EncodeToString(expPayload), 5_000); err != nil || ok {
		t.Fatalf("expected expired altcha rejected, got ok=%v err=%v", ok, err)
	}
}

func TestAltchaConcurrentReplayRace(t *testing.T) {
	_, st, _ := testServer(t)
	eng := newAltchaEngine(st, nil)
	ctx := context.Background()

	ch, err := eng.CreateChallenge(ctx, 4_000)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 32
	var passed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, err := eng.Verify(ctx, tok, 4_000); err == nil && ok {
				passed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := passed.Load(); got != 1 {
		t.Fatalf("concurrent replay race: expected strictly 1 pass, got %d", got)
	}
}

func TestLoginAltchaDefaultAdaptiveEscalationAndDisable(t *testing.T) {
	ts, st, _ := testServer(t)
	createAdmin(t, st, "altcha-admin", "StrongAdminPass!2026")
	c := newClient(t, ts.URL)

	// 1. Fresh install defaults to built-in ALTCHA in "always" mode.
	code, pub := c.get("/api/v1/settings/public")
	if code != http.StatusOK {
		t.Fatalf("public settings HTTP %d", code)
	}
	if pub["captcha_provider"] != "altcha" || pub["captcha_mode"] != "always" || pub["captcha_required"] != true {
		t.Fatalf("unexpected default public captcha settings: %+v", pub)
	}

	// 2. Login without ALTCHA token MUST fail BEFORE Argon2id with captcha_required=true.
	code, body := c.postRaw("/api/v1/auth/login", map[string]string{
		"username": "altcha-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusUnauthorized || body["captcha_required"] != true {
		t.Fatalf("expected 401 captcha_required=true without token, got %d %+v", code, body)
	}

	// 3. Challenge difficulty MUST escalate after failed attempt (medium tier 0 = 50_000 -> tier 1 = 150_000).
	code, chBody := c.get("/api/v1/auth/captcha/challenge?username=altcha-admin")
	if code != http.StatusOK {
		t.Fatalf("challenge HTTP %d", code)
	}
	maxNum, _ := chBody["maxnumber"].(float64)
	if int64(maxNum) != 150_000 {
		t.Fatalf("expected escalated maxnumber=150000 after 1 failure, got %v", maxNum)
	}

	// 4. Solving the escalated challenge logs in cleanly and resets throttle back to 50_000.
	code, out := c.post("/api/v1/auth/login", map[string]string{
		"username": "altcha-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusOK {
		t.Fatalf("expected 200 with solved ALTCHA, got %d %+v", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)

	// 5. Switch to adaptive mode (low base difficulty) and verify: attempt 1-2 succeed without captcha;
	// after 2 bad password attempts, attempt 3 requires ALTCHA!
	code, _ = c.post("/api/v1/settings", map[string]string{
		"captcha_provider":   "altcha",
		"captcha_mode":       "adaptive",
		"captcha_difficulty": "low",
	}, true)
	if code != http.StatusOK {
		t.Fatalf("save adaptive settings failed: %d", code)
	}

	c2 := newClient(t, ts.URL)
	// First two wrong passwords (no captcha needed yet in adaptive mode).
	for i := 0; i < 2; i++ {
		code, _ = c2.postRaw("/api/v1/auth/login", map[string]string{
			"username": "altcha-admin",
			"password": "wrong-password",
		}, false)
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, code)
		}
	}
	// Third attempt with CORRECT password but NO captcha MUST now be blocked by adaptive ALTCHA!
	code, body = c2.postRaw("/api/v1/auth/login", map[string]string{
		"username": "altcha-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusUnauthorized || body["captcha_required"] != true {
		t.Fatalf("expected adaptive ALTCHA enforcement after 2 failures, got %d %+v", code, body)
	}
	// Solving adaptive challenge now succeeds!
	code, _ = c2.post("/api/v1/auth/login", map[string]string{
		"username": "altcha-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusOK {
		t.Fatalf("expected 200 after solving adaptive ALTCHA, got %d", code)
	}

	// 6. Explicitly disabling captcha_provider="" disables ALTCHA challenge endpoint (404).
	code, _ = c.post("/api/v1/settings", map[string]string{"captcha_provider": ""}, true)
	if code != http.StatusOK {
		t.Fatalf("disable captcha failed: %d", code)
	}
	code, _ = c.get("/api/v1/auth/captcha/challenge")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 on challenge when disabled, got %d", code)
	}
}
