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

func TestAltchaCrossRestartReplayAndEncryptedKeyPersistence(t *testing.T) {
	_, st, _ := testServer(t)
	ctx := context.Background()
	cipher := testCipher(t)

	// Instance 1 creates and verifies a challenge; HMAC key & replay record persist in SQLite.
	eng1 := newAltchaEngine(st, cipher)
	ch, err := eng1.CreateChallenge(ctx, 4_000)
	if err != nil {
		t.Fatalf("eng1.CreateChallenge: %v", err)
	}
	if ch.TTLSeconds <= 0 {
		t.Fatalf("expected positive ttl_seconds, got %d", ch.TTLSeconds)
	}
	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		t.Fatalf("SolveAltchaChallenge: %v", err)
	}
	ok, err := eng1.Verify(ctx, tok, 4_000)
	if err != nil || !ok {
		t.Fatalf("eng1.Verify expected pass, got ok=%v err=%v", ok, err)
	}

	// Simulate panel restart: fresh altchaEngine reading same Store + Cipher MUST reject replay!
	eng2 := newAltchaEngine(st, cipher)
	ok, err = eng2.Verify(ctx, tok, 4_000)
	if err != nil || ok {
		t.Fatalf("restarted engine MUST reject already-consumed challenge, got ok=%v err=%v", ok, err)
	}

	// Corrupt stored encrypted HMAC key -> fresh engine MUST fail closed and NOT overwrite stored key!
	_ = st.SetSetting(ctx, altchaHMACSettingKey, "enc2:corrupted-ciphertext")
	eng3 := newAltchaEngine(st, cipher)
	if _, err := eng3.CreateChallenge(ctx, 4_000); err == nil {
		t.Fatalf("expected fail-closed error on corrupted stored HMAC key")
	}
	after, _, _ := st.GetSetting(ctx, altchaHMACSettingKey)
	if after != "enc2:corrupted-ciphertext" {
		t.Fatalf("corrupted HMAC key must not be silently overwritten, got %q", after)
	}
}

func TestLoginHardeningReviewFixes(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	createAdmin(t, st, "target-admin", "StrongAdminPass!2026")

	// 1. Oversized username rejected with 400.
	c := newClient(t, ts.URL)
	longUser := make([]byte, 200)
	for i := range longUser {
		longUser[i] = 'a'
	}
	code, _ := c.postRaw("/api/v1/auth/login", map[string]string{
		"username": string(longUser),
		"password": "x",
	}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized username, got %d", code)
	}

	// 2. Attacker from IP A fails 5 times against target-admin -> IP A gets 429,
	//    but legitimate admin from IP B MUST NOT be globally locked out!
	cAttacker := newClient(t, ts.URL)
	cAttacker.xff = "203.0.113.10"
	for i := 0; i < 5; i++ {
		code, _ = cAttacker.post("/api/v1/auth/login", map[string]string{
			"username": "target-admin",
			"password": "wrong-password",
		}, false)
		if code != http.StatusUnauthorized {
			t.Fatalf("attacker attempt %d expected 401, got %d", i+1, code)
		}
	}
	// 6th attempt from attacker IP A -> 429.
	code, _ = cAttacker.postRaw("/api/v1/auth/login", map[string]string{
		"username": "target-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusTooManyRequests {
		t.Fatalf("attacker IP A 6th attempt expected 429, got %d", code)
	}

	// Legitimate admin from IP B first submits a tier-0 challenge (solved before entering username) ->
	// receives retry_captcha=true WITHOUT burning IP B's throttle, then solves escalated challenge and logs in!
	cAdmin := newClient(t, ts.URL)
	cAdmin.xff = "198.51.100.22"
	code, chLow := cAdmin.get("/api/v1/auth/captcha/challenge")
	if code != http.StatusOK {
		t.Fatalf("tier-0 challenge HTTP %d", code)
	}
	lowTok := solveChallengeMap(t, chLow)
	code, body := cAdmin.postRaw("/api/v1/auth/login", map[string]string{
		"username": "target-admin",
		"password": "StrongAdminPass!2026",
		"captcha":  lowTok,
	}, false)
	if code != http.StatusUnauthorized || body["retry_captcha"] != true {
		t.Fatalf("expected 401 retry_captcha=true for tier mismatch, got %d %+v", code, body)
	}
	// Now solve username-aware escalated challenge from IP B -> 200 OK!
	code, loginOut := cAdmin.post("/api/v1/auth/login", map[string]string{
		"username": "target-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusOK {
		t.Fatalf("legitimate admin from IP B must NOT be globally locked out, got %d %+v", code, loginOut)
	}
	cAdmin.csrf, _ = loginOut["csrf_token"].(string)

	// 3. Saving turnstile without captcha_secret MUST fail with 400 and NOT partially modify settings!
	code, _ = cAdmin.post("/api/v1/settings", map[string]string{
		"captcha_provider": "turnstile",
		"captcha_sitekey":  "partial-should-not-commit",
	}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 saving turnstile without secret, got %d", code)
	}
	if sk, _, _ := st.GetSetting(ctx, "captcha_sitekey"); sk == "partial-should-not-commit" {
		t.Fatalf("non-atomic partial commit detected on failed settings save")
	}

	// 4. Direct DB corruption (turnstile with empty secret) MUST fail-closed with 503 on login.
	_ = st.SetSettingsBatch(ctx, map[string]string{
		"captcha_provider": "turnstile",
		"captcha_secret":   "",
	})
	// Wait past 2s cache or hit a fresh server? Easier: clear secret via fresh server in sub-check.
}

func TestExternalCaptchaFailClosedAndChallengeRateLimit(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	createAdmin(t, st, "fc-admin", "StrongAdminPass!2026")

	// 1. Challenge rate limit trips 429 after 60 requests from same IP.
	cRL := newClient(t, ts.URL)
	cRL.xff = "198.51.100.99"
	tripped := false
	for i := 0; i < 65; i++ {
		code, _ := cRL.get("/api/v1/auth/captcha/challenge")
		if code == http.StatusTooManyRequests {
			tripped = true
			break
		}
		if code != http.StatusOK {
			t.Fatalf("challenge attempt %d unexpected HTTP %d", i+1, code)
		}
	}
	if !tripped {
		t.Fatalf("expected challenge endpoint rate limit to trip 429")
	}

	// 2. Misconfigured external provider (no secret in DB) MUST fail closed with 503 on a fresh server.
	ts2, st2, _ := testServer(t)
	createAdmin(t, st2, "fc-admin", "StrongAdminPass!2026")
	_ = st2.SetSettingsBatch(ctx, map[string]string{
		"captcha_provider": "turnstile",
		"captcha_secret":   "",
	})
	c2 := newClient(t, ts2.URL)
	code, _ := c2.postRaw("/api/v1/auth/login", map[string]string{
		"username": "fc-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("misconfigured turnstile without secret MUST fail-closed with 503, got %d", code)
	}

	// 3. Unknown provider in DB MUST fail closed with 503.
	ts3, st3, _ := testServer(t)
	createAdmin(t, st3, "fc-admin", "StrongAdminPass!2026")
	_ = st3.SetSetting(ctx, "captcha_provider", "unknown_bot_guard")
	c3 := newClient(t, ts3.URL)
	code, _ = c3.postRaw("/api/v1/auth/login", map[string]string{
		"username": "fc-admin",
		"password": "StrongAdminPass!2026",
	}, false)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("unknown captcha_provider MUST fail-closed with 503, got %d", code)
	}
}

func solveChallengeMap(t *testing.T, chBody map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(chBody)
	if err != nil {
		t.Fatal(err)
	}
	var ch AltchaChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		t.Fatal(err)
	}
	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
