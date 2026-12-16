package priv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateFirewalldTarget(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"203.0.113.42", "203.0.113.42"},
		{"203.0.113.42/24", "203.0.113.0/24"},
		{"2001:db8:1::5", "2001:db8:1::5"},
		{"2001:db8:1::5/48", "2001:db8:1::/48"},
	}
	for _, tc := range good {
		got, err := ValidateFirewalldTarget(tc.in)
		if err != nil {
			t.Fatalf("expected valid target %q, got err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("target %q: got %q, want %q", tc.in, got, tc.want)
		}
	}

	bad := []string{
		"",
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"::",
		"169.254.1.1",
		"fe80::1",
		"224.0.0.1",
		"255.255.255.255",
		"10.0.0.1",               // RFC1918 private
		"10.0.0.0/16",            // RFC1918 CIDR
		"192.168.1.1",            // RFC1918 private
		"100.64.1.1",             // CGNAT
		"fc00::1",                // IPv6 ULA
		"::ffff:10.0.0.0/104",    // IPv4-mapped IPv6 bypass
		"::ffff:203.0.113.0/104", // IPv4-mapped overly broad (/8)
		"203.0.113.0/15",         // too broad IPv4 (< /16)
		"2001:db8::/32",          // too broad IPv6 (< /48)
		"127.0.0.0/8",            // loopback CIDR
		"not-an-ip",              // garbage
		"1.2.3.4;rm -rf /",       // injection
	}
	for _, b := range bad {
		if _, err := ValidateFirewalldTarget(b); err == nil {
			t.Errorf("expected target %q to be rejected", b)
		}
	}
}

func TestValidateFirewalldFlushConfirmation(t *testing.T) {
	// Missing confirmation token for --all must fail closed.
	raw, _ := json.Marshal(map[string]any{"all": true})
	if _, err := validateFirewalldFlush(raw); err == nil {
		t.Fatal("expected flush all without confirm token to be rejected")
	}
	rawBad, _ := json.Marshal(map[string]any{"all": true, "confirm": "WRONG"})
	if _, err := validateFirewalldFlush(rawBad); err == nil {
		t.Fatal("expected flush all with wrong confirm token to be rejected")
	}
	rawOK, _ := json.Marshal(map[string]any{"all": true, "confirm": flushAllConfirmToken})
	if _, err := validateFirewalldFlush(rawOK); err != nil {
		t.Fatalf("expected valid flush all to pass: %v", err)
	}
	rawSrc, _ := json.Marshal(map[string]any{"source": "manual"})
	if _, err := validateFirewalldFlush(rawSrc); err != nil {
		t.Fatalf("expected valid flush by source to pass: %v", err)
	}
	rawBadSrc, _ := json.Marshal(map[string]any{"source": "unknown"})
	if _, err := validateFirewalldFlush(rawBadSrc); err == nil {
		t.Fatal("expected unknown flush source to be rejected")
	}
}

func TestValidatePolicyUnlockAndKeygen(t *testing.T) {
	cfg := testCfg()
	rawMissingConfirm, _ := json.Marshal(map[string]any{"site": "site001", "confirm": "yes"})
	if _, err := validatePolicyUnlock(cfg, rawMissingConfirm); err == nil {
		t.Fatal("expected policy_unlock without exact confirmation token to fail")
	}
	rawGood, _ := json.Marshal(map[string]any{"site": "site001", "confirm": "UNLOCK-POLICY-site001"})
	if _, err := validatePolicyUnlock(cfg, rawGood); err != nil {
		t.Fatalf("expected valid policy_unlock to pass: %v", err)
	}

	rawBadKid, _ := json.Marshal(map[string]any{"kid": "../etc/passwd"})
	if _, err := validatePolicyKeygen(rawBadKid); err == nil {
		t.Fatal("expected traversal kid to fail")
	}
	rawGoodKid, _ := json.Marshal(map[string]any{"kid": "prod-2026-q4", "rotate": true})
	if _, err := validatePolicyKeygen(rawGoodKid); err != nil {
		t.Fatalf("expected valid kid to pass: %v", err)
	}
}

func TestParseVerifiedBotsBundle(t *testing.T) {
	now := int64(1800000000)
	valid := `
# official bundle
bot googlebot category=search ua=Googlebot,GoogleOther
cidr 66.249.64.0/19 bot=googlebot
bot gptbot category=ai-train ua=GPTBot
key k1 bot=gptbot alg=ed25519 pub=AAAA expires=1900000000
key k_old bot=gptbot alg=ed25519 pub=BBBB expires=1700000000
`
	sum, err := ParseVerifiedBotsBundle(valid, now)
	if err != nil {
		t.Fatalf("ParseVerifiedBotsBundle valid: %v", err)
	}
	if sum.BotsCount != 2 || sum.CIDRsCount != 1 || sum.ActiveKeysCount != 1 || sum.ExpiredKeysCount != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	if _, err := ParseVerifiedBotsBundle("cidr not-a-cidr bot=googlebot\n", now); err == nil {
		t.Fatal("expected invalid CIDR to fail")
	}
	if _, err := ParseVerifiedBotsBundle("bogus foo bar\n", now); err == nil {
		t.Fatal("expected unknown directive to fail")
	}
}

func TestVerifiedBotsCheckLinuxGuardrails(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only test")
	}
	tmp := t.TempDir()
	// Ensure tmp dir has no group/other write bits.
	if err := os.Chmod(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.litehttpdEtcDir = tmp

	// 1. Missing file -> valid=false
	res, err := runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("missing check err: %v", err)
	}
	if valid, _ := res["valid"].(bool); valid {
		t.Fatalf("expected missing bundle to be invalid, got %+v", res)
	}

	bundlePath := filepath.Join(tmp, "verified-bots.conf")

	// 2. Empty file -> valid=false
	if err := os.WriteFile(bundlePath, []byte("# comments only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _ = runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if valid, _ := res["valid"].(bool); valid {
		t.Fatalf("expected empty/comment-only bundle to be invalid, got %+v", res)
	}

	// 3. Expired keys only, zero CIDRs -> valid=false (prevents HTTP 500)
	expiredOnly := "bot gptbot category=ai-train ua=GPTBot\nkey old bot=gptbot alg=ed25519 pub=AAAA expires=1000\n"
	if err := os.WriteFile(bundlePath, []byte(expiredOnly), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _ = runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if valid, _ := res["valid"].(bool); valid {
		t.Fatalf("expected expired-only bundle to be invalid, got %+v", res)
	}

	// 4. Group-writable (0664) -> valid=false
	goodBundle := "bot googlebot category=search ua=Googlebot\ncidr 66.249.64.0/19 bot=googlebot\n"
	if err := os.WriteFile(bundlePath, []byte(goodBundle), 0o664); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(bundlePath, 0o664)
	res, _ = runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if valid, _ := res["valid"].(bool); valid {
		t.Fatalf("expected group-writable bundle to be invalid, got %+v", res)
	}
	if reason, _ := res["reason"].(string); !strings.Contains(reason, "insecure write permissions") {
		t.Fatalf("expected insecure write permissions reason, got %q", reason)
	}

	// 5. Symlink -> valid=false
	_ = os.Remove(bundlePath)
	realTarget := filepath.Join(tmp, "real-bots.conf")
	_ = os.WriteFile(realTarget, []byte(goodBundle), 0o644)
	if err := os.Symlink(realTarget, bundlePath); err != nil {
		t.Fatal(err)
	}
	res, _ = runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if valid, _ := res["valid"].(bool); valid {
		t.Fatalf("expected symlink bundle to be invalid, got %+v", res)
	}
	if reason, _ := res["reason"].(string); !strings.Contains(reason, "symlink") {
		t.Fatalf("expected symlink reason, got %q", reason)
	}

	// 6. Valid regular 0644 file -> valid=true
	_ = os.Remove(bundlePath)
	if err := os.WriteFile(bundlePath, []byte(goodBundle), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = runLitehttpdVerifiedBotsCheck(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("valid check err: %v", err)
	}
	if valid, _ := res["valid"].(bool); !valid {
		t.Fatalf("expected valid bundle, got %+v", res)
	}
}

func TestParsePubkeysFileFormats(t *testing.T) {
	// Real litehttpd-policy keygen format: kid=ed25519:<base64>
	raw := "# header\nm5-k1=ed25519:mhvfkkJPoz3ujiKeNrGUlmap/2rNpI1fDq7FqBmG84I=\nm5-k2=ed25519:lGBw0LT6CwGFi1G3C0Qs8bKvpPBt4lCmjQOBbW/YoJc=\n"
	kids := parsePubkeysFile(raw)
	if len(kids) != 2 || kids[0] != "m5-k1" || kids[1] != "m5-k2" {
		t.Fatalf("unexpected parsed kids: %+v", kids)
	}
	if empty := parsePubkeysFile(""); empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
}
