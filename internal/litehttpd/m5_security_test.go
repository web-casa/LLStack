package litehttpd

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

type mockM5Priv struct {
	htaccess       string
	verifiedBundle map[string]any
	lastOp         string
	lastArgs       map[string]any
	calls          []string
}

func (m *mockM5Priv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	m.lastOp = op
	m.lastArgs = args
	m.calls = append(m.calls, op)
	switch op {
	case "file.op":
		return map[string]any{
			"content_b64": base64.StdEncoding.EncodeToString([]byte(m.htaccess)),
		}, nil
	case "litehttpd.htaccess_update":
		m.htaccess, _ = args["content"].(string)
		return map[string]any{"sha256": "deadbeef"}, nil
	case "litehttpd.verified_bots_check":
		if m.verifiedBundle != nil {
			return m.verifiedBundle, nil
		}
		return map[string]any{"valid": false, "reason": "missing verified-bots.conf"}, nil
	case "litehttpd.policy_sign":
		return map[string]any{
			"site":          args["site"],
			"version":       args["version"],
			"manifest_path": "/etc/litehttpd/manifests/site001.manifest.txt",
		}, nil
	case "litehttpd.policy_unlock":
		return map[string]any{"site": args["site"], "unlocked": true}, nil
	case "litehttpd.firewalld_metrics":
		return map[string]any{"state": "ok", "available": true, "metrics": map[string]any{"active_bans": 2}}, nil
	default:
		return map[string]any{"ok": true}, nil
	}
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestModSecBridgeBlocksDetectionOnly(t *testing.T) {
	st := openTestStore(t)
	mp := &mockM5Priv{htaccess: "# existing\nRewriteEngine On\n"}
	svc := NewServiceWithCaller(st, mp, nil)
	ctx := context.Background()

	// Feature flag is OFF by default.
	if _, _, err := svc.SaveModSecBridge(ctx, "site001", ModSecBridgeConfig{Mode: "off"}, "admin", "127.0.0.1"); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled while flag is off, got %v", err)
	}

	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// DetectionOnly must be strictly blocked.
	for _, bad := range []string{"DetectionOnly", "detectiononly", "detection_only", "detection-only"} {
		if _, _, err := svc.SaveModSecBridge(ctx, "site001", ModSecBridgeConfig{Mode: bad}, "admin", "127.0.0.1"); !errors.Is(err, ErrModSecDetectionOnlyBlocked) {
			t.Errorf("mode %q: expected ErrModSecDetectionOnlyBlocked, got %v", bad, err)
		}
	}

	// Existing .htaccess containing SecRuleEngine DetectionOnly (bare, quoted, or line-continued) must also be blocked.
	for _, tricky := range []string{
		"SecRuleEngine DetectionOnly\n",
		"SecRuleEngine \"DetectionOnly\"\n",
		"SecRuleEngine \\\n  DetectionOnly\n",
	} {
		mp.htaccess = tricky
		if _, _, err := svc.SaveModSecBridge(ctx, "site001", ModSecBridgeConfig{Mode: "on"}, "admin", "127.0.0.1"); !errors.Is(err, ErrModSecDetectionOnlyBlocked) {
			t.Fatalf("expected DetectionOnly variant %q to be blocked, got %v", tricky, err)
		}
	}

	// Valid Off & On apply cleanly without disturbing existing rules.
	mp.htaccess = "RewriteEngine On\n"
	if _, _, err := svc.SaveModSecBridge(ctx, "site001", ModSecBridgeConfig{Mode: "off"}, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("save modsec off: %v", err)
	}
	if !strings.Contains(mp.htaccess, "SecRuleEngine Off") || !strings.Contains(mp.htaccess, "RewriteEngine On") {
		t.Fatalf("unexpected merged .htaccess:\n%s", mp.htaccess)
	}
}

func TestAIPolicyVerifiedBotsFailClosedPreflight(t *testing.T) {
	st := openTestStore(t)
	mp := &mockM5Priv{
		htaccess:       "RewriteEngine On\n",
		verifiedBundle: map[string]any{"valid": false, "reason": "verified-bots.conf missing"},
	}
	svc := NewServiceWithCaller(st, mp, nil)
	ctx := context.Background()
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Enabling AIPolicyVerify when verified-bots.conf is missing MUST fail closed before touching .htaccess.
	cfg := DefaultAIPolicy()
	cfg.Enabled = true
	cfg.VerifyMode = "spoof-deny"
	_, _, err := svc.SaveAIPolicy(ctx, "site001", cfg, "admin", "127.0.0.1")
	if !errors.Is(err, ErrVerifiedBotsPreflight) {
		t.Fatalf("expected ErrVerifiedBotsPreflight, got %v", err)
	}
	if strings.Contains(mp.htaccess, "AIPolicyVerify") {
		t.Fatal(".htaccess must NOT be modified when preflight fails")
	}

	// Once bundle is valid, SaveAIPolicy succeeds and renders top-level directives + cache warning.
	mp.verifiedBundle = map[string]any{"valid": true, "bots_count": 3, "cidrs_count": 12}
	cfg.LicenseURL = "/licenses/rsl.xml"
	cfg.NonceReplay = true
	norm, _, err := svc.SaveAIPolicy(ctx, "site001", cfg, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("save valid AIPolicy: %v", err)
	}
	if !norm.VerifiedBot || norm.CacheImpactWarning() == "" {
		t.Fatalf("expected VerifiedBot=true and non-empty cache warning, got %+v", norm)
	}
	for _, want := range []string{"VerifiedBot On", "VerifiedBotNonceReplay On", "AIPolicy search=allow ai-train=deny ai-input=allow", "AIPolicyLicense /licenses/rsl.xml", "AIPolicyVerify spoof-deny"} {
		if !strings.Contains(mp.htaccess, want) {
			t.Errorf("missing expected directive %q in .htaccess:\n%s", want, mp.htaccess)
		}
	}
}

func TestPolicySignMonotonicAndEmergencyUnlock(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "example.test", LinuxUser: "www-site001", HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
	}); err != nil {
		t.Fatalf("insert site: %v", err)
	}

	mp := &mockM5Priv{}
	svc := NewServiceWithCaller(st, mp, nil)
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	genTrue := true
	rec1, _, err := svc.SignSitePolicy(ctx, "site001", SignSitePolicyRequest{Mode: "verify", GenerateManifest: &genTrue}, "admin", "127.0.0.1")
	if err != nil || rec1.PolicyVersion != 1 {
		t.Fatalf("sign v1: rec=%+v err=%v", rec1, err)
	}
	rec2, _, err := svc.SignSitePolicy(ctx, "site001", SignSitePolicyRequest{Mode: "enforce-root", OnError: "last-known-good"}, "admin", "127.0.0.1")
	if err != nil || rec2.PolicyVersion != 2 {
		t.Fatalf("sign v2 monotonic: rec=%+v err=%v", rec2, err)
	}

	// Emergency unlock must still work even if feature flag is disabled.
	if err := svc.SetAdvancedSecurityEnabled(ctx, false, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UnlockSitePolicy(ctx, "site001", "UNLOCK-POLICY-site001", "admin", "127.0.0.1"); err != nil {
		t.Fatalf("emergency unlock should remain available when flag disabled: %v", err)
	}
	after, err := st.GetSitePolicyIntegrity(ctx, "site001")
	if err != nil || after.Mode != "off" {
		t.Fatalf("expected unlocked mode=off, got %+v err=%v", after, err)
	}
}
