package litehttpd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

type mockV3Priv struct {
	mu           sync.Mutex
	htaccess     string
	capabilities map[string]any
	capErr       error
	calls        []mockV3Call
	writeDelay   time.Duration
}

type mockV3Call struct {
	op   string
	args map[string]any
}

func (m *mockV3Priv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	m.mu.Lock()
	delay := m.writeDelay
	m.mu.Unlock()
	if delay > 0 && (op == "file.op" || op == "litehttpd.htaccess_update") {
		time.Sleep(delay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make(map[string]any, len(args))
	for k, v := range args {
		cp[k] = v
	}
	m.calls = append(m.calls, mockV3Call{op: op, args: cp})
	switch op {
	case "file.op":
		return map[string]any{
			"content_b64": base64.StdEncoding.EncodeToString([]byte(m.htaccess)),
		}, nil
	case "litehttpd.htaccess_update":
		if exp, _ := args["expected_sha256"].(string); exp != "" && exp != "absent" {
			cur := sha256.Sum256([]byte(m.htaccess))
			if hex.EncodeToString(cur[:]) != exp {
				return nil, fmt.Errorf("litehttpd.htaccess_update conflict: hash mismatch")
			}
		}
		m.htaccess, _ = args["content"].(string)
		sum := sha256.Sum256([]byte(m.htaccess))
		return map[string]any{"passed": true, "sha256": hex.EncodeToString(sum[:])}, nil
	case "litehttpd.capabilities":
		if m.capErr != nil {
			return nil, m.capErr
		}
		if m.capabilities != nil {
			return m.capabilities, nil
		}
		return map[string]any{"worker_vault": false, "version": "3.4.1"}, nil
	case "litehttpd.telemetry":
		return map[string]any{"requests_total": 42}, nil
	case "litehttpd.ols_audit":
		return map[string]any{"passed": true, "findings": []any{}}, nil
	case "litehttpd.global_config_get":
		return map[string]any{"sha256": strings.Repeat("b", 64), "config": map[string]any{"esi": false}}, nil
	case "litehttpd.global_config_put":
		return map[string]any{"sha256": strings.Repeat("c", 64), "applied": true}, nil
	case "litehttpd.modsec_native_status":
		return map[string]any{"installed": true, "version": "3.0.18"}, nil
	case "litehttpd.explain":
		return map[string]any{"exit_code": 0, "result": map[string]any{"status": 200}}, nil
	case "litehttpd.firewalld_whitelist":
		return map[string]any{"entries": []string{"203.0.113.10"}}, nil
	case "litehttpd.firewalld_allow":
		return map[string]any{"allowed": true, "target": args["target"]}, nil
	case "litehttpd.firewalld_unallow":
		return map[string]any{"removed": true, "target": args["target"]}, nil
	case "litehttpd.edge_jwt_secret_sync":
		return map[string]any{"synced": true, "path": fmt.Sprintf("/etc/litehttpd/edge-jwt/%s-%s.key", args["site"], args["secret_id"])}, nil
	case "litehttpd.edge_jwt_secret_delete":
		return map[string]any{"deleted": true}, nil
	default:
		return map[string]any{"ok": true}, nil
	}
}

func (m *mockV3Priv) lastCall() mockV3Call {
	return m.calls[len(m.calls)-1]
}

func testEd25519PubKeyB64URL(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(pub)
}

func testHexSHA256(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestBotChallengeWPDynamicPreset(t *testing.T) {
	cfg := DefaultBotChallenge()
	cfg.Enabled = true
	cfg.Preset = "wp-dynamic"

	block, err := RenderBotChallengeBlock(cfg)
	if err != nil {
		t.Fatalf("RenderBotChallengeBlock(wp-dynamic): %v", err)
	}
	if !strings.Contains(block, "BotChallengePreset wp-dynamic\n") {
		t.Fatalf("expected wp-dynamic preset in block:\n%s", block)
	}
	parsed := ParseBotChallengeBlock(block)
	if !parsed.Enabled || parsed.Preset != "wp-dynamic" {
		t.Fatalf("round-trip mismatch for wp-dynamic: %+v", parsed)
	}
	bad := DefaultBotChallenge()
	bad.Preset = "wp-admin"
	if _, err := bad.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "wp-dynamic") {
		t.Fatalf("expected error listing wp-dynamic, got %v", err)
	}
}

func TestExplainRequestAuthHeadersAndBundle(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{}
	svc := NewServiceWithCaller(st, mp, audit.New(st))
	ctx := context.Background()

	// Valid request forwards auth_header, normalized non-sensitive headers, and use_bot_bundle.
	req := ExplainRequest{
		URI:          "/api/v1/items",
		Method:       "POST",
		Host:         "example.test",
		IP:           "198.51.100.5",
		AuthHeader:   "Bearer super-secret-jwt-token",
		Headers:      []string{"X-Client-Version: 2.0", "Accept:  application/json "},
		UseBotBundle: true,
	}
	if _, err := svc.ExplainRequest(ctx, "site001", req); err != nil {
		t.Fatalf("ExplainRequest valid: %v", err)
	}
	last := mp.lastCall()
	if last.op != "litehttpd.explain" {
		t.Fatalf("expected litehttpd.explain, got %s", last.op)
	}
	if last.args["auth_header"] != "Bearer super-secret-jwt-token" {
		t.Fatalf("auth_header not forwarded: %+v", last.args)
	}
	hdrs, ok := last.args["headers"].([]string)
	if !ok || len(hdrs) != 2 || hdrs[0] != "X-Client-Version: 2.0" || hdrs[1] != "Accept: application/json" {
		t.Fatalf("unexpected headers forwarded: %#v", last.args["headers"])
	}
	if last.args["use_bot_bundle"] != true {
		t.Fatalf("expected use_bot_bundle=true, got %#v", last.args["use_bot_bundle"])
	}

	// Ensure auth_header never leaks into audit logs.
	logs, err := st.ListAuditLogs(ctx, 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, lg := range logs {
		raw, _ := json.Marshal(lg)
		if strings.Contains(string(raw), "super-secret-jwt-token") {
			t.Fatalf("auth_header leaked into audit log: %s", string(raw))
		}
	}

	// Reject oversized / control-char auth_header.
	for name, bad := range map[string]ExplainRequest{
		"auth too long":  {AuthHeader: strings.Repeat("a", 2049)},
		"auth newline":   {AuthHeader: "Bearer abc\nX-Inject: 1"},
		"auth cr":        {AuthHeader: "Bearer abc\r"},
		"auth nul":       {AuthHeader: "Bearer abc\x00def"},
		"too many hdrs":  {Headers: make([]string, 17)},
		"missing colon":  {Headers: []string{"X-NoColon"}},
		"space in name":  {Headers: []string{"X-Bad : val"}},
		"invalid token":  {Headers: []string{"X Bad: val"}},
		"hdr newline":    {Headers: []string{"X-Ok: val\n"}},
		"hdr too long":   {Headers: []string{"X-Ok: " + strings.Repeat("v", 2050)}},
		"authorization":  {Headers: []string{"Authorization: Bearer x"}},
		"proxy-auth":     {Headers: []string{"proxy-authorization: Basic x"}},
		"cookie":         {Headers: []string{"Cookie: sid=1"}},
		"set-cookie":     {Headers: []string{"Set-Cookie: sid=1"}},
		"x-api-key":      {Headers: []string{"X-API-Key: lhtk_secret"}},
		"signature":      {Headers: []string{"Signature: sig1=:abc:"}},
		"signature-in":   {Headers: []string{"Signature-Input: sig1=()"}},
		"edgeauth exact": {Headers: []string{"X-LiteHTTPD-EdgeAuth: 1"}},
		"edgeauth pfx":   {Headers: []string{"x-litehttpd-edgeauth-sub: admin"}},
	} {
		if name == "too many hdrs" {
			for i := range bad.Headers {
				bad.Headers[i] = fmt.Sprintf("X-H-%d: ok", i)
			}
		}
		if _, err := svc.ExplainRequest(ctx, "site001", bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: expected ErrInvalidInput, got %v", name, err)
		}
	}
}

func TestEdgeAuthValidationLimitsAndRendering(t *testing.T) {
	pub := testEd25519PubKeyB64URL(t)

	// Maximum 64 API keys & 8 JWT rules allowed.
	cfg := EdgeAuthConfig{
		Enabled:      true,
		APIKeyHeader: "DEFAULT",
		APIKeys:      make([]EdgeAPIKeyEntry, 64),
		JWTRules:     make([]EdgeJWTRule, 8),
	}
	for i := range cfg.APIKeys {
		cfg.APIKeys[i] = EdgeAPIKeyEntry{
			ID:         fmt.Sprintf("k%d", i),
			Label:      fmt.Sprintf("svc-%d", i),
			SHA256:     testHexSHA256(fmt.Sprintf("key-%d", i)),
			RateCount:  100,
			RateWindow: 60,
		}
	}
	for i := range cfg.JWTRules {
		if i%2 == 0 {
			cfg.JWTRules[i] = EdgeJWTRule{
				ID:          fmt.Sprintf("j%d", i),
				Mode:        "eddsa",
				EdDSAPubKey: pub,
				Issuer:      "https://auth.example.test",
				Audience:    "api.example.test",
				Leeway:      30,
				Header:      "X-Edge-JWT",
			}
		} else {
			cfg.JWTRules[i] = EdgeJWTRule{
				ID:            fmt.Sprintf("j%d", i),
				Mode:          "hs256_file",
				HS256SecretID: fmt.Sprintf("sec_%d", i),
			}
		}
	}

	norm, err := cfg.NormalizeAndValidate("site001")
	if err != nil {
		t.Fatalf("expected max valid EdgeAuthConfig to pass: %v", err)
	}
	if norm.APIKeyHeader != "default" {
		t.Fatalf("expected DEFAULT normalized to default, got %q", norm.APIKeyHeader)
	}
	if norm.JWTRules[1].HS256FilePath != "/etc/litehttpd/edge-jwt/site001-sec_1.key" {
		t.Fatalf("unexpected canonical hs256 path: %q", norm.JWTRules[1].HS256FilePath)
	}

	block, err := RenderEdgeAuthBlock("site001", norm)
	if err != nil {
		t.Fatalf("RenderEdgeAuthBlock: %v", err)
	}
	for _, want := range []string{
		edgeAuthBlockStart,
		"EdgeApiKeyHeader default",
		fmt.Sprintf("EdgeApiKey sha256:%s label=svc-0 rate=100/60s", cfg.APIKeys[0].SHA256),
		"EdgeJwtVerify eddsa:pub:" + pub + " iss=https://auth.example.test aud=api.example.test leeway=30 header=X-Edge-JWT",
		"EdgeJwtVerify hs256:file:/etc/litehttpd/edge-jwt/site001-sec_1.key",
		edgeAuthBlockEnd,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("missing %q in rendered block", want)
		}
	}

	// Disabled config renders empty string.
	disabled := norm
	disabled.Enabled = false
	if out, err := RenderEdgeAuthBlock("site001", disabled); err != nil || out != "" {
		t.Fatalf("disabled block want empty, got %q err=%v", out, err)
	}

	// Construct a non-canonical Ed25519 pubkey (low 2 bits of char 42 != 0).
	nonCanon := pub[:42] + "B" // 'B' = 1 -> 1 & 0x03 != 0
	if isValidCanonicalEd25519PubKey(nonCanon) {
		t.Fatalf("expected non-canonical Ed25519 pubkey %q to be rejected", nonCanon)
	}

	// Reject 65 keys, 9 JWT rules, invalid fields, and cross-site/arbitrary hs256 paths.
	overKeys := cfg
	overKeys.APIKeys = append(append([]EdgeAPIKeyEntry{}, cfg.APIKeys...), EdgeAPIKeyEntry{SHA256: testHexSHA256("extra")})
	overJWT := cfg
	overJWT.JWTRules = append(append([]EdgeJWTRule{}, cfg.JWTRules...), EdgeJWTRule{Mode: "eddsa", EdDSAPubKey: pub})

	validSHA := testHexSHA256("ok")
	badCases := map[string]EdgeAuthConfig{
		"65 api keys":      overKeys,
		"9 jwt rules":      overJWT,
		"bad header space": {APIKeyHeader: "X Bad"},
		"bad header len":   {APIKeyHeader: strings.Repeat("A", 65)},
		"upper sha256":     {APIKeys: []EdgeAPIKeyEntry{{SHA256: strings.ToUpper(validSHA)}}},
		"short sha256":     {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA[:63]}}},
		"label quote":      {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, Label: `a"b`}}},
		"label backslash":  {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, Label: `a\b`}}},
		"label hash":       {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, Label: `a#b`}}},
		"label space":      {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, Label: `a b`}}},
		"label 33 chars":   {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, Label: strings.Repeat("x", 33)}}},
		"rate missing win": {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, RateCount: 10, RateWindow: 0}}},
		"rate count high":  {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, RateCount: 1_000_001, RateWindow: 60}}},
		"rate win high":    {APIKeys: []EdgeAPIKeyEntry{{SHA256: validSHA, RateCount: 10, RateWindow: 86_401}}},
		"non-canon eddsa":  {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: nonCanon}}},
		"padded eddsa":     {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub + "="}}},
		"cross-site hs256": {JWTRules: []EdgeJWTRule{{Mode: "hs256_file", HS256SecretID: "sec1", HS256FilePath: "/etc/litehttpd/edge-jwt/site002-sec1.key"}}},
		"arbitrary hs256":  {JWTRules: []EdgeJWTRule{{Mode: "hs256_file", HS256SecretID: "sec1", HS256FilePath: "/etc/shadow"}}},
		"traversal id":     {JWTRules: []EdgeJWTRule{{Mode: "hs256_file", HS256SecretID: "../sec1"}}},
		"uppercase id":     {JWTRules: []EdgeJWTRule{{Mode: "hs256_file", HS256SecretID: "Sec1"}}},
		"mixed fields":     {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub, HS256SecretID: "sec1"}}},
		"issuer too long":  {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub, Issuer: strings.Repeat("a", 257)}}},
		"aud space":        {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub, Audience: "a b"}}},
		"leeway high":      {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub, Leeway: 301}}},
		"bad jwt header":   {JWTRules: []EdgeJWTRule{{Mode: "eddsa", EdDSAPubKey: pub, Header: "Bad Header"}}},
	}
	for name, bc := range badCases {
		if _, err := bc.NormalizeAndValidate("site001"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: expected ErrInvalidInput, got %v", name, err)
		}
	}
}

func TestEdgeAuthWorkerVaultGateAndNoPlaintextPersistence(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{
		htaccess:     "RewriteEngine On\n",
		capabilities: map[string]any{"worker_vault": true},
	}
	au := audit.New(st)
	svc := NewServiceWithCaller(st, mp, au)
	ctx := context.Background()

	// Feature flag gate.
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", EdgeAuthConfig{Enabled: true}, "admin", "127.0.0.1"); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled, got %v", err)
	}
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// hs256_file MUST be rejected when worker_vault is enabled (before touching .htaccess).
	hsCfg := EdgeAuthConfig{
		Enabled: true,
		JWTRules: []EdgeJWTRule{
			{ID: "r1", Mode: "hs256_file", HS256SecretID: "main"},
		},
	}
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", hsCfg, "admin", "127.0.0.1"); !errors.Is(err, ErrWorkerVaultHS256Unsupported) {
		t.Fatalf("expected ErrWorkerVaultHS256Unsupported, got %v", err)
	}
	if strings.Contains(mp.htaccess, "EdgeJwtVerify") {
		t.Fatal(".htaccess must not be modified when worker_vault blocks hs256_file")
	}

	// Fail closed when capabilities probe errors.
	mp.capErr = errors.New("probe failed")
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", hsCfg, "admin", "127.0.0.1"); err == nil {
		t.Fatal("expected error when capabilities probe fails")
	}
	mp.capErr = nil

	// Nested features.worker_vault flag (matching litehttpd.capabilities) is also detected.
	mp.capabilities = map[string]any{"features": map[string]bool{"worker_vault": true}}
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", hsCfg, "admin", "127.0.0.1"); !errors.Is(err, ErrWorkerVaultHS256Unsupported) {
		t.Fatalf("expected nested worker_vault rejection, got %v", err)
	}

	// EdDSA succeeds even with worker_vault enabled.
	pub := testEd25519PubKeyB64URL(t)
	edCfg := EdgeAuthConfig{
		Enabled:  true,
		JWTRules: []EdgeJWTRule{{ID: "ed1", Mode: "eddsa", EdDSAPubKey: pub}},
	}
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", edCfg, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("SaveEdgeAuth(eddsa): %v", err)
	}
	if !strings.Contains(mp.htaccess, "EdgeJwtVerify eddsa:pub:"+pub) || !strings.Contains(mp.htaccess, "RewriteEngine On") {
		t.Fatalf("unexpected .htaccess after eddsa save:\n%s", mp.htaccess)
	}

	// CreateEdgeAPIKey returns plaintext once, persists only SHA-256, never leaks to DB/audit.
	entry, plaintext, _, err := svc.CreateEdgeAPIKey(ctx, "site001", "ci-bot", 60, 60, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateEdgeAPIKey: %v", err)
	}
	if !strings.HasPrefix(plaintext, "lhtk_") || len(plaintext) != 5+64 {
		t.Fatalf("unexpected plaintext key format (len=%d)", len(plaintext))
	}
	if entry.SHA256 != testHexSHA256(plaintext) {
		t.Fatalf("entry sha256 does not match plaintext hash")
	}
	rawSetting, ok, err := st.GetSetting(ctx, edgeAuthSettingKey("site001"))
	if err != nil || !ok {
		t.Fatalf("missing persisted edge_auth setting: ok=%v err=%v", ok, err)
	}
	if strings.Contains(rawSetting, plaintext) || strings.Contains(mp.htaccess, plaintext) {
		t.Fatal("plaintext API key leaked into SQLite or .htaccess")
	}
	if !strings.Contains(mp.htaccess, "EdgeApiKey sha256:"+entry.SHA256+" label=ci-bot rate=60/60s") {
		t.Fatalf("expected hashed EdgeApiKey directive in .htaccess:\n%s", mp.htaccess)
	}

	// SyncEdgeJWTSecret validates min length and never logs plaintext.
	secret := strings.Repeat("S", 40)
	if _, err := svc.SyncEdgeJWTSecret(ctx, "site001", "main", "too-short", "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected short hs256 secret rejected, got %v", err)
	}
	if _, err := svc.SyncEdgeJWTSecret(ctx, "site001", "main", secret, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("SyncEdgeJWTSecret: %v", err)
	}
	if _, err := svc.DeleteEdgeJWTSecret(ctx, "site001", "main", "admin", "127.0.0.1"); err != nil {
		t.Fatalf("DeleteEdgeJWTSecret: %v", err)
	}

	// DeleteEdgeAPIKey removes the key cleanly.
	afterDel, _, err := svc.DeleteEdgeAPIKey(ctx, "site001", entry.ID, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("DeleteEdgeAPIKey: %v", err)
	}
	if len(afterDel.APIKeys) != 0 || strings.Contains(mp.htaccess, entry.SHA256) {
		t.Fatalf("expected api key removed, remaining=%d", len(afterDel.APIKeys))
	}

	logs, err := st.ListAuditLogs(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, lg := range logs {
		b, _ := json.Marshal(lg)
		s := string(b)
		if strings.Contains(s, plaintext) || strings.Contains(s, secret) {
			t.Fatalf("secret leaked into audit log: %s", s)
		}
	}
}

func TestESISecurityExplicitEnableAndHardening(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{htaccess: "Header set X-Keep \"yes\"\n"}
	svc := NewServiceWithCaller(st, mp, audit.New(st))
	ctx := context.Background()

	// Hardening rules with EsiEnable=false must explicitly render EsiEnable Off.
	cfg := ESISecurityConfig{
		Enabled:               true,
		EsiEnable:             false,
		RequireResponseHeader: true,
		IncludeAllowPrefix:    "/esi/",
	}
	if _, _, err := svc.SaveESISecurity(ctx, "site001", cfg, "admin", "127.0.0.1"); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled, got %v", err)
	}
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	saved, _, err := svc.SaveESISecurity(ctx, "site001", cfg, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("SaveESISecurity: %v", err)
	}
	if saved.EsiEnable {
		t.Fatal("EsiEnable must NOT be turned on automatically")
	}
	for _, want := range []string{
		esiBlockStart,
		"EsiEnable Off",
		"EsiRequireResponseHeader On",
		"EsiIncludeAllowPrefix /esi/",
		esiBlockEnd,
		`Header set X-Keep "yes"`,
	} {
		if !strings.Contains(mp.htaccess, want) {
			t.Errorf("missing %q in .htaccess:\n%s", want, mp.htaccess)
		}
	}

	// Disabling removes managed block cleanly and keeps user rules.
	cfg.Enabled = false
	if _, _, err := svc.SaveESISecurity(ctx, "site001", cfg, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("disable ESISecurity: %v", err)
	}
	if strings.Contains(mp.htaccess, "EsiEnable") || !strings.Contains(mp.htaccess, `Header set X-Keep "yes"`) {
		t.Fatalf("unexpected .htaccess after disabling ESISecurity:\n%s", mp.htaccess)
	}

	// Invalid prefixes rejected.
	for _, bad := range []string{"relative/", "/esi/../secret", "/a b/", "/esi\"x", "/esi\\x", "/esi#x", "/esi\nx", "/" + strings.Repeat("a", 256)} {
		c := ESISecurityConfig{Enabled: true, IncludeAllowPrefix: bad}
		if _, err := c.NormalizeAndValidate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("prefix %q: expected ErrInvalidInput, got %v", bad, err)
		}
	}
	// "off" and "none" normalize to "" -> EsiIncludeAllowPrefix Off.
	for _, offVal := range []string{"", "off", "OFF", "none"} {
		b, err := RenderESISecurityBlock(ESISecurityConfig{Enabled: true, IncludeAllowPrefix: offVal})
		if err != nil || !strings.Contains(b, "EsiIncludeAllowPrefix Off") {
			t.Errorf("prefix %q: expected EsiIncludeAllowPrefix Off, got %q err=%v", offVal, b, err)
		}
	}
}

func TestFirewalldSevenSourcesWhitelistAndModSec3018(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{}
	svc := NewServiceWithCaller(st, mp, audit.New(st))
	ctx := context.Background()

	// ModSecurity 3.0.18 + 512 KiB note surfaced.
	if !strings.Contains(ErrModSecDetectionOnlyBlocked.Error(), "3.0.18") || !strings.Contains(ErrModSecDetectionOnlyBlocked.Error(), "512 KiB") {
		t.Fatalf("ErrModSecDetectionOnlyBlocked missing 3.0.18 / 512 KiB note: %s", ErrModSecDetectionOnlyBlocked.Error())
	}
	_, native, err := svc.GetModSecBridge(ctx, "site001")
	if err != nil {
		t.Fatalf("GetModSecBridge: %v", err)
	}
	note, _ := native["response_body_limit_note"].(string)
	if !strings.Contains(note, "512 KiB") || !strings.Contains(note, "3.0.18") {
		t.Fatalf("unexpected response_body_limit_note: %q", note)
	}

	// Whitelist read works without advanced flag; writes require it.
	if _, err := svc.GetFirewalldWhitelist(ctx); err != nil {
		t.Fatalf("GetFirewalldWhitelist: %v", err)
	}
	if _, err := svc.AllowFirewalldTarget(ctx, "203.0.113.10", "ops", false, "admin", "127.0.0.1"); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled on AllowFirewalldTarget, got %v", err)
	}
	if _, err := svc.UnallowFirewalldTarget(ctx, "203.0.113.10", "admin", "127.0.0.1"); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled on UnallowFirewalldTarget, got %v", err)
	}

	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// All 7 upstream sources allowed for Ban & Flush.
	for _, src := range []string{"manual", "bot-challenge", "brute-force", "rate-limit", "ai-policy", "waf", "worker"} {
		if _, err := svc.BanFirewalldTarget(ctx, "203.0.113.99", 600, src, "admin", "127.0.0.1"); err != nil {
			t.Errorf("BanFirewalldTarget(%s): %v", src, err)
		}
		if _, err := svc.FlushFirewalld(ctx, src, false, "", "admin", "127.0.0.1"); err != nil {
			t.Errorf("FlushFirewalld(%s): %v", src, err)
		}
		if _, err := svc.GetFirewalldStatus(ctx, src); err != nil {
			t.Errorf("GetFirewalldStatus(%s): %v", src, err)
		}
	}
	if _, err := svc.BanFirewalldTarget(ctx, "203.0.113.99", 600, "unknown-src", "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid source rejected on ban, got %v", err)
	}
	if _, err := svc.FlushFirewalld(ctx, "unknown-src", false, "", "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid source rejected on flush, got %v", err)
	}

	// Allow / Unallow pass expected arguments and enforce whitelist note guardrails.
	if _, err := svc.AllowFirewalldTarget(ctx, "203.0.113.10", "bad,note", false, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected comma in whitelist note rejected, got %v", err)
	}
	if _, err := svc.AllowFirewalldTarget(ctx, "203.0.113.10", strings.Repeat("n", 129), false, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected oversized whitelist note rejected, got %v", err)
	}
	if _, err := svc.AllowFirewalldTarget(ctx, "203.0.113.10", "office", true, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("AllowFirewalldTarget: %v", err)
	}
	allowCall := mp.lastCall()
	if allowCall.op != "litehttpd.firewalld_allow" || allowCall.args["note"] != "office" || allowCall.args["force"] != true {
		t.Fatalf("unexpected firewalld_allow call: %+v", allowCall)
	}
	if _, err := svc.UnallowFirewalldTarget(ctx, "203.0.113.10", "admin", "127.0.0.1"); err != nil {
		t.Fatalf("UnallowFirewalldTarget: %v", err)
	}
	if mp.lastCall().op != "litehttpd.firewalld_unallow" {
		t.Fatalf("unexpected op: %+v", mp.lastCall())
	}
}

func TestV3ServiceEndpointsAndGlobalConfigPassthrough(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{}
	svc := NewServiceWithCaller(st, mp, audit.New(st))
	ctx := context.Background()

	if caps, err := svc.GetCapabilities(ctx); err != nil || caps["version"] != "3.4.1" {
		t.Fatalf("GetCapabilities: caps=%+v err=%v", caps, err)
	}
	if tel, err := svc.GetTelemetry(ctx); err != nil || tel["requests_total"] != 42 {
		t.Fatalf("GetTelemetry: tel=%+v err=%v", tel, err)
	}
	if _, err := svc.RunOLSAudit(ctx, []string{"site001", "site001", " "}, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("RunOLSAudit: %v", err)
	}
	wpSites, ok := mp.lastCall().args["wp_site_ids"].([]string)
	if !ok || len(wpSites) != 1 || wpSites[0] != "site001" {
		t.Fatalf("expected deduplicated wp_site_ids, got %#v", mp.lastCall().args["wp_site_ids"])
	}
	if _, err := svc.RunOLSAudit(ctx, []string{"../evil"}, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid wp site id rejected, got %v", err)
	}

	gotCfg, err := svc.GetGlobalConfig(ctx)
	if err != nil {
		t.Fatalf("GetGlobalConfig: %v", err)
	}
	expectedSHA, _ := gotCfg["sha256"].(string)

	if _, err := svc.SaveGlobalConfig(ctx, map[string]any{"esi": true}, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected missing expected_sha256 rejected, got %v", err)
	}
	if _, err := svc.SaveGlobalConfig(ctx, map[string]any{"expected_sha256": "BAD"}, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected malformed expected_sha256 rejected, got %v", err)
	}
	payload := map[string]any{
		"expected_sha256": expectedSHA,
		"esi_default":     false,
		"modsec_limit":    524288,
	}
	res, err := svc.SaveGlobalConfig(ctx, payload, "admin", "127.0.0.1")
	if err != nil || res["applied"] != true {
		t.Fatalf("SaveGlobalConfig: res=%+v err=%v", res, err)
	}
	putCall := mp.lastCall()
	if putCall.op != "litehttpd.global_config_put" || putCall.args["expected_sha256"] != expectedSHA || putCall.args["modsec_limit"] != 524288 {
		t.Fatalf("unexpected global_config_put call: %+v", putCall)
	}
}

func TestConcurrentHtaccessAndAPIKeySerialization(t *testing.T) {
	st := openTestStore(t)
	mp := &mockV3Priv{htaccess: "# User Rule\nOptions -Indexes\n", writeDelay: 5 * time.Millisecond}
	svc := NewServiceWithCaller(st, mp, audit.New(st))
	ctx := context.Background()
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Pre-create key1 and enable EdgeAuth.
	k1, _, _, err := svc.CreateEdgeAPIKey(ctx, "site001", "revoke-me", 60, 60, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateEdgeAPIKey k1: %v", err)
	}
	cfg, _, _ := svc.GetEdgeAuth(ctx, "site001")
	cfg.Enabled = true
	if _, _, err := svc.SaveEdgeAuth(ctx, "site001", cfg, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("SaveEdgeAuth enable: %v", err)
	}

	// Run concurrent DeleteEdgeAPIKey(k1), CreateEdgeAPIKey(k2), and SaveESISecurity on the same site.
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if _, _, err := svc.DeleteEdgeAPIKey(ctx, "site001", k1.ID, "admin", "127.0.0.1"); err != nil {
			errs <- fmt.Errorf("delete k1: %w", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, _, _, err := svc.CreateEdgeAPIKey(ctx, "site001", "new-key", 120, 60, "admin", "127.0.0.1"); err != nil {
			errs <- fmt.Errorf("create k2: %w", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, _, err := svc.SaveESISecurity(ctx, "site001", ESISecurityConfig{
			Enabled:               true,
			EsiEnable:             true,
			RequireResponseHeader: true,
			IncludeAllowPrefix:    "/fragments/",
		}, "admin", "127.0.0.1"); err != nil {
			errs <- fmt.Errorf("save esi: %w", err)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Revoked k1 MUST stay deleted; new-key MUST exist; BOTH EdgeAuth & ESISecurity blocks MUST be present!
	finalCfg, _, err := svc.GetEdgeAuth(ctx, "site001")
	if err != nil {
		t.Fatalf("GetEdgeAuth final: %v", err)
	}
	if len(finalCfg.APIKeys) != 1 || finalCfg.APIKeys[0].Label != "new-key" || finalCfg.APIKeys[0].ID == k1.ID {
		t.Fatalf("expected only new-key remaining (revoked key must not resurrect), got %+v", finalCfg.APIKeys)
	}
	mp.mu.Lock()
	ht := mp.htaccess
	mp.mu.Unlock()
	if strings.Contains(ht, k1.SHA256) {
		t.Fatalf("revoked key hash resurrected in .htaccess:\n%s", ht)
	}
	if !strings.Contains(ht, edgeAuthBlockStart) || !strings.Contains(ht, esiBlockStart) || !strings.Contains(ht, "Options -Indexes") {
		t.Fatalf("concurrent update lost managed block or user rule:\n%s", ht)
	}
}

type hookPriv struct {
	base   *mockV3Priv
	onCall func(op string, args map[string]any) (bool, map[string]any, error)
}

func (h *hookPriv) Call(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	if h.onCall != nil {
		if handled, res, err := h.onCall(op, args); handled {
			return res, err
		}
	}
	return h.base.Call(ctx, op, args)
}

func TestEdgeAuthCASConflictAndCrossProcessResurrectionPrevention(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "crossproc.db")
	st1, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	if err := st1.Migrate(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	base := &mockV3Priv{htaccess: "# User Rule\n"}
	hp := &hookPriv{base: base}
	svc1 := NewServiceWithCaller(st1, hp, audit.New(st1))
	if err := svc1.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Create k1 and enable EdgeAuth.
	k1, _, _, err := svc1.CreateEdgeAPIKey(ctx, "site001", "k1", 60, 60, "admin", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg1, _, err := svc1.GetEdgeAuth(ctx, "site001")
	if err != nil {
		t.Fatal(err)
	}
	origVer := EdgeAuthVersion(cfg1)
	cfg1.Enabled = true
	saved1, _, err := svc1.SaveEdgeAuthCAS(ctx, "site001", cfg1, origVer, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("SaveEdgeAuthCAS matching version: %v", err)
	}
	ver1 := EdgeAuthVersion(saved1)
	if len(ver1) != 64 {
		t.Fatalf("expected 64-char hex EdgeAuthVersion, got %q", ver1)
	}

	// Stale expected_version must fail with ErrConflict before modifying .htaccess.
	if _, _, err := svc1.SaveEdgeAuthCAS(ctx, "site001", saved1, strings.Repeat("0", 64), "admin", "127.0.0.1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale expected_version, got %v", err)
	}

	// Simulate cross-process race: st2 revokes k1 right after svc1 writes .htaccess
	// and before svc1 calls SetSettingCAS. svc1 must return ErrConflict, roll back .htaccess
	// via expected_sha256, and NEVER resurrect revoked k1 in SQLite.
	origHt := base.htaccess
	revokedCfg := EdgeAuthConfig{Enabled: true}
	revokedJSON, _ := json.Marshal(revokedCfg)
	injected := false
	var rollbackExpectedSHA string
	var writtenSHA string
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.htaccess_update" && !injected {
			injected = true
			res, err := base.Call(ctx, op, args)
			if err == nil {
				writtenSHA, _ = res["sha256"].(string)
				if err2 := st2.SetSetting(ctx, edgeAuthSettingKey("site001"), string(revokedJSON)); err2 != nil {
					t.Errorf("st2 simulate revoke: %v", err2)
				}
			}
			return true, res, err
		}
		if op == "litehttpd.htaccess_update" && injected {
			rollbackExpectedSHA, _ = args["expected_sha256"].(string)
		}
		return false, nil, nil
	}

	staleTry := saved1
	staleTry.APIKeyHeader = "X-Stale-Try"
	if _, _, err := svc1.SaveEdgeAuth(ctx, "site001", staleTry, "admin", "127.0.0.1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on cross-process DB CAS mismatch, got %v", err)
	}
	if rollbackExpectedSHA == "" || rollbackExpectedSHA != writtenSHA {
		t.Fatalf("expected .htaccess rollback CAS expected_sha256=%q, got %q", writtenSHA, rollbackExpectedSHA)
	}
	if base.htaccess != origHt {
		t.Fatalf(".htaccess was not rolled back:\ngot:  %q\nwant: %q", base.htaccess, origHt)
	}
	finalCfg, _, err := svc1.GetEdgeAuth(ctx, "site001")
	if err != nil {
		t.Fatal(err)
	}
	if len(finalCfg.APIKeys) != 0 {
		t.Fatalf("revoked key %s was resurrected in SQLite: %+v", k1.ID, finalCfg.APIKeys)
	}
}

func TestCreateEdgeAPIKeyRollbackOnResignFailureAndDeleteNotFound(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "example.test", LinuxUser: "www-site001", HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	base := &mockV3Priv{htaccess: "# User Rule\n"}
	hp := &hookPriv{base: base}
	svc := NewServiceWithCaller(st, hp, audit.New(st))
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Enable policy signing for site001 so CreateEdgeAPIKey triggers autoResignIfActive.
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.policy_sign" {
			return true, map[string]any{"kid": "k1", "htaccess_sha256": testHexSHA256(base.htaccess)}, nil
		}
		return false, nil, nil
	}
	if _, _, err := svc.SignSitePolicy(ctx, "site001", SignSitePolicyRequest{Mode: "verify"}, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("initial SignSitePolicy: %v", err)
	}

	// Pre-create one key so we can verify rollback restores prevCfg (not empty).
	k1, _, _, err := svc.CreateEdgeAPIKey(ctx, "site001", "keep-me", 60, 60, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateEdgeAPIKey k1: %v", err)
	}
	prevHt := base.htaccess

	// Force policy_sign conflict during CreateEdgeAPIKey -> must fail with ErrConflict and roll back k2.
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.policy_sign" {
			return true, nil, fmt.Errorf("litehttpd.policy_sign: .htaccess changed before signing (sha256 mismatch: got aaa, expected bbb)")
		}
		return false, nil, nil
	}
	entry2, pt2, _, err := svc.CreateEdgeAPIKey(ctx, "site001", "orphan", 10, 60, "admin", "127.0.0.1")
	if !errors.Is(err, ErrConflict) || pt2 != "" || entry2.ID != "" {
		t.Fatalf("expected ErrConflict with empty key/plaintext on resign failure, got entry=%+v pt=%q err=%v", entry2, pt2, err)
	}
	if base.htaccess != prevHt {
		t.Fatalf("expected .htaccess rolled back to prevHt:\ngot:\n%s\nwant:\n%s", base.htaccess, prevHt)
	}
	afterCfg, _, err := svc.GetEdgeAuth(ctx, "site001")
	if err != nil {
		t.Fatal(err)
	}
	if len(afterCfg.APIKeys) != 1 || afterCfg.APIKeys[0].ID != k1.ID {
		t.Fatalf("expected only k1 preserved after CreateEdgeAPIKey rollback, got %+v", afterCfg.APIKeys)
	}

	// DeleteEdgeAPIKey missing key must return ErrNotFound.
	if _, _, err := svc.DeleteEdgeAPIKey(ctx, "site001", "k_missing", "admin", "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing api key, got %v", err)
	}
}

func TestSignSitePolicyExpectedSHA256AndConflictsAndBotChallengeHardening(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "example.test", LinuxUser: "www-site001", HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	base := &mockV3Priv{htaccess: "RewriteEngine On\n"}
	hp := &hookPriv{base: base}
	svc := NewServiceWithCaller(st, hp, audit.New(st))
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid siteID rejected before lock / IPC across methods.
	if _, _, err := svc.SignSitePolicy(ctx, "../bad", SignSitePolicyRequest{Mode: "verify"}, "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SignSitePolicy invalid siteID: %v", err)
	}
	if _, err := svc.UnlockSitePolicy(ctx, "../bad", "UNLOCK", "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UnlockSitePolicy invalid siteID: %v", err)
	}
	if _, _, err := svc.SaveBotChallenge(ctx, "BAD_SITE", DefaultBotChallenge(), "admin", "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SaveBotChallenge invalid siteID: %v", err)
	}

	// 2. SignSitePolicy passes exact expected_sha256 of .htaccess.
	wantSHA := testHexSHA256(base.htaccess)
	var gotSHA string
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.policy_sign" {
			gotSHA, _ = args["expected_sha256"].(string)
			return true, map[string]any{"kid": "k1", "htaccess_sha256": wantSHA}, nil
		}
		return false, nil, nil
	}
	if _, _, err := svc.SignSitePolicy(ctx, "site001", SignSitePolicyRequest{Mode: "verify"}, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("SignSitePolicy: %v", err)
	}
	if gotSHA != wantSHA {
		t.Fatalf("SignSitePolicy expected_sha256=%q, want %q", gotSHA, wantSHA)
	}

	// 3. SignSitePolicy fails with ErrNotFound when .htaccess does not exist.
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "file.op" {
			return true, nil, errors.New("no such file or directory")
		}
		return false, nil, nil
	}
	if _, _, err := svc.SignSitePolicy(ctx, "site001", SignSitePolicyRequest{Mode: "verify"}, "admin", "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing .htaccess on policy sign, got %v", err)
	}

	// 4. global_config_put conflict wraps ErrConflict.
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.global_config_put" {
			return true, nil, errors.New("litehttpd.global_config_put: conflict detected (current sha256 aaa != expected bbb)")
		}
		return false, nil, nil
	}
	if _, err := svc.SaveGlobalConfig(ctx, map[string]any{"expected_sha256": strings.Repeat("a", 64)}, "admin", "127.0.0.1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict from SaveGlobalConfig, got %v", err)
	}

	// 5. htaccess_update conflict wraps ErrConflict.
	hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
		if op == "litehttpd.htaccess_update" {
			return true, nil, errors.New("litehttpd.htaccess_update conflict: .htaccess changed concurrently")
		}
		return false, nil, nil
	}
	if _, _, err := svc.SaveBotChallenge(ctx, "site001", DefaultBotChallenge(), "admin", "127.0.0.1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict from SaveBotChallenge, got %v", err)
	}

	// 6. SaveBotChallenge blocks SecRuleEngine DetectionOnly.
	hp.onCall = nil
	base.htaccess = "SecRuleEngine DetectionOnly\n"
	if _, _, err := svc.SaveBotChallenge(ctx, "site001", DefaultBotChallenge(), "admin", "127.0.0.1"); !errors.Is(err, ErrModSecDetectionOnlyBlocked) {
		t.Fatalf("expected ErrModSecDetectionOnlyBlocked in SaveBotChallenge, got %v", err)
	}

	// 7. GetBotChallenge must return an error on corrupt DB JSON instead of falling back to .htaccess.
	base.htaccess = blockStart + "\nBotChallenge On\nBotChallengeMode always\n" + blockEnd + "\n"
	if err := st.SetSetting(ctx, botChallengeSettingKey("site001"), "{corrupt"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.GetBotChallenge(ctx, "site001"); err == nil {
		t.Fatal("expected error for corrupt bot_challenge DB row (must not fall back to .htaccess)")
	}
}

func TestSaveSettingsCASRollbackForBotESISecurityModSecAIPolicy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rollback.db")
	st1, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	if err := st1.Migrate(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	base := &mockV3Priv{
		htaccess: "# keep\n",
	}
	hp := &hookPriv{base: base}
	svc := NewServiceWithCaller(st1, hp, audit.New(st1))
	if err := svc.SetAdvancedSecurityEnabled(ctx, true, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		key  string
		run  func() error
	}{
		{
			name: "bot_challenge",
			key:  botChallengeSettingKey("site001"),
			run: func() error {
				c := DefaultBotChallenge()
				c.Enabled = true
				_, _, err := svc.SaveBotChallenge(ctx, "site001", c, "admin", "127.0.0.1")
				return err
			},
		},
		{
			name: "esi_security",
			key:  esiSecuritySettingKey("site001"),
			run: func() error {
				c := ESISecurityConfig{Enabled: true, EsiEnable: false, RequireResponseHeader: true}
				_, _, err := svc.SaveESISecurity(ctx, "site001", c, "admin", "127.0.0.1")
				return err
			},
		},
		{
			name: "modsec_bridge",
			key:  modsecBridgeSettingKey("site001"),
			run: func() error {
				_, _, err := svc.SaveModSecBridge(ctx, "site001", ModSecBridgeConfig{Mode: "off"}, "admin", "127.0.0.1")
				return err
			},
		},
		{
			name: "ai_policy",
			key:  aiPolicySettingKey("site001"),
			run: func() error {
				c := DefaultAIPolicy()
				c.Enabled = true
				_, _, err := svc.SaveAIPolicy(ctx, "site001", c, "admin", "127.0.0.1")
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := "# keep-" + tc.name + "\n"
			base.htaccess = orig
			injected := false
			hp.onCall = func(op string, args map[string]any) (bool, map[string]any, error) {
				if op == "litehttpd.verified_bots_check" {
					return true, map[string]any{"valid": true}, nil
				}
				if op == "litehttpd.htaccess_update" && !injected {
					injected = true
					res, err := base.Call(ctx, op, args)
					if err == nil {
						_ = st2.SetSetting(ctx, tc.key, `{"concurrent":true}`)
					}
					return true, res, err
				}
				return false, nil, nil
			}
			err := tc.run()
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("expected ErrConflict, got %v", err)
			}
			if base.htaccess != orig {
				t.Fatalf("expected .htaccess rolled back to %q, got %q", orig, base.htaccess)
			}
		})
	}
}

func TestIsWorkerVaultEnabledFailClosed(t *testing.T) {
	cases := []struct {
		name string
		caps map[string]any
		want bool
	}{
		{"nil", nil, true},
		{"empty", map[string]any{}, true},
		{"missing fields", map[string]any{"ols_version": "3.4.1"}, true},
		{"empty worker_identity", map[string]any{"worker_identity": map[string]any{}}, true},
		{"top unknown true", map[string]any{"worker_vault": false, "worker_vault_unknown": true}, true},
		{"nested unknown true", map[string]any{"worker_identity": map[string]any{"worker_vault": false, "worker_vault_unknown": true}}, true},
		{"conflicting sub true", map[string]any{"worker_vault": false, "worker_identity": map[string]any{"worker_vault": true}}, true},
		{"explicit top false", map[string]any{"worker_vault": false}, false},
		{"explicit nested false", map[string]any{"worker_identity": map[string]any{"worker_vault": false}}, false},
		{"explicit features false", map[string]any{"features": map[string]bool{"worker_vault": false}}, false},
		{"explicit top true", map[string]any{"worker_vault": true}, true},
	}
	for _, tc := range cases {
		if got := isWorkerVaultEnabled(tc.caps); got != tc.want {
			t.Errorf("%s: isWorkerVaultEnabled(%#v) = %v, want %v", tc.name, tc.caps, got, tc.want)
		}
	}
}
