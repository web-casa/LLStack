package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/ssl"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	v3TestSHA1 = "1111111111111111111111111111111111111111111111111111111111111111"
	v3TestSHA2 = "2222222222222222222222222222222222222222222222222222222222222222"
)

type v3MockPriv struct {
	mu           sync.Mutex
	htaccess     string
	htaccessErr  error
	workerVault  bool
	globalSHA    string
	lastOLSSites []string
	whitelist    []string
	calls        []string
}

func (m *v3MockPriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, op)
	switch op {
	case "litehttpd.capabilities":
		return map[string]any{
			"ols_version":              "3.4.1",
			"worker_vault":             m.workerVault,
			"zstd_configured":          true,
			"pqc_symbol_present":       true,
			"litehttpd_admin_conflict": "none",
			"features": map[string]any{
				"worker_vault": m.workerVault,
				"ols_audit":    true,
			},
		}, nil
	case "litehttpd.telemetry":
		return map[string]any{
			"rtreport_available": true,
			"rtreport_status":    "ok",
			"shm_available":      true,
			"shm_status":         "ok",
		}, nil
	case "litehttpd.ols_audit":
		m.lastOLSSites = nil
		if raw, ok := args["wp_site_ids"].([]string); ok {
			m.lastOLSSites = append([]string(nil), raw...)
		} else if rawAny, ok := args["wp_site_ids"].([]any); ok {
			for _, it := range rawAny {
				if s, ok := it.(string); ok {
					m.lastOLSSites = append(m.lastOLSSites, s)
				}
			}
		}
		return map[string]any{
			"passed":      true,
			"wp_site_ids": m.lastOLSSites,
		}, nil
	case "litehttpd.global_config_get":
		return map[string]any{
			"sha256": m.globalSHA,
			"config": map[string]any{"enableZstdCompress": 1},
		}, nil
	case "litehttpd.global_config_put":
		exp, _ := args["expected_sha256"].(string)
		if exp != m.globalSHA {
			return nil, fmt.Errorf("litehttpd.global_config_put: conflict detected (current sha256 %s != expected %s)", m.globalSHA, exp)
		}
		m.globalSHA = v3TestSHA2
		return map[string]any{
			"sha256":   m.globalSHA,
			"reloaded": args["reload"],
		}, nil
	case "litehttpd.firewalld_whitelist":
		return map[string]any{"state": "ok", "entries": m.whitelist}, nil
	case "litehttpd.firewalld_allow":
		tgt, _ := args["target"].(string)
		m.whitelist = append(m.whitelist, tgt)
		return map[string]any{"state": "ok", "target": tgt}, nil
	case "litehttpd.firewalld_unallow":
		tgt, _ := args["target"].(string)
		next := make([]string, 0, len(m.whitelist))
		for _, e := range m.whitelist {
			if e != tgt {
				next = append(next, e)
			}
		}
		m.whitelist = next
		return map[string]any{"state": "ok", "target": tgt}, nil
	case "file.op":
		return map[string]any{"content_b64": base64.StdEncoding.EncodeToString([]byte(m.htaccess))}, nil
	case "litehttpd.htaccess_update":
		if m.htaccessErr != nil {
			return nil, m.htaccessErr
		}
		m.htaccess, _ = args["content"].(string)
		return map[string]any{"sha256": v3TestSHA1}, nil
	case "litehttpd.edge_jwt_secret_sync":
		siteID, _ := args["site"].(string)
		secretID, _ := args["secret_id"].(string)
		// Deliberately include a bait "secret" field to assert handler never echoes it.
		return map[string]any{
			"site":      siteID,
			"secret_id": secretID,
			"path":      fmt.Sprintf("/etc/litehttpd/edge-jwt/%s-%s.key", siteID, secretID),
			"sha256":    v3TestSHA2,
			"secret":    args["secret"],
		}, nil
	case "litehttpd.edge_jwt_secret_delete":
		siteID, _ := args["site"].(string)
		secretID, _ := args["secret_id"].(string)
		return map[string]any{
			"site":      siteID,
			"secret_id": secretID,
			"deleted":   true,
		}, nil
	default:
		return map[string]any{"ok": true}, nil
	}
}

type v3SiteManager struct {
	mu           sync.Mutex
	reconcileErr error
	reconciled   []string
}

func (f *v3SiteManager) Create(context.Context, site.CreateRequest) (string, error) {
	return "newsite", nil
}
func (f *v3SiteManager) Delete(context.Context, string) error { return nil }
func (f *v3SiteManager) UpdateLimits(context.Context, string, site.Limits) error {
	return nil
}
func (f *v3SiteManager) SetFeatureFlags(context.Context, string, map[string]bool) error {
	return nil
}
func (f *v3SiteManager) ListSites(context.Context, int64) ([]store.Site, error) {
	return nil, nil
}
func (f *v3SiteManager) ReconcileVhost(_ context.Context, siteID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reconcileErr != nil {
		return f.reconcileErr
	}
	f.reconciled = append(f.reconciled, siteID)
	return nil
}

func (c *apiClient) doJSON(method, path string, body any, withCSRF bool) (int, http.Header, []byte, map[string]any) {
	var rdr io.Reader
	if body != nil {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		rdr = &buf
	}
	req, _ := http.NewRequest(method, c.base+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, resp.Header, raw, out
}

func TestLiteHTTPDv3APIsGatesRollbackAndDiagnostics(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "v3api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	au := audit.New(st)

	createAdmin(t, st, "admin-v3", "AdminPass123456!")
	tenantID := createRoleUser(t, st, "user", "tenant-v3", "TenantPass123456!", false)
	limits, _ := json.Marshal(site.DefaultLimits())

	// site001: active WordPress site owned by tenant, with main+alias domains & NodeApp port 29101.
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "v3.example.com", LinuxUser: "www-site001",
		HomeDir: filepath.Join(tmp, "sites", "site001", "home"), Status: "active", AppType: "wordpress",
		FeatureFlags: `{}`, Limits: string(limits),
		UserID: sql.NullInt64{Int64: tenantID, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "site001", Domain: "v3.example.com", Kind: "main"})
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "site001", Domain: "www.v3.example.com", Kind: "alias"})
	if err := st.InsertNodeApp(ctx, &store.NodeApp{ID: "node-site001", SiteID: "site001", AppName: "app1", AppPath: "/srv/llstack/sites/site001/home", Port: 29101, Status: "active"}); err != nil {
		t.Fatal(err)
	}

	// site002: active php site with wp_instances record (should be auto-collected).
	if err := st.InsertSite(ctx, store.Site{
		ID: "site002", Name: "wp2.example.com", LinuxUser: "www-site002",
		HomeDir: filepath.Join(tmp, "sites", "site002", "home"), Status: "active", AppType: "php",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "site002", Domain: "wp2.example.com", Kind: "main"})
	if err := st.UpsertWPInstance(ctx, store.WPInstance{SiteID: "site002", WPPath: "/", WPVersion: "6.7", SiteURL: "https://wp2.example.com"}); err != nil {
		t.Fatal(err)
	}

	// site003: suspended wordpress site (MUST NOT be auto-collected).
	if err := st.InsertSite(ctx, store.Site{
		ID: "site003", Name: "susp.example.com", LinuxUser: "www-site003",
		HomeDir: filepath.Join(tmp, "sites", "site003", "home"), Status: "suspended", AppType: "wordpress",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}

	// site004: foreign active site with NodeApp port 29202.
	if err := st.InsertSite(ctx, store.Site{
		ID: "site004", Name: "other.example.com", LinuxUser: "www-site004",
		HomeDir: filepath.Join(tmp, "sites", "site004", "home"), Status: "active", AppType: "php",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "site004", Domain: "other.example.com", Kind: "main"})
	if err := st.InsertNodeApp(ctx, &store.NodeApp{ID: "node-site004", SiteID: "site004", AppName: "otherapp", AppPath: "/srv/llstack/sites/site004/home", Port: 29202, Status: "active"}); err != nil {
		t.Fatal(err)
	}

	mp := &v3MockPriv{htaccess: "RewriteEngine On\n", globalSHA: v3TestSHA1, workerVault: true}
	lhSvc := litehttpd.NewServiceWithCaller(st, mp, au)
	siteMgr := &v3SiteManager{}
	certsDir := filepath.Join(tmp, "certs")
	sslSvc := ssl.NewService(st, ssl.NewCertStore(certsDir), nil, nil, au, filepath.Join(tmp, "sites"), certsDir, 0)

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cfg: config.Default(),
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sites:     siteMgr,
		LiteHTTPD: lhSvc,
		SSL:       sslSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	admin := newClient(t, ts.URL)
	admin.login("admin-v3", "AdminPass123456!")
	tenant := newClient(t, ts.URL)
	tenant.login("tenant-v3", "TenantPass123456!")

	// 1. Global read-only LiteHTTPD v3 routes: tenant rejected (403), admin allowed (200).
	for _, path := range []string{
		"/api/v1/litehttpd/capabilities",
		"/api/v1/litehttpd/telemetry",
		"/api/v1/litehttpd/firewalld/whitelist",
	} {
		if code, _ := tenant.get(path); code != http.StatusForbidden {
			t.Fatalf("tenant GET %s expected 403, got %d", path, code)
		}
		if code, out := admin.get(path); code != http.StatusOK {
			t.Fatalf("admin GET %s expected 200, got %d %v", path, code, out)
		}
	}
	// Site-scoped read-only routes (requireAdmin): owner allowed (200), cross-tenant rejected (403), admin allowed (200).
	for _, suffix := range []string{"edge-auth", "esi-security"} {
		if code, _ := tenant.get("/api/v1/sites/site004/litehttpd/" + suffix); code != http.StatusForbidden {
			t.Fatalf("cross-tenant GET site004/%s expected 403, got %d", suffix, code)
		}
		if code, out := tenant.get("/api/v1/sites/site001/litehttpd/" + suffix); code != http.StatusOK {
			t.Fatalf("owner GET site001/%s expected 200, got %d %v", suffix, code, out)
		}
		if code, out := admin.get("/api/v1/sites/site001/litehttpd/" + suffix); code != http.StatusOK {
			t.Fatalf("admin GET site001/%s expected 200, got %d %v", suffix, code, out)
		}
	}

	// 2. Advisor receives LiteHTTPD capabilities injection.
	code, advOut := admin.get("/api/v1/advisor")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/advisor expected 200, got %d %v", code, advOut)
	}
	advRaw, _ := json.Marshal(advOut)
	if !strings.Contains(string(advRaw), "litehttpd_runtime") {
		t.Fatalf("advisor report missing litehttpd_runtime check: %s", string(advRaw))
	}

	// 3. Tenant rejected from strict-admin mutating/sensitive v3 routes.
	if code, _, _, _ := tenant.doJSON(http.MethodPost, "/api/v1/litehttpd/ols-audit", nil, true); code != http.StatusForbidden {
		t.Fatalf("tenant POST ols-audit expected 403, got %d", code)
	}
	if code, _ := tenant.get("/api/v1/litehttpd/global-config"); code != http.StatusForbidden {
		t.Fatalf("tenant GET global-config expected 403, got %d", code)
	}
	if code, _, _, _ := tenant.doJSON(http.MethodPut, "/api/v1/litehttpd/global-config", map[string]any{"expected_sha256": v3TestSHA1, "config": map[string]any{}}, true); code != http.StatusForbidden {
		t.Fatalf("tenant PUT global-config expected 403, got %d", code)
	}
	if code, _, _, _ := tenant.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", litehttpd.EdgeAuthConfig{Enabled: true}, true); code != http.StatusForbidden {
		t.Fatalf("owner PUT edge-auth expected 403 (strict admin only), got %d", code)
	}
	if code, _, _, _ := tenant.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/esi-security", litehttpd.ESISecurityConfig{Enabled: true}, true); code != http.StatusForbidden {
		t.Fatalf("owner PUT esi-security expected 403 (strict admin only), got %d", code)
	}

	// 4. OLS Audit auto-collects active WordPress sites (site001 & site002), excludes suspended site003 & non-WP site004.
	code, _, _, auditOut := admin.doJSON(http.MethodPost, "/api/v1/litehttpd/ols-audit", nil, true)
	if code != http.StatusOK {
		t.Fatalf("POST ols-audit expected 200, got %d %v", code, auditOut)
	}
	mp.mu.Lock()
	gotWPSites := strings.Join(mp.lastOLSSites, ",")
	mp.mu.Unlock()
	if gotWPSites != "site001,site002" {
		t.Fatalf("expected auto-collected wp_site_ids [site001,site002], got %q", gotWPSites)
	}

	// Explicit wp_site_ids overrides auto-collection.
	code, _, _, _ = admin.doJSON(http.MethodPost, "/api/v1/litehttpd/ols-audit", map[string]any{"wp_site_ids": []string{"site002"}}, true)
	if code != http.StatusOK {
		t.Fatalf("POST ols-audit explicit expected 200, got %d", code)
	}
	mp.mu.Lock()
	gotWPSites = strings.Join(mp.lastOLSSites, ",")
	mp.mu.Unlock()
	if gotWPSites != "site002" {
		t.Fatalf("expected explicit wp_site_ids [site002], got %q", gotWPSites)
	}

	// 5. Global config GET/PUT CAS (missing expected_sha256 -> 400, conflict -> 409, match -> 200).
	if code, gc := admin.get("/api/v1/litehttpd/global-config"); code != http.StatusOK || gc["sha256"] != v3TestSHA1 {
		t.Fatalf("GET global-config failed: %d %v", code, gc)
	}
	if code, _, _, _ := admin.doJSON(http.MethodPut, "/api/v1/litehttpd/global-config", map[string]any{"config": map[string]any{"enableZstdCompress": 1}}, true); code != http.StatusBadRequest {
		t.Fatalf("PUT global-config without expected_sha256 expected 400, got %d", code)
	}
	if code, _, _, _ := admin.doJSON(http.MethodPut, "/api/v1/litehttpd/global-config", map[string]any{"expected_sha256": v3TestSHA2, "config": map[string]any{"enableZstdCompress": 1}}, true); code != http.StatusConflict {
		t.Fatalf("PUT global-config CAS mismatch expected 409, got %d", code)
	}
	reloadTrue := true
	if code, _, _, putOut := admin.doJSON(http.MethodPut, "/api/v1/litehttpd/global-config", map[string]any{
		"expected_sha256": v3TestSHA1,
		"config":          map[string]any{"enableZstdCompress": 1},
		"reload":          &reloadTrue,
	}, true); code != http.StatusOK || putOut["sha256"] != v3TestSHA2 {
		t.Fatalf("PUT global-config valid expected 200 sha2, got %d %v", code, putOut)
	}

	// 6. M5 litehttpd_advanced gate OFF blocks mutating firewalld whitelist, EdgeAuth, and ESI endpoints (403).
	secretPlain := "super-secret-hs256-value-at-least-32-bytes!!"
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/litehttpd/firewalld/allow", map[string]any{"target": "203.0.113.10", "note": "ops"}},
		{http.MethodPost, "/api/v1/litehttpd/firewalld/unallow", map[string]any{"target": "203.0.113.10"}},
		{http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", litehttpd.EdgeAuthConfig{Enabled: true}},
		{http.MethodPost, "/api/v1/sites/site001/litehttpd/edge-auth/keys", map[string]any{"label": "ci"}},
		{http.MethodDelete, "/api/v1/sites/site001/litehttpd/edge-auth/keys/k_1234", nil},
		{http.MethodPost, "/api/v1/sites/site001/litehttpd/edge-auth/jwt-secrets", map[string]any{"secret_id": "main", "secret": secretPlain}},
		{http.MethodDelete, "/api/v1/sites/site001/litehttpd/edge-auth/jwt-secrets/main", nil},
		{http.MethodPut, "/api/v1/sites/site001/litehttpd/esi-security", litehttpd.ESISecurityConfig{Enabled: true}},
	} {
		code, _, _, out := admin.doJSON(tc.method, tc.path, tc.body, true)
		if code != http.StatusForbidden {
			t.Fatalf("M5 OFF %s %s expected 403, got %d %v", tc.method, tc.path, code, out)
		}
	}

	// Enable M5 litehttpd_advanced flag.
	if code, _, _, _ := admin.doJSON(http.MethodPut, "/api/v1/features/m5", map[string]any{"litehttpd_advanced": true}, true); code != http.StatusOK {
		t.Fatalf("enable M5 litehttpd_advanced failed: %d", code)
	}

	// 7. Firewalld allow/unallow happy path.
	if code, _, _, _ := admin.doJSON(http.MethodPost, "/api/v1/litehttpd/firewalld/allow", map[string]any{"target": "203.0.113.10", "note": "office", "force": true}, true); code != http.StatusOK {
		t.Fatalf("firewalld allow expected 200, got %d", code)
	}
	if code, _, _, _ := admin.doJSON(http.MethodPost, "/api/v1/litehttpd/firewalld/unallow", map[string]any{"target": "203.0.113.10"}, true); code != http.StatusOK {
		t.Fatalf("firewalld unallow expected 200, got %d", code)
	}

	// 8. EdgeAuth worker_vault=true rejects hs256_file with 412 Precondition Failed!
	hs256Cfg := litehttpd.EdgeAuthConfig{
		Enabled: true,
		JWTRules: []litehttpd.EdgeJWTRule{
			{ID: "j1", Mode: "hs256_file", HS256SecretID: "main"},
		},
	}
	if code, _, _, out := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", hs256Cfg, true); code != http.StatusPreconditionFailed {
		t.Fatalf("hs256_file under worker_vault expected 412, got %d %v", code, out)
	}

	// EdDSA EdgeAuth succeeds even with worker_vault=true.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	edCfg := litehttpd.EdgeAuthConfig{
		Enabled:      true,
		APIKeyHeader: "X-Edge-Key",
		JWTRules: []litehttpd.EdgeJWTRule{
			{ID: "ed1", Mode: "eddsa", EdDSAPubKey: pubB64, Issuer: "https://auth.example.com"},
		},
	}
	code, _, _, edOut := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", edCfg, true)
	if code != http.StatusOK {
		t.Fatalf("eddsa edge-auth PUT expected 200, got %d %v", code, edOut)
	}
	if block, _ := edOut["rendered_block"].(string); !strings.Contains(block, "EdgeJwtVerify eddsa:pub:"+pubB64) {
		t.Fatalf("unexpected edge-auth rendered_block: %q", block)
	}

	// Disable worker_vault -> hs256_file succeeds.
	mp.mu.Lock()
	mp.workerVault = false
	mp.mu.Unlock()
	if code, _, _, out := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", hs256Cfg, true); code != http.StatusOK {
		t.Fatalf("hs256_file without worker_vault expected 200, got %d %v", code, out)
	}

	// 9. Edge API key create (201, returns plaintext once + no-store), GET hides plaintext, DELETE removes.
	code, hdr, _, keyOut := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/litehttpd/edge-auth/keys", map[string]any{
		"label":       "ci-bot",
		"rate_count":  60,
		"rate_window": 60,
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("create edge api key expected 201, got %d %v", code, keyOut)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on api key creation, got %q", hdr.Get("Cache-Control"))
	}
	plaintextKey, _ := keyOut["plaintext_key"].(string)
	if !strings.HasPrefix(plaintextKey, "lhtk_") {
		t.Fatalf("unexpected plaintext_key: %q", plaintextKey)
	}
	keyObj, _ := keyOut["key"].(map[string]any)
	keyID, _ := keyObj["id"].(string)
	_, _, rawGetEdge, _ := admin.doJSON(http.MethodGet, "/api/v1/sites/site001/litehttpd/edge-auth", nil, false)
	if strings.Contains(string(rawGetEdge), plaintextKey) {
		t.Fatal("GET edge-auth must never expose plaintext_key")
	}
	if code, _, _, delOut := admin.doJSON(http.MethodDelete, "/api/v1/sites/site001/litehttpd/edge-auth/keys/"+keyID, nil, true); code != http.StatusOK {
		t.Fatalf("delete edge api key expected 200, got %d %v", code, delOut)
	}

	// 10. JWT HS256 secret sync MUST NOT echo plaintext secret back even though mock priv returns it.
	code, hdr, rawSync, syncOut := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/litehttpd/edge-auth/jwt-secrets", map[string]any{
		"secret_id": "main",
		"secret":    secretPlain,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("sync jwt secret expected 200, got %d %v", code, syncOut)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on jwt secret sync, got %q", hdr.Get("Cache-Control"))
	}
	if strings.Contains(string(rawSync), secretPlain) {
		t.Fatalf("jwt secret sync response leaked plaintext secret: %s", string(rawSync))
	}
	if syncOut["sha256"] != v3TestSHA2 || syncOut["secret_id"] != "main" {
		t.Fatalf("unexpected jwt secret sync response: %v", syncOut)
	}
	if code, _, _, _ := admin.doJSON(http.MethodDelete, "/api/v1/sites/site001/litehttpd/edge-auth/jwt-secrets/main", nil, true); code != http.StatusOK {
		t.Fatalf("delete jwt secret expected 200, got %d", code)
	}

	// 11. ESI security PUT/GET and path traversal rejection.
	if code, _, _, _ := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/esi-security", litehttpd.ESISecurityConfig{
		Enabled: true, IncludeAllowPrefix: "../etc",
	}, true); code != http.StatusBadRequest {
		t.Fatalf("invalid esi include_allow_prefix expected 400, got %d", code)
	}
	code, _, _, esiOut := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/esi-security", litehttpd.ESISecurityConfig{
		Enabled:               true,
		EsiEnable:             false,
		RequireResponseHeader: true,
		IncludeAllowPrefix:    "/esi/",
	}, true)
	if code != http.StatusOK {
		t.Fatalf("esi-security PUT expected 200, got %d %v", code, esiOut)
	}
	if block, _ := esiOut["rendered_block"].(string); !strings.Contains(block, "EsiEnable Off") || !strings.Contains(block, "EsiIncludeAllowPrefix /esi/") {
		t.Fatalf("unexpected esi rendered_block: %q", block)
	}

	// 12. Multi-backend Reverse Proxy POST/PUT, tenant isolation & rollback.
	// 12a. Non-admin tenant multi-backend mixing own port (29101) + arbitrary port (4102) -> 403 Forbidden.
	if code, _, _, _ := tenant.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
		"name":        "tenantmix",
		"path_prefix": "/mix",
		"backends": []map[string]any{
			{"addr": "127.0.0.1:29101", "weight": 1, "enabled": true},
			{"addr": "127.0.0.1:4102", "weight": 1, "enabled": true},
		},
	}, true); code != http.StatusForbidden {
		t.Fatalf("tenant mixed multi-backend expected 403, got %d", code)
	}
	// 12b. Non-admin tenant with only own registered Node port -> 201 Created.
	if code, _, _, _ := tenant.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
		"name":        "tenantown",
		"path_prefix": "/own",
		"backends": []map[string]any{
			{"addr": "127.0.0.1:29101", "weight": 1, "enabled": true},
		},
	}, true); code != http.StatusCreated {
		t.Fatalf("tenant own node port proxy expected 201, got %d", code)
	}
	// 12c. Admin > 8 backends -> 400.
	tooMany := make([]map[string]any, 9)
	for i := range tooMany {
		tooMany[i] = map[string]any{"addr": fmt.Sprintf("127.0.0.1:%d", 4200+i), "weight": 1, "enabled": true}
	}
	if code, _, _, _ := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
		"name": "toomany", "path_prefix": "/many", "backends": tooMany,
	}, true); code != http.StatusBadRequest {
		t.Fatalf(">8 backends expected 400, got %d", code)
	}
	// 12d. Admin reserved/foreign port inside backend[1] -> 400.
	for _, badAddr := range []string{"127.0.0.1:7080", "127.0.0.1:29202"} {
		if code, _, _, _ := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
			"name": "badbe", "path_prefix": "/badbe",
			"backends": []map[string]any{
				{"addr": "127.0.0.1:4101", "weight": 1, "enabled": true},
				{"addr": badAddr, "weight": 1, "enabled": true},
			},
		}, true); code != http.StatusBadRequest {
			t.Fatalf("admin reserved/foreign backend %s expected 400, got %d", badAddr, code)
		}
	}
	// 12e. Admin ai-chat profile auto-sets streaming=true, init_timeout=300, upstream_addr=backends[0].addr.
	code, _, _, createOut := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
		"name":         "aichat",
		"path_prefix":  "/ai",
		"profile":      "ai-chat",
		"strip_prefix": true,
		"backends": []map[string]any{
			{"addr": "127.0.0.1:4101", "weight": 2, "enabled": true},
			{"addr": "127.0.0.1:4102", "weight": 1, "enabled": true},
		},
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("create ai-chat multi-backend proxy expected 201, got %d %v", code, createOut)
	}
	proxyID := int64(createOut["id"].(float64))
	stored, err := st.GetSiteProxy(ctx, "site001", proxyID)
	if err != nil || stored == nil {
		t.Fatalf("load created proxy failed: %+v %v", stored, err)
	}
	if stored.Profile != "ai-chat" || !stored.Streaming || stored.InitTimeout != 300 || !stored.StripPrefix || stored.UpstreamAddr != "127.0.0.1:4101" {
		t.Fatalf("unexpected normalized proxy stored: %+v", stored)
	}

	// 12f. PUT update succeeds when reconcile passes.
	code, _, _, updOut := admin.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", proxyID), map[string]any{
		"name":         "aichat",
		"path_prefix":  "/ai",
		"profile":      "websocket",
		"init_timeout": 120,
		"strip_prefix": false,
		"backends": []map[string]any{
			{"addr": "127.0.0.1:4103", "weight": 1, "enabled": true},
		},
	}, true)
	if code != http.StatusOK {
		t.Fatalf("PUT proxy update expected 200, got %d %v", code, updOut)
	}
	afterUpd, _ := st.GetSiteProxy(ctx, "site001", proxyID)
	if afterUpd.Profile != "websocket" || !afterUpd.WebSocket || afterUpd.InitTimeout != 120 || afterUpd.StripPrefix || afterUpd.UpstreamAddr != "127.0.0.1:4103" {
		t.Fatalf("unexpected updated proxy: %+v", afterUpd)
	}

	// 12f2. PUT update preserves existing extra_headers and disabled state when omitted from payload.
	disabledFalse := false
	customHeaders := map[string]string{"X-Custom-Auth": "keep-me"}
	code, _, _, _ = admin.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", proxyID), map[string]any{
		"name":          "aichat",
		"path_prefix":   "/ai",
		"profile":       "websocket",
		"upstream_addr": "127.0.0.1:4103",
		"init_timeout":  120,
		"extra_headers": customHeaders,
		"enabled":       disabledFalse,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("PUT set extra_headers + enabled=false expected 200, got %d", code)
	}
	// Now update init_timeout only (omit extra_headers and enabled).
	code, _, _, _ = admin.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", proxyID), map[string]any{
		"name":          "aichat",
		"path_prefix":   "/ai",
		"profile":       "websocket",
		"upstream_addr": "127.0.0.1:4103",
		"init_timeout":  180,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("PUT partial preserve expected 200, got %d", code)
	}
	preserved, _ := st.GetSiteProxy(ctx, "site001", proxyID)
	if preserved.Enabled || !strings.Contains(preserved.ExtraHeadersJSON, "X-Custom-Auth") || preserved.InitTimeout != 180 {
		t.Fatalf("expected extra_headers and enabled=false preserved, got %+v", preserved)
	}
	// Explicitly passing empty extra_headers {} clears headers; re-enabling sets enabled=true.
	code, _, _, _ = admin.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", proxyID), map[string]any{
		"name":          "aichat",
		"path_prefix":   "/ai",
		"profile":       "websocket",
		"upstream_addr": "127.0.0.1:4103",
		"init_timeout":  120,
		"extra_headers": map[string]string{},
		"enabled":       true,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("PUT explicit clear extra_headers expected 200, got %d", code)
	}
	cleared, _ := st.GetSiteProxy(ctx, "site001", proxyID)
	if !cleared.Enabled || cleared.ExtraHeadersJSON != "{}" {
		t.Fatalf("expected cleared headers and enabled=true, got %+v", cleared)
	}

	// 12g. PUT update rolls back DB row on reconcileSiteVhost failure (502).
	siteMgr.mu.Lock()
	siteMgr.reconcileErr = errors.New("simulated reload failure")
	siteMgr.mu.Unlock()
	if code, _, _, _ := admin.doJSON(http.MethodPut, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", proxyID), map[string]any{
		"name":          "aichat-broken",
		"path_prefix":   "/ai2",
		"profile":       "ai-inference",
		"upstream_addr": "127.0.0.1:4199",
	}, true); code != http.StatusBadGateway {
		t.Fatalf("PUT proxy with reconcile failure expected 502, got %d", code)
	}
	rolledBack, _ := st.GetSiteProxy(ctx, "site001", proxyID)
	if rolledBack.Name != "aichat" || rolledBack.PathPrefix != "/ai" || rolledBack.Profile != "websocket" || rolledBack.UpstreamAddr != "127.0.0.1:4103" {
		t.Fatalf("proxy update was not rolled back cleanly: %+v", rolledBack)
	}

	// 12h. POST create deletes inserted row on reconcileSiteVhost failure (502).
	beforeList, _ := st.ListSiteProxies(ctx, "site001")
	if code, _, _, _ := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
		"name": "failcreate", "path_prefix": "/fail", "upstream_addr": "127.0.0.1:4188",
	}, true); code != http.StatusBadGateway {
		t.Fatalf("POST proxy with reconcile failure expected 502, got %d", code)
	}
	afterList, _ := st.ListSiteProxies(ctx, "site001")
	if len(afterList) != len(beforeList) {
		t.Fatalf("failed proxy create leaked DB row: before=%d after=%d", len(beforeList), len(afterList))
	}
	siteMgr.mu.Lock()
	siteMgr.reconcileErr = nil
	siteMgr.mu.Unlock()

	// 13. 3-Way SSL Diagnose domain ownership guard.
	if code, _, _, _ := tenant.doJSON(http.MethodPost, "/api/v1/sites/site001/ssl/diagnose", map[string]any{"domain": "other.example.com"}, true); code != http.StatusBadRequest {
		t.Fatalf("diagnose foreign domain expected 400, got %d", code)
	}
	if code, _, _, _ := tenant.doJSON(http.MethodPost, "/api/v1/sites/site004/ssl/diagnose", nil, true); code != http.StatusForbidden {
		t.Fatalf("tenant diagnose foreign site expected 403, got %d", code)
	}
	code, _, _, diagMain := tenant.doJSON(http.MethodPost, "/api/v1/sites/site001/ssl/diagnose", nil, true)
	if code != http.StatusOK || diagMain["domain"] != "v3.example.com" {
		t.Fatalf("diagnose default main domain expected 200 v3.example.com, got %d %v", code, diagMain)
	}
	code, _, _, diagAlias := tenant.doJSON(http.MethodPost, "/api/v1/sites/site001/ssl/diagnose", map[string]any{"domain": "www.v3.example.com"}, true)
	if code != http.StatusOK || diagAlias["domain"] != "www.v3.example.com" {
		t.Fatalf("diagnose alias domain expected 200 www.v3.example.com, got %d %v", code, diagAlias)
	}

	// 14. Regression tests (Codex R2 & Pi S2/S3):
	// 14a. mapLitehttpdErr maps ErrConflict -> 409 and ErrModSecDetectionOnlyBlocked -> 400.
	if code, _ := mapLitehttpdErr(fmt.Errorf("cas failed: %w", litehttpd.ErrConflict)); code != http.StatusConflict {
		t.Fatalf("mapLitehttpdErr(ErrConflict) expected 409, got %d", code)
	}
	if code, _ := mapLitehttpdErr(litehttpd.ErrModSecDetectionOnlyBlocked); code != http.StatusBadRequest {
		t.Fatalf("mapLitehttpdErr(ErrModSecDetectionOnlyBlocked) expected 400, got %d", code)
	}

	// 14b. BotChallenge CAS conflict returns 409.
	mp.mu.Lock()
	mp.htaccessErr = fmt.Errorf("write failed: %w", litehttpd.ErrConflict)
	mp.mu.Unlock()
	if code, _, _, bcOut := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/bot-challenge", litehttpd.BotChallengeConfig{
		Enabled: true,
	}, true); code != http.StatusConflict {
		t.Fatalf("bot-challenge CAS conflict expected 409, got %d %v", code, bcOut)
	}
	mp.mu.Lock()
	mp.htaccessErr = nil
	mp.mu.Unlock()

	// 14c. EdgeAuth GET exposes version; PUT with stale expected_version returns 409; valid version returns 200.
	code, _, _, eaGet := admin.doJSON(http.MethodGet, "/api/v1/sites/site001/litehttpd/edge-auth", nil, false)
	if code != http.StatusOK {
		t.Fatalf("GET edge-auth expected 200, got %d %v", code, eaGet)
	}
	eaVer, _ := eaGet["version"].(string)
	if eaVer == "" {
		t.Fatalf("GET edge-auth missing non-empty version field: %v", eaGet)
	}
	if code, _, _, eaConflict := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", map[string]any{
		"enabled":          true,
		"expected_version": "0000000000000000000000000000000000000000000000000000000000000000",
	}, true); code != http.StatusConflict {
		t.Fatalf("PUT edge-auth stale expected_version expected 409, got %d %v", code, eaConflict)
	}
	if code, _, _, eaOK := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/litehttpd/edge-auth", map[string]any{
		"enabled":          false,
		"expected_version": eaVer,
	}, true); code != http.StatusOK {
		t.Fatalf("PUT edge-auth matching expected_version expected 200, got %d %v", code, eaOK)
	} else if newVer, _ := eaOK["version"].(string); newVer == "" {
		t.Fatalf("PUT edge-auth missing version in response: %v", eaOK)
	}

	// 14d. Disabled backend in proxy request MUST still be validated (reject non-loopback & aligned reserved port).
	for _, badDisabled := range []string{"169.254.169.254:80", "127.0.0.1:2375", "127.0.0.1:11211"} {
		if code, _, _, out := admin.doJSON(http.MethodPost, "/api/v1/sites/site001/proxies", map[string]any{
			"name":        "baddisabled",
			"path_prefix": "/baddis",
			"backends": []map[string]any{
				{"addr": "127.0.0.1:4101", "weight": 1, "enabled": true},
				{"addr": badDisabled, "weight": 1, "enabled": false},
			},
		}, true); code != http.StatusBadRequest {
			t.Fatalf("disabled backend %s expected 400, got %d %v", badDisabled, code, out)
		}
	}

	// 14e. handleSSLForceHTTPS preserves non-boolean feature_flags (e.g. modsec_resp_body_limit).
	if err := st.UpdateSiteFeatureFlags(ctx, "site001", `{"modsec_resp_body_limit":131072,"tls_redirect":false}`); err != nil {
		t.Fatal(err)
	}
	if code, _, _, out := admin.doJSON(http.MethodPut, "/api/v1/sites/site001/ssl/force-https", map[string]any{"enabled": true}, true); code != http.StatusOK {
		t.Fatalf("PUT force-https expected 200, got %d %v", code, out)
	}
	updatedSite, err := st.GetSite(ctx, "site001")
	if err != nil || updatedSite == nil {
		t.Fatalf("load site001 after force-https failed: %v", err)
	}
	var gotFlags map[string]any
	if err := json.Unmarshal([]byte(updatedSite.FeatureFlags), &gotFlags); err != nil {
		t.Fatalf("parse updated feature_flags: %v (%s)", err, updatedSite.FeatureFlags)
	}
	if gotFlags["tls_redirect"] != true {
		t.Fatalf("expected tls_redirect=true, got %v", gotFlags)
	}
	if limit, ok := gotFlags["modsec_resp_body_limit"].(float64); !ok || limit != 131072 {
		t.Fatalf("expected modsec_resp_body_limit=131072 preserved, got %v", gotFlags)
	}

	// 14f. handleProxyDelete rolls back DB row and returns 502 when reconcile fails.
	beforeDel, _ := st.ListSiteProxies(ctx, "site001")
	if len(beforeDel) == 0 {
		t.Fatal("expected at least one existing proxy for delete rollback test")
	}
	targetProxy := beforeDel[0]
	siteMgr.mu.Lock()
	siteMgr.reconcileErr = errors.New("simulated delete reconcile failure")
	siteMgr.mu.Unlock()
	if code, _, _, out := admin.doJSON(http.MethodDelete, fmt.Sprintf("/api/v1/sites/site001/proxies/%d", targetProxy.ID), nil, true); code != http.StatusBadGateway {
		t.Fatalf("DELETE proxy with reconcile failure expected 502, got %d %v", code, out)
	}
	afterDel, _ := st.ListSiteProxies(ctx, "site001")
	if len(afterDel) != len(beforeDel) {
		t.Fatalf("failed proxy delete did not restore DB row: before=%d after=%d", len(beforeDel), len(afterDel))
	}
	foundRestored := false
	for _, p := range afterDel {
		if p.Name == targetProxy.Name && p.PathPrefix == targetProxy.PathPrefix && p.UpstreamAddr == targetProxy.UpstreamAddr {
			foundRestored = true
			break
		}
	}
	if !foundRestored {
		t.Fatalf("restored proxy row missing expected fields (%+v): got %+v", targetProxy, afterDel)
	}
	siteMgr.mu.Lock()
	siteMgr.reconcileErr = nil
	siteMgr.mu.Unlock()
}
