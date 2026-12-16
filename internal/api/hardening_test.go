package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/store"
)

func (c *apiClient) login(username, password string) {
	c.t.Helper()
	code, body := c.post("/api/v1/auth/login", map[string]string{"username": username, "password": password}, false)
	if code != http.StatusOK {
		c.t.Fatalf("login(%s) expected 200, got %d: %v", username, code, body)
	}
	if tok, ok := body["csrf_token"].(string); ok {
		c.csrf = tok
	}
}

func createRoleUser(t *testing.T, st *store.Store, roleName, username, password string, mustChange bool) int64 {
	t.Helper()
	ctx := context.Background()
	roleID, err := st.GetRoleIDByName(ctx, roleName)
	if err != nil {
		t.Fatalf("role %s: %v", roleName, err)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := st.InsertUser(ctx, store.User{
		Username: username, PasswordHash: hash, RoleID: roleID,
		MustChangePassword: mustChange, Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	return uid
}

// TestHardeningP02StagingCrossTenantIDOR verifies DELETE /api/v1/sites/{siteB}/staging/{envA}
// is strictly scoped to production_site_id and returns 404 without deleting envA.
func TestHardeningP02StagingCrossTenantIDOR(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()

	userA := createRoleUser(t, st, "user", "tenant_a", "StrongPassA!1234", false)
	userB := createRoleUser(t, st, "user", "tenant_b", "StrongPassB!1234", false)

	_ = st.InsertSite(ctx, store.Site{ID: "sitea001", Name: "a.example.com", LinuxUser: "www-sitea001", Status: "active", UserID: sql.NullInt64{Int64: userA, Valid: true}})
	_ = st.InsertSite(ctx, store.Site{ID: "siteastg", Name: "stg.a.example.com", LinuxUser: "www-siteastg", Status: "active", UserID: sql.NullInt64{Int64: userA, Valid: true}})
	_ = st.InsertSite(ctx, store.Site{ID: "siteb001", Name: "b.example.com", LinuxUser: "www-siteb001", Status: "active", UserID: sql.NullInt64{Int64: userB, Valid: true}})
	if err := st.InsertStagingEnvironment(ctx, &store.StagingEnvironment{
		ID:               "stg-env-a",
		ProductionSiteID: "sitea001",
		StagingSiteID:    "siteastg",
		Status:           "active",
	}); err != nil {
		t.Fatal(err)
	}

	cB := newClient(t, ts.URL)
	cB.login("tenant_b", "StrongPassB!1234")

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/sites/siteb001/staging/stg-env-a", nil)
	req.Header.Set("X-CSRF-Token", cB.csrf)
	resp, err := cB.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant staging DELETE expected 404, got %d", resp.StatusCode)
	}
	// Verify tenant A's staging record still exists.
	if env, err := st.GetStagingEnvironment(ctx, "stg-env-a"); err != nil || env == nil {
		t.Fatalf("tenant A staging environment was deleted by tenant B! err=%v", err)
	}
}

// TestHardeningP04SettingsAdminOnlyAndSecretEncryption verifies non-admins receive 403
// on /api/v1/settings and captcha_secret is encrypted at rest and never echoed in GET.
func TestHardeningP04SettingsAdminOnlyAndSecretEncryption(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()

	createAdmin(t, st, "rootadmin", "AdminPass!123456")
	createRoleUser(t, st, "user", "normaluser", "UserPass!123456", false)

	cUser := newClient(t, ts.URL)
	cUser.login("normaluser", "UserPass!123456")

	// Non-admin GET & POST must return 403.
	if stCode, _ := cUser.get("/api/v1/settings"); stCode != http.StatusForbidden {
		t.Fatalf("non-admin GET /api/v1/settings expected 403, got %d", stCode)
	}
	if stCode, _ := cUser.post("/api/v1/settings", map[string]any{"captcha_provider": "turnstile"}, true); stCode != http.StatusForbidden {
		t.Fatalf("non-admin POST /api/v1/settings expected 403, got %d", stCode)
	}

	// Admin saves captcha_secret -> stored encrypted, GET returns has_captcha_secret=true and NO plaintext.
	cAdmin := newClient(t, ts.URL)
	cAdmin.login("rootadmin", "AdminPass!123456")
	if stCode, _ := cAdmin.post("/api/v1/settings", map[string]any{
		"captcha_provider": "turnstile",
		"captcha_sitekey":  "pub-123",
		"captcha_secret":   "super-secret-key-xyz",
	}, true); stCode != http.StatusOK {
		t.Fatalf("admin POST /api/v1/settings expected 200, got %d", stCode)
	}

	storedRaw, _, err := st.GetSetting(ctx, "captcha_secret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedRaw, "enc2:") || strings.Contains(storedRaw, "super-secret-key-xyz") {
		t.Fatalf("captcha_secret not encrypted at rest: %q", storedRaw)
	}

	stCode, body := cAdmin.get("/api/v1/settings")
	if stCode != http.StatusOK {
		t.Fatalf("admin GET /api/v1/settings expected 200, got %d", stCode)
	}
	if body["has_captcha_secret"] != true {
		t.Fatalf("expected has_captcha_secret=true, got %v", body["has_captcha_secret"])
	}
	if _, leaked := body["captcha_secret"]; leaked {
		t.Fatalf("captcha_secret plaintext leaked in GET /api/v1/settings: %v", body["captcha_secret"])
	}
}

// TestHardeningP13UploadIDTraversalAndSiteBinding verifies upload_id traversal is rejected
// and uploads cannot be hijacked by another tenant.
func TestHardeningP13UploadIDTraversalAndSiteBinding(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	userA := createRoleUser(t, st, "user", "up_a", "StrongPassA!1234", false)
	userB := createRoleUser(t, st, "user", "up_b", "StrongPassB!1234", false)
	_ = st.InsertSite(ctx, store.Site{ID: "site1", Name: "one.test", LinuxUser: "www-site1", Status: "active", UserID: sql.NullInt64{Int64: userA, Valid: true}})
	_ = st.InsertSite(ctx, store.Site{ID: "site2", Name: "two.test", LinuxUser: "www-site2", Status: "active", UserID: sql.NullInt64{Int64: userB, Valid: true}})

	cA := newClient(t, ts.URL)
	cA.login("up_a", "StrongPassA!1234")
	cB := newClient(t, ts.URL)
	cB.login("up_b", "StrongPassB!1234")

	// Path traversal in upload_id must be rejected with 400.
	if stCode, _ := cA.post("/api/v1/upload/chunk", map[string]any{
		"upload_id": "../../evil", "index": 0, "data_b64": "eA==",
	}, true); stCode != http.StatusBadRequest {
		t.Fatalf("traversal upload_id expected 400, got %d", stCode)
	}

	// Init upload on site1 by tenant A, then tenant B tries to append chunk -> must be rejected (403).
	stCode, initBody := cA.post("/api/v1/upload/init", map[string]any{
		"site_id": "site1", "dir": "public_html", "file_name": "hello.txt", "total_size": 5,
	}, true)
	if stCode != http.StatusOK {
		t.Fatalf("upload init expected 200, got %d: %v", stCode, initBody)
	}
	upID, _ := initBody["upload_id"].(string)
	if upID == "" {
		t.Fatalf("missing upload_id in init response: %v", initBody)
	}
	if stCode, _ := cB.post("/api/v1/upload/chunk", map[string]any{
		"upload_id": upID, "index": 0, "data_b64": "aGVsbG8=",
	}, true); stCode != http.StatusForbidden {
		t.Fatalf("cross-tenant upload chunk expected 403, got %d", stCode)
	}
}

// TestHardeningP15DisabledUserPATRejected verifies disabling a user immediately invalidates their PAT.
func TestHardeningP15DisabledUserPATRejected(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	uid := createRoleUser(t, st, "user", "patuser", "PatUserPass!1234", false)

	c := newClient(t, ts.URL)
	c.login("patuser", "PatUserPass!1234")
	stCode, patBody := c.post("/api/v1/auth/pat", map[string]any{"name": "ci-bot"}, true)
	if stCode != http.StatusCreated && stCode != http.StatusOK {
		t.Fatalf("create PAT expected 200/201, got %d: %v", stCode, patBody)
	}
	rawPAT, _ := patBody["token"].(string)
	if rawPAT == "" {
		t.Fatalf("empty PAT token")
	}

	// Active user PAT succeeds.
	req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req1.Header.Set("Authorization", "Bearer "+rawPAT)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("active PAT expected 200, got %d", resp1.StatusCode)
	}

	// Disable user -> PAT MUST immediately fail with 401.
	if err := st.UpdateUserStatus(ctx, uid, "disabled"); err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req2.Header.Set("Authorization", "Bearer "+rawPAT)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled user PAT expected 401, got %d", resp2.StatusCode)
	}
}

// TestHardeningP16TrustedProxiesClientIP verifies X-Forwarded-For is ignored from untrusted peers
// and honored only from configured TrustedProxies.
func TestHardeningP16TrustedProxiesClientIP(t *testing.T) {
	cfg := config.Default()
	srv := New(Deps{Cfg: cfg})

	// Untrusted peer attempting to spoof loopback IP.
	reqUntrusted, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.42:54321"
	reqUntrusted.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := srv.resolveClientIP(reqUntrusted); got != "198.51.100.42" {
		t.Fatalf("untrusted peer XFF spoof not ignored: got %q, want 198.51.100.42", got)
	}

	// Trusted loopback proxy forwarding real client IP.
	reqTrusted, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:54321"
	reqTrusted.Header.Set("X-Forwarded-For", "203.0.113.9, 127.0.0.1")
	if got := srv.resolveClientIP(reqTrusted); got != "203.0.113.9" {
		t.Fatalf("trusted proxy XFF not resolved: got %q, want 203.0.113.9", got)
	}
}

// TestHardeningP113GitWebhookHMACAndReplay verifies unsigned webhooks are rejected (401),
// valid HMAC-SHA256 webhooks succeed (200), and duplicate delivery IDs are rejected (409).
func TestHardeningP113GitWebhookHMACAndReplay(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	_ = st.InsertSite(ctx, store.Site{ID: "gitsite1", Name: "git.test", LinuxUser: "www-gitsite1", Status: "active"})
	secret := "0123456789abcdef0123456789abcdef"
	if err := st.UpsertGitDeployment(ctx, &store.GitDeployment{
		ID: "gd1", SiteID: "gitsite1", RepoURL: "https://github.com/org/repo.git",
		Branch: "main", DeployPath: "public_html", WebhookSecret: secret, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"ref":"refs/heads/main"}`)
	url := ts.URL + "/api/v1/webhooks/git/" + secret

	// 1. Missing signature -> 401.
	resp1, err := http.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned webhook expected 401, got %d", resp1.StatusCode)
	}

	// 2. Valid HMAC-SHA256 signature -> 200.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req2, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Hub-Signature-256", sig)
	req2.Header.Set("X-GitHub-Delivery", "deliv-1001")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("signed webhook expected 200, got %d", resp2.StatusCode)
	}

	// 3. Replaying same delivery ID -> 409 Conflict.
	req3, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("X-Hub-Signature-256", sig)
	req3.Header.Set("X-GitHub-Delivery", "deliv-1001")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusConflict {
		t.Fatalf("replayed delivery ID expected 409, got %d", resp3.StatusCode)
	}
}

// TestHardeningCSRFEnforcedOnMustChangePassword verifies MustChangePassword users
// still require a valid X-CSRF-Token on POST /api/v1/auth/change-password.
func TestHardeningCSRFEnforcedOnMustChangePassword(t *testing.T) {
	ts, st, _ := testServer(t)
	createRoleUser(t, st, "admin", "newadmin", "TempPass!123456", true)

	c := newClient(t, ts.URL)
	stCode, _ := c.post("/api/v1/auth/login", map[string]any{"username": "newadmin", "password": "TempPass!123456"}, false)
	if stCode != http.StatusOK {
		t.Fatalf("login expected 200, got %d", stCode)
	}

	// Without CSRF header -> 403!
	stCode, _ = c.post("/api/v1/auth/change-password", map[string]any{
		"current_password": "TempPass!123456",
		"new_password":     "BrandNewPass!123456",
	}, false)
	if stCode != http.StatusForbidden {
		t.Fatalf("change-password without CSRF expected 403, got %d", stCode)
	}

	// Also verify MFA disable fails without password/code (requires re-auth).
	createAdmin(t, st, "mfaadmin", "AdminPass!123456")
	c2 := newClient(t, ts.URL)
	c2.login("mfaadmin", "AdminPass!123456")
	stCode, raw := c2.post("/api/v1/auth/mfa/disable", map[string]any{}, true)
	if stCode != http.StatusBadRequest {
		b, _ := json.Marshal(raw)
		t.Fatalf("mfa disable without password expected 400, got %d (%s)", stCode, string(b))
	}
}

// TestZCodeP02LargeUploadChunkAndSettingsGuards covers ZCode review fixes:
// - Z-P0-2: >1 MiB chunked upload (2 MiB payload -> ~2.7 MiB base64 JSON) succeeds cleanly.
// - Live-VM Catch 1: clearing captcha_provider while captcha_secret remains stored does NOT lock out logins.
// - Z-S3-P2-4: ols_url rejects javascript: XSS URIs and accepts valid https:// URLs.
// - Z-S3-P1-1 & Z-S2-P1-5: Cloudflare disconnect clears stored token & duplicate zone_id across sites returns 409.
// - Z-S2-P1-7: CDN origin purge returns honest 501 Not Implemented.
// - Z-S2-P1-6: secret-free POST /api/v1/sites/{id}/webhooks/git authenticates via HMAC without putting secret in URL.
func TestZCodeP02LargeUploadChunkAndSettingsGuards(t *testing.T) {
	ts, st, sitesRoot := testServer(t)
	ctx := context.Background()
	createAdmin(t, st, "zadmin", "AdminPass!123456")

	siteHome := filepath.Join(sitesRoot, "zsite01", "home")
	if err := os.MkdirAll(siteHome, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = st.InsertSite(ctx, store.Site{ID: "zsite01", Name: "z1.test", LinuxUser: "www-zsite01", HomeDir: siteHome, Status: "active"})
	_ = st.InsertSite(ctx, store.Site{ID: "zsite02", Name: "z2.test", LinuxUser: "www-zsite02", HomeDir: filepath.Join(sitesRoot, "zsite02", "home"), Status: "active"})

	c := newClient(t, ts.URL)
	c.login("zadmin", "AdminPass!123456")

	// 1. Z-P0-2: 2 MiB chunk upload (> 1 MiB decodeBody ceiling) must succeed!
	payload := bytes.Repeat([]byte("A"), 2<<20)
	sum := sha256.Sum256(payload)
	stCode, initResp := c.post("/api/v1/upload/init", map[string]any{
		"site_id": "zsite01", "dir": ".", "file_name": "big2m.bin", "total_size": len(payload),
	}, true)
	if stCode != http.StatusOK {
		t.Fatalf("upload init expected 200, got %d (%v)", stCode, initResp)
	}
	upID, _ := initResp["upload_id"].(string)
	stCode, chunkResp := c.post("/api/v1/upload/chunk", map[string]any{
		"upload_id": upID, "index": 0,
		"data_b64": base64.StdEncoding.EncodeToString(payload),
		"sha256":   hex.EncodeToString(sum[:]),
	}, true)
	if stCode != http.StatusOK {
		t.Fatalf("2 MiB upload chunk expected 200, got %d (%v)", stCode, chunkResp)
	}
	stCode, finResp := c.post("/api/v1/upload/finalize", map[string]any{"upload_id": upID}, true)
	if stCode != http.StatusOK {
		t.Fatalf("upload finalize expected 200, got %d (%v)", stCode, finResp)
	}
	fi, err := os.Stat(filepath.Join(siteHome, "big2m.bin"))
	if err != nil || fi.Size() != int64(len(payload)) {
		t.Fatalf("finalized 2 MiB file missing or wrong size: fi=%v err=%v", fi, err)
	}

	// 2. Z-S3-P2-4: ols_url rejects javascript: URI, accepts https:// URL.
	stCode, _ = c.post("/api/v1/settings", map[string]any{"ols_url": "javascript:alert(1)"}, true)
	if stCode != http.StatusBadRequest {
		t.Fatalf("javascript: ols_url expected 400, got %d", stCode)
	}
	stCode, _ = c.post("/api/v1/settings", map[string]any{"ols_url": "https://127.0.0.1:7080"}, true)
	if stCode != http.StatusOK {
		t.Fatalf("valid https ols_url expected 200, got %d", stCode)
	}

	// 3. Live-VM Catch 1: disable captcha_provider while captcha_secret stays in DB -> fresh login must succeed.
	stCode, _ = c.post("/api/v1/settings", map[string]any{
		"captcha_provider": "turnstile",
		"captcha_secret":   "super-secret-cf-turnstile-key",
	}, true)
	if stCode != http.StatusOK {
		t.Fatalf("save captcha expected 200, got %d", stCode)
	}
	stCode, _ = c.post("/api/v1/settings", map[string]any{"captcha_provider": ""}, true)
	if stCode != http.StatusOK {
		t.Fatalf("disable captcha expected 200, got %d", stCode)
	}
	cFresh := newClient(t, ts.URL)
	stCode, _ = cFresh.post("/api/v1/auth/login", map[string]any{"username": "zadmin", "password": "AdminPass!123456"}, false)
	if stCode != http.StatusOK {
		t.Fatalf("login with disabled captcha_provider and stale captcha_secret expected 200, got %d", stCode)
	}

	// 4. Z-S3-P1-1: Cloudflare disconnect clears stored token.
	stCode, _ = c.post("/api/v1/cloudflare/account", map[string]any{"email": "ops@example.com", "api_token": "cf_token_secret_123456"}, true)
	if stCode != http.StatusOK {
		t.Fatalf("cf account save expected 200, got %d", stCode)
	}
	stCode, _ = c.post("/api/v1/cloudflare/account", map[string]any{"email": "", "api_token": "", "disconnect": true}, true)
	if stCode != http.StatusOK {
		t.Fatalf("cf account disconnect expected 200, got %d", stCode)
	}
	acc, _ := st.GetCloudflareAccount(ctx)
	if acc != nil && (acc.Email != "" || acc.APIToken != "") {
		t.Fatalf("cf account not cleared after disconnect: %+v", acc)
	}

	// 5. Z-S2-P1-5: duplicate Cloudflare zone_id across two sites returns 409 Conflict.
	zoneID := "0123456789abcdef0123456789abcdef"
	stCode, _ = c.post("/api/v1/sites/zsite01/cloudflare", map[string]any{"zone_id": zoneID, "proxy_enabled": true}, true)
	if stCode != http.StatusOK {
		t.Fatalf("bind zone to zsite01 expected 200, got %d", stCode)
	}
	stCode, _ = c.post("/api/v1/sites/zsite02/cloudflare", map[string]any{"zone_id": zoneID, "proxy_enabled": true}, true)
	if stCode != http.StatusConflict {
		t.Fatalf("duplicate zone_id on zsite02 expected 409, got %d", stCode)
	}

	// 6. M6-2: CDN origin purge now delegates to llstack-priv lscache.purge;
	// when Priv is nil (unit test server without helper), it honestly returns 503 Service Unavailable.
	stCode, _ = c.post("/api/v1/sites/zsite01/cdn/purge", map[string]any{"purge_all": true}, true)
	if stCode != http.StatusServiceUnavailable {
		t.Fatalf("cdn origin purge without priv helper expected 503, got %d", stCode)
	}

	// 7. Z-S2-P1-6: secret-free site webhook route POST /api/v1/sites/{id}/webhooks/git.
	gitSecret := "fedcba9876543210fedcba9876543210"
	_ = st.UpsertGitDeployment(ctx, &store.GitDeployment{
		ID: "gd-z1", SiteID: "zsite01", RepoURL: "https://github.com/org/repo.git",
		Branch: "main", DeployPath: "/", WebhookSecret: gitSecret, Status: "active",
	})
	whBody := []byte(`{"ref":"refs/heads/main"}`)
	whURL := ts.URL + "/api/v1/sites/zsite01/webhooks/git"
	respNoSig, err := http.Post(whURL, "application/json", bytes.NewReader(whBody))
	if err != nil {
		t.Fatal(err)
	}
	respNoSig.Body.Close()
	if respNoSig.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned site webhook expected 401, got %d", respNoSig.StatusCode)
	}
	mac := hmac.New(sha256.New, []byte(gitSecret))
	mac.Write(whBody)
	reqSig, _ := http.NewRequest(http.MethodPost, whURL, bytes.NewReader(whBody))
	reqSig.Header.Set("Content-Type", "application/json")
	reqSig.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	reqSig.Header.Set("X-GitHub-Delivery", "z-deliv-1")
	respSig, err := http.DefaultClient.Do(reqSig)
	if err != nil {
		t.Fatal(err)
	}
	respSig.Body.Close()
	if respSig.StatusCode != http.StatusOK {
		t.Fatalf("signed site webhook expected 200, got %d", respSig.StatusCode)
	}
}

func TestSSLRenewEndpointRBAC(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	createAdmin(t, st, "ssladmin", "AdminPass!123456")
	tenantRoleID, err := st.GetRoleIDByName(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	tHash, err := auth.HashPassword("TenantPass!123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertUser(ctx, store.User{
		Username: "ssltenant", PasswordHash: tHash, RoleID: tenantRoleID, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated -> 401
	anon := newClient(t, ts.URL)
	if code, _ := anon.post("/api/v1/sites/site001/ssl/renew", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ssl renew = %d, want 401", code)
	}

	// Non-admin tenant -> 403
	tenant := newClient(t, ts.URL)
	tenant.login("ssltenant", "TenantPass!123456")
	if code, _ := tenant.post("/api/v1/sites/site001/ssl/renew", nil, true); code != http.StatusForbidden {
		t.Fatalf("tenant ssl renew = %d, want 403", code)
	}

	// Admin on missing site -> 400 (or 503 if SSL service nil in minimal testServer)
	admin := newClient(t, ts.URL)
	admin.login("ssladmin", "AdminPass!123456")
	if code, _ := admin.post("/api/v1/sites/nonexistent/ssl/renew", nil, true); code != http.StatusBadRequest && code != http.StatusServiceUnavailable {
		t.Fatalf("admin ssl renew missing site = %d, want 400 or 503", code)
	}

	// ACME account rotate: non-admin -> 403; admin -> 200 or 503 when SSL nil
	if code, _ := tenant.post("/api/v1/ssl/acme-account/rotate", nil, true); code != http.StatusForbidden {
		t.Fatalf("tenant acme rotate = %d, want 403", code)
	}
	if code, _ := admin.post("/api/v1/ssl/acme-account/rotate", nil, true); code != http.StatusOK && code != http.StatusServiceUnavailable && code != http.StatusInternalServerError {
		t.Fatalf("admin acme rotate = %d, unexpected status", code)
	}
}

func TestSystemStatsNonBlocking(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	adminRoleID, _ := st.GetRoleIDByName(ctx, "admin")
	aHash, err := auth.HashPassword("TestPass!123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertUser(ctx, store.User{
		Username: "statsadmin", PasswordHash: aHash, RoleID: adminRoleID, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	admin := newClient(t, ts.URL)
	admin.login("statsadmin", "TestPass!123456")

	// Warm initial sample, then assert cached GET /api/v1/system/stats does not block 1s.
	if code, _ := admin.get("/api/v1/system/stats"); code != http.StatusOK {
		t.Fatalf("warmup system/stats = %d, want 200", code)
	}
	start := time.Now()
	code, body := admin.get("/api/v1/system/stats")
	elapsed := time.Since(start)
	if code != http.StatusOK {
		t.Fatalf("system/stats = %d body=%s, want 200", code, body)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("GET /api/v1/system/stats blocked for %s (want <250ms non-blocking cache)", elapsed)
	}
}

func TestNodeAppPortRangeAndGlobalUniqueness(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	adminRoleID, _ := st.GetRoleIDByName(ctx, "admin")
	aHash, err := auth.HashPassword("TestPass!123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertUser(ctx, store.User{
		Username: "nodeadmin", PasswordHash: aHash, RoleID: adminRoleID, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []store.Site{
		{ID: "sitea", Name: "a.example.test", LinuxUser: "www-sitea", HomeDir: "/srv/llstack/sites/sitea/home", Status: "active", Limits: `{}`, FeatureFlags: `{}`},
		{ID: "siteb", Name: "b.example.test", LinuxUser: "www-siteb", HomeDir: "/srv/llstack/sites/siteb/home", Status: "active", Limits: `{}`, FeatureFlags: `{}`},
	} {
		if err := st.InsertSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	admin := newClient(t, ts.URL)
	admin.login("nodeadmin", "TestPass!123456")

	// Out-of-range port (3000) and space in app_name must be rejected with 400.
	if code, _ := admin.post("/api/v1/sites/sitea/nodejs", map[string]any{
		"app_name": "api", "app_path": "/", "startup_script": "node app.js", "port": 3000, "node_version": "24",
	}, true); code != http.StatusBadRequest {
		t.Fatalf("out-of-range port 3000 = %d, want 400", code)
	}
	if code, _ := admin.post("/api/v1/sites/sitea/nodejs", map[string]any{
		"app_name": "bad name", "app_path": "/", "startup_script": "node app.js", "port": 29050, "node_version": "24",
	}, true); code != http.StatusBadRequest {
		t.Fatalf("space in app_name = %d, want 400", code)
	}

	// Pre-assign port 29050 on sitea -> siteb attempting to steal 29050 must receive 409 Conflict!
	if err := st.InsertNodeApp(ctx, &store.NodeApp{
		ID: "nodea1", SiteID: "sitea", AppName: "api", AppPath: "/",
		StartupScript: "node app.js", Port: 29050, NodeVersion: "24", EnvVars: "{}", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := admin.post("/api/v1/sites/siteb/nodejs", map[string]any{
		"app_name": "api2", "app_path": "/", "startup_script": "node app.js", "port": 29050, "node_version": "24",
	}, true); code != http.StatusConflict {
		t.Fatalf("cross-site duplicate port 29050 = %d, want 409 Conflict", code)
	}
}
