package api

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/alerts"
	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/php"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestThreeWayReviewSecurityRegressions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "api-review-fixes.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	au := audit.New(st)
	key, _ := crypto.GenerateKey()
	cipher, _ := crypto.New(key)
	cfg := config.Default()
	cfg.Database.Path = dbPath

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cipher: cipher, MasterKey: key,
		Cfg: cfg, Sites: &fakeSiteMgr{},
		Files: fm.New(fm.NewLocalBackend(), au, filepath.ToSlash(t.TempDir())),
		Jobs:  jobs.New(st), Version: "2.0.0-review",
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx := context.Background()
	createAdmin(t, st, "admin", "AdminPass!123")
	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")

	// Seed a Service Plan with MaxSites=1, CPUQuotaPct=50
	code, planResp := admin.post("/api/v1/plans", map[string]any{
		"name":          "review-starter",
		"disk_mb":       2048,
		"memory_mb":     512,
		"cpu_quota_pct": 50,
		"pids_max":      128,
		"max_sites":     1,
		"max_dbs":       1,
		"allow_nodejs":  false,
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("create plan expected 201, got %d: %v", code, planResp)
	}
	planID := int64(planResp["id"].(float64))

	// Create a non-admin tenant user assigned to that plan
	code, uResp := admin.post("/api/v1/users", map[string]any{
		"username": "revtenant",
		"password": "TenantPass!2026Aa",
		"role":     "user",
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("create tenant expected 201, got %d: %v", code, uResp)
	}
	tenantUser, _ := st.GetUserByUsername(ctx, "revtenant")
	code, _ = admin.put("/api/v1/users/"+strconv.FormatInt(tenantUser.ID, 10), map[string]any{
		"role":    "user",
		"status":  "active",
		"plan_id": planID,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("assign plan to tenant expected 200, got %d", code)
	}
	tenantUser, _ = st.GetUserByID(ctx, tenantUser.ID)

	// 1. DeleteServicePlan MUST reject deleting a plan assigned to users (409 Conflict)
	code, _ = admin.del("/api/v1/plans/"+strconv.FormatInt(planID, 10), true)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 deleting in-use plan, got %d", code)
	}

	// 2. EnforcePlanForSiteCreate caps CPUQuotaPct=50 -> CPUMax="50000" & blocks NodeJS
	req := site.CreateRequest{
		Domain:  "cpucheck.example.com",
		AppType: "php",
		Limits:  site.Limits{CPUMax: "6400000"},
	}
	if err := site.EnforcePlanForSiteCreate(ctx, st, tenantUser, &req); err != nil {
		t.Fatalf("expected valid site under plan, got: %v", err)
	}
	if req.Limits.CPUMax != "50000" {
		t.Fatalf("expected CPUMax capped to 50000 for 50%% quota, got %q", req.Limits.CPUMax)
	}
	nodeReq := site.CreateRequest{Domain: "node.example.com", AppType: "nodejs"}
	if err := site.EnforcePlanForSiteCreate(ctx, st, tenantUser, &nodeReq); err == nil {
		t.Fatal("expected AllowNodeJS=false to reject nodejs site creation")
	}

	// Seed a tenant-owned site
	_ = st.InsertSite(ctx, store.Site{
		ID:        "revsite1",
		Name:      "revsite1.example.com",
		LinuxUser: "www-revsite1",
		HomeDir:   "/srv/llstack/sites/revsite1/home",
		Status:    "active",
		UserID:    sql.NullInt64{Int64: tenantUser.ID, Valid: true},
	})
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "revsite1", Domain: "revsite1.example.com", Kind: "main"})

	// Now tenant has 1/1 sites -> second site MUST be blocked by plan MaxSites
	if err := site.EnforcePlanForSiteCreate(ctx, st, tenantUser, &req); err == nil {
		t.Fatal("expected MaxSites=1 to reject second site")
	}

	// 3. Tenant login -> test RBAC tightenings
	tenant := newClient(t, ts.URL)
	tenant.login("revtenant", "TenantPass!2026Aa")

	// Admin suspends tenant's site -> Tenant MUST NOT be able to self-unsuspend (403)!
	code, _ = admin.post("/api/v1/sites/revsite1/suspend", map[string]any{}, true)
	if code != http.StatusOK {
		t.Fatalf("admin suspend expected 200, got %d", code)
	}
	code, _ = tenant.post("/api/v1/sites/revsite1/resume", map[string]any{}, true)
	if code != http.StatusForbidden {
		t.Fatalf("CRITICAL: suspended tenant must be blocked (403) from self-resuming, got %d", code)
	}
	code, _ = admin.post("/api/v1/sites/revsite1/resume", map[string]any{}, true)
	if code != http.StatusOK {
		t.Fatalf("admin resume expected 200, got %d", code)
	}

	// 4. Restricted mcp:read PAT MUST be blocked (403) on ALL REST GET endpoints (e.g. GET /api/v1/sites)
	code, patResp := admin.post("/api/v1/auth/pat", map[string]any{"name": "strict-mcp-read", "scopes": "mcp:read"}, true)
	if code != http.StatusCreated {
		t.Fatalf("mint mcp:read PAT failed: %d %v", code, patResp)
	}
	mcpReadTok := patResp["token"].(string)
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sites", nil)
	getReq.Header.Set("Authorization", "Bearer "+mcpReadTok)
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: mcp:read PAT must receive 403 on REST GET /api/v1/sites, got %d", resp.StatusCode)
	}

	// 5. Mail DNS check requires strict admin (403 for tenant) and rejects bad selector (400 for admin)
	code, _ = tenant.get("/api/v1/alerts/mail-dns?domain=example.com")
	if code != http.StatusForbidden {
		t.Fatalf("tenant mail-dns expected 403, got %d", code)
	}
	code, _ = admin.get("/api/v1/alerts/mail-dns?domain=example.com&selector=bad..sel!")
	if code != http.StatusBadRequest {
		t.Fatalf("malformed DKIM selector expected 400, got %d", code)
	}

	// 6. User update validates password length BEFORE mutating role/status (zero partial update!)
	code, _ = admin.put("/api/v1/users/"+strconv.FormatInt(tenantUser.ID, 10), map[string]any{
		"role":         "admin",
		"status":       "active",
		"new_password": "short",
	}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("short password expected 400, got %d", code)
	}
	afterUser, _ := st.GetUserByID(ctx, tenantUser.ID)
	afterRole, _ := st.GetRoleName(ctx, afterUser.RoleID)
	if afterRole != "user" {
		t.Fatalf("CRITICAL: failed password validation partially escalated user role to %q!", afterRole)
	}

	// 7. Per-path isolated .htpasswd files in BuildDesiredVhostFromStore
	_, _ = st.UpsertSiteDirAuth(ctx, store.SiteDirAuth{SiteID: "revsite1", PathPrefix: "/private-a", Realm: "Area A", Username: "alice", PasswordHash: "$apr1$12345678$abcdefghijklmnopqrstuv"})
	_, _ = st.UpsertSiteDirAuth(ctx, store.SiteDirAuth{SiteID: "revsite1", PathPrefix: "/private-b", Realm: "Area B", Username: "bob", PasswordHash: "$apr1$87654321$abcdefghijklmnopqrstuv"})
	siteRec, _ := st.GetSite(ctx, "revsite1")
	vh, err := ols.BuildDesiredVhostFromStore(ctx, st, siteRec, ols.DesiredVhostOptions{SitesRoot: "/srv/llstack/sites"})
	if err != nil {
		t.Fatalf("BuildDesiredVhostFromStore failed: %v", err)
	}
	if len(vh.DirAuth) != 2 || vh.DirAuth[0].UserDBPath == vh.DirAuth[1].UserDBPath {
		t.Fatalf("CRITICAL: distinct dir-privacy paths must use distinct htpasswd files, got %+v", vh.DirAuth)
	}

	// 8. MultiPHP strictly protects allow_url_fopen, display_errors, session.cookie_httponly
	for _, k := range []string{"allow_url_fopen", "display_errors", "session.cookie_httponly", "open_basedir", "disable_functions", "expose_php"} {
		if _, err := php.MergeIniPreservingSecurity("allow_url_fopen = Off\ndisplay_errors = Off\n", map[string]string{k: "On"}); err == nil {
			t.Fatalf("CRITICAL: MultiPHP allowed overwriting security directive %q", k)
		}
	}

	// 9. Statement-level SQL import guards & literal DEFINER preservation
	for _, badMaria := range []string{
		"SELECT 1; DROP DATABASE mysql;",
		"/*!50000 USE mysql */;",
		"SELECT 'x' INTO\nOUTFILE '/tmp/pwn.php';",
	} {
		if _, err := db.SanitizeAndValidateMariaDBImport([]byte(badMaria)); err == nil {
			t.Fatalf("CRITICAL: MariaDB import guard missed payload: %q", badMaria)
		}
	}
	safeRow := "INSERT INTO logs VALUES ('user wrote DEFINER=root@localhost in comment');\n"
	sanitized, err := db.SanitizeAndValidateMariaDBImport([]byte(safeRow))
	if err != nil || !strings.Contains(string(sanitized), "DEFINER=root@localhost") {
		t.Fatalf("DEFINER stripping corrupted data row: err=%v out=%q", err, string(sanitized))
	}
	for _, badPG := range []string{
		"COPY t FROM\nPROGRAM 'id';",
		"SELECT 1; \\! id",
	} {
		if err := db.ValidateSafePostgresImport([]byte(badPG)); err == nil {
			t.Fatalf("CRITICAL: Postgres import guard missed payload: %q", badPG)
		}
	}

	// 10. Teredo & ORCHIDv2 blocked by SSRF IP filter
	for _, ipStr := range []string{"2001::1", "2001:10::1", "2001:20::1", "169.254.169.254"} {
		if !alerts.IsBlockedIP(netip.MustParseAddr(ipStr)) {
			t.Fatalf("expected SSRF filter to block %s", ipStr)
		}
	}

	// 11. S3 settings save preserves existing response_header_timeout_sec when omitted
	_ = st.SetSetting(ctx, "s3_response_header_timeout_sec", "45")
	code, s3Res := admin.post("/api/v1/settings/s3", map[string]any{
		"endpoint":   "https://s3.example.com",
		"bucket":     "bkt",
		"region":     "auto",
		"access_key": "AKIA",
		"secret_key": "",
		"enabled":    false,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("clean S3 save expected 200, got %d: %v", code, s3Res)
	}
	gotTO, _, _ := st.GetSetting(ctx, "s3_response_header_timeout_sec")
	if gotTO != "45" {
		t.Fatalf("expected existing s3_response_header_timeout_sec=45 preserved, got %q", gotTO)
	}
}
