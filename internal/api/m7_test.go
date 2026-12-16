package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/migratev1"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestM7MCPGuardsPanelDomainAndMigrateV1WebUI(t *testing.T) {
	dbDir := t.TempDir()
	dbPath := filepath.Join(dbDir, "api-m7.db")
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

	// Attach a dummy SPA handler to prove /mcp & /mcp/tools NEVER fall through to 200 HTML!
	spaFallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>SPA</html>"))
	})

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cipher: cipher, MasterKey: key,
		Cfg: cfg, Web: spaFallback, Sites: &fakeSiteMgr{},
		Files: fm.New(fm.NewLocalBackend(), au, filepath.ToSlash(t.TempDir())),
		Jobs:  jobs.New(st), Version: "2.0.0-m7",
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	createAdmin(t, st, "admin", "AdminPass!123")
	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")

	// 1. Disabled GET/POST /mcp & GET /mcp/tools MUST return 404 JSON (never 200 SPA HTML!)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/mcp"},
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/mcp/tools"},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		ct := resp.Header.Get("Content-Type")
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(ct, "application/json") {
			t.Fatalf("%s %s when disabled expected 404 JSON, got %d %s", tc.method, tc.path, resp.StatusCode, ct)
		}
	}

	// 2. Scoped MCP PAT creation + Hard Constraint #10 REST isolation
	code, patResp := admin.post("/api/v1/auth/pat", map[string]any{"name": "claude-ro", "scopes": "mcp:read"}, true)
	if code != http.StatusCreated {
		t.Fatalf("create mcp:read PAT expected 201, got %d: %v", code, patResp)
	}
	roTok := patResp["token"].(string)

	// 2a. PAT MUST NOT self-mint another PAT (403)
	mintReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/pat", strings.NewReader(`{"name":"self-mint"}`))
	mintReq.Header.Set("Authorization", "Bearer "+roTok)
	mintResp, _ := http.DefaultClient.Do(mintReq)
	mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusForbidden {
		t.Fatalf("PAT self-minting expected 403, got %d", mintResp.StatusCode)
	}

	// 2b. mcp:read PAT MUST NOT invoke state-changing REST writes or Web Terminal (403)
	restMutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sites", strings.NewReader(`{"domain":"bypass.test"}`))
	restMutReq.Header.Set("Authorization", "Bearer "+roTok)
	restMutResp, _ := http.DefaultClient.Do(restMutReq)
	restMutResp.Body.Close()
	if restMutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mcp:read PAT REST write bypass expected 403, got %d", restMutResp.StatusCode)
	}

	termReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/terminal/sessions", nil)
	termReq.Header.Set("Authorization", "Bearer "+roTok)
	termResp, _ := http.DefaultClient.Do(termReq)
	termResp.Body.Close()
	if termResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mcp:read PAT terminal access expected 403, got %d", termResp.StatusCode)
	}

	// 2c. Enable MCP -> mcp:read PAT works on /mcp initialize & GET /api/v1/mcp/skill.tar.gz works
	code, _ = admin.put("/api/v1/mcp/config", map[string]any{"enabled": true, "allow_write": true}, true)
	if code != http.StatusOK {
		t.Fatalf("enable mcp config expected 200, got %d", code)
	}
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	initReq.Header.Set("Authorization", "Bearer "+roTok)
	initResp, _ := http.DefaultClient.Do(initReq)
	initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || initResp.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("enabled /mcp initialize expected 200 + Mcp-Session-Id, got %d", initResp.StatusCode)
	}

	skillResp, err := admin.client.Get(ts.URL + "/api/v1/mcp/skill.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	gzBytes, _ := io.ReadAll(skillResp.Body)
	skillResp.Body.Close()
	if skillResp.StatusCode != http.StatusOK {
		t.Fatalf("skill.tar.gz expected 200, got %d", skillResp.StatusCode)
	}
	if _, err := gzip.NewReader(bytes.NewReader(gzBytes)); err != nil {
		t.Fatalf("skill.tar.gz not valid gzip: %v", err)
	}

	// 3. M7-a Panel Domain Exclusivity against site domains
	ctx := context.Background()
	_ = st.InsertSite(ctx, store.Site{ID: "web1", Name: "web1.example.com", LinuxUser: "www-web1", HomeDir: "/srv/llstack/sites/web1/home", Status: "active"})
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "web1", Domain: "web1.example.com", Kind: "main"})

	code, _ = admin.put("/api/v1/panel-domain", map[string]any{"domain": "web1.example.com", "https_enabled": false}, true)
	if code != http.StatusConflict {
		t.Fatalf("panel domain colliding with site domain expected 409, got %d", code)
	}
	code, _ = admin.put("/api/v1/panel-domain", map[string]any{"domain": "panel.example.com", "https_enabled": true, "hsts_enabled": true}, true)
	if code != http.StatusOK {
		t.Fatalf("valid panel domain bind expected 200, got %d", code)
	}

	// 4. M7-b v1 Migration Web UI: reject bad magic, run dry-run + apply with zero jwt_secret leak!
	badUpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/migrate-v1/upload", strings.NewReader("not-a-sqlite-file"))
	badUpReq.Header.Set("X-CSRF-Token", admin.csrf)
	badUpResp, _ := admin.client.Do(badUpReq)
	badUpResp.Body.Close()
	if badUpResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-SQLite upload expected 400, got %d", badUpResp.StatusCode)
	}

	// Build a real tiny v1 SQLite database with 1 site and 1 encrypted panel_config value
	v1Secret := "super-sensitive-v1-jwt-secret-NEVER-LOG"
	v1DBPath := filepath.Join(t.TempDir(), "v1.db")
	v1DB, err := sql.Open("sqlite", "file:"+v1DBPath)
	if err != nil {
		t.Fatal(err)
	}
	encVal, _ := migratev1.EncryptV1Format(v1Secret, "cf-token-value")
	_, err = v1DB.Exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT, system_user TEXT, home_dir TEXT, totp_secret TEXT);
		CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INTEGER, domain TEXT UNIQUE, aliases TEXT, doc_root TEXT, php_version TEXT, ssl_enabled BOOLEAN, status TEXT);
		CREATE TABLE db_instances (id INTEGER PRIMARY KEY, user_id INTEGER, engine TEXT, name TEXT, host TEXT, port INTEGER, connection_type TEXT, db_username TEXT, db_password_encrypted TEXT);
		CREATE TABLE cron_jobs (id INTEGER PRIMARY KEY, user_id INTEGER, site_id INTEGER, expression TEXT, command TEXT, enabled BOOLEAN, description TEXT);
		CREATE TABLE wp_instances (id INTEGER PRIMARY KEY, site_id INTEGER, path TEXT, wp_version TEXT);
		CREATE TABLE panel_config (key TEXT PRIMARY KEY, value TEXT);
		INSERT INTO sites (id, user_id, domain, aliases, doc_root, php_version, ssl_enabled, status) VALUES (1, 1, 'migrated-v1.example.com', '', '/var/www/migrated', '8.4', 0, 'active');
		INSERT INTO panel_config (key, value) VALUES ('cf_api_token', ?);
	`, encVal)
	v1DB.Close()
	if err != nil {
		t.Fatal(err)
	}
	v1Bytes, _ := os.ReadFile(v1DBPath)
	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/migrate-v1/upload", bytes.NewReader(v1Bytes))
	upReq.Header.Set("X-CSRF-Token", admin.csrf)
	upResp, _ := admin.client.Do(upReq)
	var upOut map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("v1 upload expected 201, got %d: %v", upResp.StatusCode, upOut)
	}

	code, dryOut := admin.post("/api/v1/migrate-v1/dry-run", map[string]any{
		"upload_id": upOut["upload_id"], "jwt_secret": v1Secret, "skip_conflicts": true,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("v1 dry-run expected 200, got %d: %v", code, dryOut)
	}
	planID := dryOut["plan_id"].(string)
	if dryOut["plan_hash"].(string) == "" {
		t.Fatal("expected non-empty plan_hash")
	}

	// Wrong plan_hash MUST be rejected with 409 (and consumes/clears secret cleanly)
	code, _ = admin.post("/api/v1/migrate-v1/apply", map[string]any{
		"plan_id": planID, "plan_hash": "deadbeef", "confirm": "APPLY-MIGRATE-V1",
	}, true)
	if code != http.StatusConflict {
		t.Fatalf("wrong plan_hash apply expected 409, got %d", code)
	}

	// Re-run dry-run and apply legitimately
	code, dryOut = admin.post("/api/v1/migrate-v1/dry-run", map[string]any{
		"upload_id": upOut["upload_id"], "jwt_secret": v1Secret, "skip_conflicts": true,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("second dry-run expected 200, got %d", code)
	}
	code, appOut := admin.post("/api/v1/migrate-v1/apply", map[string]any{
		"plan_id": dryOut["plan_id"], "plan_hash": dryOut["plan_hash"], "confirm": "APPLY-MIGRATE-V1",
	}, true)
	if code != http.StatusOK {
		t.Fatalf("valid migrate apply expected 200, got %d: %v", code, appOut)
	}

	// Verify ZERO leakage of v1Secret anywhere in audit_logs!
	logs, _ := st.ListAuditLogs(ctx, 200)
	for _, l := range logs {
		if strings.Contains(l.Extra, v1Secret) || strings.Contains(l.Target, v1Secret) {
			t.Fatalf("CRITICAL: v1 jwt_secret leaked into audit_logs row %d!", l.ID)
		}
	}
}
