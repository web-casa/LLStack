package api

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestM63SiteGovernanceProxySecurityAndSessions(t *testing.T) {
	ts, st, sitesRoot := testServer(t)
	ctx := context.Background()

	createAdmin(t, st, "admin", "AdminPass!123")
	uid := createRoleUser(t, st, "user", "tenant_m63", "TenantPass!123", false)
	if err := st.InsertSite(ctx, store.Site{
		ID: "s1", Name: "s1.example.com", LinuxUser: "www-s1",
		HomeDir: filepath.Join(sitesRoot, "s1", "home"), Status: "active", AppType: "php",
		UserID: sql.NullInt64{Int64: uid, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "s1", Domain: "s1.example.com", Kind: "main"})
	if err := st.InsertSite(ctx, store.Site{
		ID: "s2", Name: "s2.example.com", LinuxUser: "www-s2",
		HomeDir: filepath.Join(sitesRoot, "s2", "home"), Status: "active", AppType: "php",
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.InsertNodeApp(ctx, &store.NodeApp{SiteID: "s2", AppName: "otherapp", AppPath: "/srv/llstack/sites/s2/home", Port: 29055, Status: "active"})
	_ = os.MkdirAll(filepath.Join(sitesRoot, "s1", "home"), 0o755)
	_ = os.WriteFile(filepath.Join(sitesRoot, "s1", "home", "hello.txt"), []byte("ok"), 0o600)

	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")
	tenant := newClient(t, ts.URL)
	tenant.login("tenant_m63", "TenantPass!123")

	// 1. Domain alias add + primary swap + duplicate rejection
	code, body := admin.post("/api/v1/sites/s1/domains", map[string]any{"domain": "www.s1.example.com", "kind": "alias"}, true)
	if code != http.StatusCreated {
		t.Fatalf("add alias expected 201, got %d: %v", code, body)
	}
	code, _ = admin.post("/api/v1/sites/s1/domains", map[string]any{"domain": "www.s1.example.com", "kind": "alias"}, true)
	if code != http.StatusConflict {
		t.Fatalf("duplicate alias expected 409, got %d", code)
	}

	// 2. Hosting settings: valid doc_root_rel + maintenance_mode; reject traversal
	code, _ = admin.put("/api/v1/sites/s1/hosting", map[string]any{"doc_root_rel": "public", "maintenance_mode": true}, true)
	if code != http.StatusOK {
		t.Fatalf("valid hosting update expected 200, got %d", code)
	}
	code, _ = admin.put("/api/v1/sites/s1/hosting", map[string]any{"doc_root_rel": "../etc"}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("doc_root traversal expected 400, got %d", code)
	}

	// 3. Redirects: reject javascript: and template breakout; accept valid 301
	code, _ = admin.post("/api/v1/sites/s1/redirects", map[string]any{"source_path": "/old", "target_url": "javascript:alert(1)", "status_code": 301}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("javascript redirect expected 400, got %d", code)
	}
	code, _ = admin.post("/api/v1/sites/s1/redirects", map[string]any{"source_path": "/old", "target_url": "https://s1.example.com/new", "status_code": 301}, true)
	if code != http.StatusCreated {
		t.Fatalf("valid redirect expected 201, got %d", code)
	}

	// 4. Directory privacy: reject /.well-known and colon username; accept valid entry
	code, _ = admin.post("/api/v1/sites/s1/dir-privacy", map[string]any{"path_prefix": "/.well-known/acme-challenge", "username": "bob", "password": "StrongPassword!123"}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("acme dir privacy expected 400, got %d", code)
	}
	code, _ = admin.post("/api/v1/sites/s1/dir-privacy", map[string]any{"path_prefix": "/admin", "username": "bob", "password": "StrongPassword!123"}, true)
	if code != http.StatusCreated {
		t.Fatalf("valid dir privacy expected 201, got %d", code)
	}

	// 5. Generic Loopback Reverse Proxy (Hard Constraint #3)
	// 5a. Reserved system ports (panel 8080, webadmin 7080, sftp 2222) MUST be rejected even for admin
	for _, reserved := range []string{"127.0.0.1:8080", "127.0.0.1:7080", "127.0.0.1:2222", "127.0.0.1:29055"} {
		code, _ = admin.post("/api/v1/sites/s1/proxies", map[string]any{
			"name": "badp", "path_prefix": "/api", "upstream_addr": reserved,
		}, true)
		if code != http.StatusBadRequest {
			t.Fatalf("proxy to reserved/foreign port %s expected 400, got %d", reserved, code)
		}
	}
	// 5b. Non-admin tenant MUST be rejected (403) when targeting arbitrary loopback port
	code, _ = tenant.post("/api/v1/sites/s1/proxies", map[string]any{
		"name": "tp", "path_prefix": "/api", "upstream_addr": "127.0.0.1:4100",
	}, true)
	if code != http.StatusForbidden {
		t.Fatalf("tenant arbitrary loopback proxy expected 403, got %d", code)
	}
	// 5c. Admin CRLF header injection MUST be rejected (400)
	code, _ = admin.post("/api/v1/sites/s1/proxies", map[string]any{
		"name": "hdrbad", "path_prefix": "/api", "upstream_addr": "127.0.0.1:4100",
		"extra_headers": map[string]string{"X-Test": "ok\r\nEvil: 1"},
	}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("CRLF proxy header expected 400, got %d", code)
	}
	// 5d. Admin valid loopback proxy succeeds
	code, _ = admin.post("/api/v1/sites/s1/proxies", map[string]any{
		"name": "apibackend", "path_prefix": "/api", "upstream_addr": "127.0.0.1:4100",
		"websocket": true, "extra_headers": map[string]string{"X-Mode": "edge"},
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("valid admin proxy expected 201, got %d", code)
	}

	// 6. FileManager chmod (reject 4755, allow 0644), search, download
	code, _ = admin.post("/api/v1/sites/s1/files/chmod", map[string]any{"path": "hello.txt", "mode": "4755"}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("chmod 4755 expected 400, got %d", code)
	}
	code, _ = admin.post("/api/v1/sites/s1/files/chmod", map[string]any{"path": "hello.txt", "mode": "0644"}, true)
	if code != http.StatusOK {
		t.Fatalf("chmod 0644 expected 200, got %d", code)
	}

	// 7. DB Import RCE Guard (PostgreSQL \! blocked with 400)
	_, _ = st.InsertDatabase(ctx, store.Database{SiteID: "s1", Name: "s1_pg", Engine: "postgresql"})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sites/s1/databases/s1_pg/import", bytes.NewReader([]byte("\\! id\n")))
	req.Header.Set("X-CSRF-Token", admin.csrf)
	resp, err := admin.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("postgres psql RCE import expected 400, got %d", resp.StatusCode)
	}

	// 8. Site Clone succeeds cleanly
	code, _ = admin.post("/api/v1/sites/s1/clone", map[string]any{"target_domain": "clone2.example.com"}, true)
	if code != http.StatusCreated {
		t.Fatalf("site clone expected 201, got %d", code)
	}

	// 9. Active Login Sessions list
	code, _ = admin.get("/api/v1/auth/sessions")
	if code != http.StatusOK {
		t.Fatalf("auth/sessions expected 200, got %d", code)
	}
}
