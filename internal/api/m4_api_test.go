package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/optimizer"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/wordpress"
)

type m4MockFiles struct{}

func (m4MockFiles) StreamTarGz(_ context.Context, _ string, _, _ []string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	body := "<?php echo 'ok'; ?>"
	_ = tw.WriteHeader(&tar.Header{Name: "index.php", Mode: 0o644, Size: int64(len(body))})
	_, _ = io.WriteString(tw, body)
	_ = tw.Close()
	return gz.Close()
}

type m4MockPriv struct {
	optFiles map[string]string
	wpState  map[string]any
}

func (m *m4MockPriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	if m.optFiles == nil {
		m.optFiles = map[string]string{}
	}
	switch op {
	case "optimizer.read":
		svc, _ := args["service"].(string)
		c, ok := m.optFiles[svc]
		return map[string]any{"service": svc, "target_path": "/etc/llstack/" + svc + ".conf", "exists": ok, "content": c}, nil
	case "optimizer.apply":
		svc, _ := args["service"].(string)
		c, _ := args["content"].(string)
		if strings.TrimSpace(c) == "" {
			delete(m.optFiles, svc)
			return map[string]any{"service": svc, "target_path": "/etc/llstack/" + svc + ".conf", "removed": true, "reloaded": false}, nil
		}
		m.optFiles[svc] = c
		return map[string]any{"service": svc, "target_path": "/etc/llstack/" + svc + ".conf", "removed": false, "reloaded": false}, nil
	case "wp.scan":
		return m.wpState, nil
	case "wp.harden":
		acts, _ := args["actions"].([]string)
		for _, a := range acts {
			switch a {
			case "disallow_file_edit":
				m.wpState["disallow_file_edit"] = true
			case "wp_config_perms":
				m.wpState["wp_config_perms_ok"] = true
				m.wpState["wp_config_mode"] = "0640"
			case "redis_cache":
				m.wpState["redis_cache_configured"] = true
			}
		}
		return map[string]any{"site": args["site"], "applied": acts}, nil
	case "wp.action":
		return map[string]any{"site": args["site"], "raw": "ok"}, nil
	case "redis.status":
		return map[string]any{"available": true, "backend": "valkey", "active": true, "socket_ready": true}, nil
	case "redis.apply":
		siteID, _ := args["site"].(string)
		return map[string]any{"backend": "valkey", "socket_path": "/run/llstack/redis/" + siteID + "/redis.sock", "service": "llstack-redis-" + siteID + ".service"}, nil
	case "litehttpd.confconv":
		conf, _ := args["apache_conf"].(string)
		if strings.Contains(conf, "Include") {
			return nil, errors.New("litehttpd.confconv: Include directives are disallowed")
		}
		return map[string]any{
			"tool":           "/usr/local/lsws/bin/litehttpd-confconv",
			"exit_code":      0,
			"passed":         true,
			"listeners_conf": "listener HTTP {\n  address *:80\n}\n",
			"vhosts_conf":    "virtualHost example_com {\n}\n",
			"vhosts": []map[string]any{
				{"name": "example_com", "vhconf": "docRoot /var/www/html\n"},
			},
		}, nil
	default:
		return nil, errors.New("unexpected mock priv op: " + op)
	}
}

func TestM4APIEndpointsAndTenantIsolation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m4api.db"))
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

	// Create admin + tenant user
	ctx := context.Background()
	createAdmin(t, st, "admin-m4", "AdminPass123456!")
	userRoleID, _ := st.GetRoleIDByName(ctx, "user")
	userHash, _ := auth.HashPassword("TenantPass123456!")
	tenantID, err := st.InsertUser(ctx, store.User{
		Username: "tenant-a", PasswordHash: userHash, RoleID: userRoleID, Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	limits, _ := json.Marshal(site.DefaultLimits())
	_ = st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "a.example.com", LinuxUser: "www-site001",
		HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
		UserID: sql.NullInt64{Int64: tenantID, Valid: true}, FeatureFlags: `{}`, Limits: string(limits),
	})
	_ = st.InsertSite(ctx, store.Site{
		ID: "site002", Name: "b.example.com", LinuxUser: "www-site002",
		HomeDir: "/srv/llstack/sites/site002/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	})

	// Wire M4 services
	bkSvc, err := backup.NewService(st, backup.NewLocalStorage(filepath.Join(t.TempDir(), "backups")), key, m4MockFiles{}, nil, au, 5)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := backup.LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "keys", "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	bkSvc.SetSigner(kr)
	cpMgr := audit.NewCheckpointManager(st, au, kr, nil)

	mockPriv := &m4MockPriv{
		wpState: map[string]any{
			"site": "site001", "wp_path": "/srv/llstack/sites/site001/home", "detected": true,
			"wp_version": "6.7.1", "table_prefix": "wp_", "wp_debug": false,
			"disallow_file_edit": false, "wp_config_mode": "0644", "wp_config_perms_ok": false,
			"readme_exists": false, "htaccess_exists": true, "htaccess_protects_wp_config": true,
			"htaccess_blocks_xmlrpc": true, "htaccess_disables_indexes": true, "uploads_no_php": true,
			"plugins": []map[string]any{}, "themes": []map[string]any{},
		},
	}
	optSvc := optimizer.NewService(st, mockPriv, au)
	redisSvc := redis.NewService(st, mockPriv, cipher, au)
	wpSvc := wordpress.NewService(st, nil, mockPriv, "/srv/llstack/sites", au)
	wpSvc.SetRedisService(redisSvc)
	lhtSvc := litehttpd.NewServiceWithCaller(st, mockPriv, au)

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cipher: cipher,
		Cfg: config.Default(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sites: &fakeSiteMgr{}, Backups: bkSvc, Checkpoints: cpMgr,
		Optimizer: optSvc, Wordpress: wpSvc, Redis: redisSvc, LiteHTTPD: lhtSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	admin := newClient(t, ts.URL)
	code, out := admin.post("/api/v1/auth/login", map[string]string{"username": "admin-m4", "password": "AdminPass123456!"}, false)
	if code != 200 {
		t.Fatalf("admin login: %d %v", code, out)
	}
	admin.csrf, _ = out["csrf_token"].(string)

	tenant := newClient(t, ts.URL)
	code, out = tenant.post("/api/v1/auth/login", map[string]string{"username": "tenant-a", "password": "TenantPass123456!"}, false)
	if code != 200 {
		t.Fatalf("tenant login: %d %v", code, out)
	}
	tenant.csrf, _ = out["csrf_token"].(string)

	// 1. Strict admin endpoints reject tenant user (403)
	strictAdminGets := []string{
		"/api/v1/backups/signing-key",
		"/api/v1/audit/checkpoints",
		"/api/v1/optimizer/profile",
		"/api/v1/optimizer/recommend",
		"/api/v1/optimizer/snapshots",
		"/api/v1/wordpress/instances",
	}
	for _, ep := range strictAdminGets {
		if code, _ := tenant.get(ep); code != 403 {
			t.Fatalf("tenant GET %s = %d, want 403", ep, code)
		}
	}
	if code, _ := tenant.post("/api/v1/backups/signing-key/rotate", nil, true); code != 403 {
		t.Fatalf("tenant rotate key = %d, want 403", code)
	}
	if code, _ := tenant.post("/api/v1/audit/checkpoint", map[string]any{"destination": "local"}, true); code != 403 {
		t.Fatalf("tenant create checkpoint = %d, want 403", code)
	}
	if code, _ := tenant.post("/api/v1/litehttpd/confconv/preview", map[string]any{"apache_conf": "<VirtualHost *:80></VirtualHost>"}, true); code != 403 {
		t.Fatalf("tenant confconv = %d, want 403", code)
	}

	// 2. Signed backup + Ed25519 key rotation + restore rehearsal
	if _, err := bkSvc.Run(ctx, "site001", "files"); err != nil {
		t.Fatal(err)
	}
	bks, _ := st.ListBackupsBySite(ctx, "site001")
	bkID := bks[0].ID

	code, keyInfo := admin.get("/api/v1/backups/signing-key")
	if code != 200 || keyInfo["active_version"] != "v1" {
		t.Fatalf("GET signing-key: %d %v", code, keyInfo)
	}
	code, rotInfo := admin.post("/api/v1/backups/signing-key/rotate", nil, true)
	if code != 200 || rotInfo["active_version"] != "v2" {
		t.Fatalf("POST rotate signing-key: %d %v", code, rotInfo)
	}

	// Tenant can rehearse own site's backup
	code, reh := tenant.post(fmt.Sprintf("/api/v1/sites/site001/backups/%d/rehearse", bkID), nil, true)
	if code != 200 || reh["status"] != "passed" || reh["signature_valid"] != true {
		t.Fatalf("tenant rehearse own backup: %d %v", code, reh)
	}
	// Tenant CANNOT rehearse other site's backup (403)
	if code, _ := tenant.post(fmt.Sprintf("/api/v1/sites/site002/backups/%d/rehearse", bkID), nil, true); code != 403 {
		t.Fatalf("tenant rehearse site002 = %d, want 403", code)
	}

	// 3. External signed audit checkpoint
	code, cp := admin.post("/api/v1/audit/checkpoint", map[string]any{"destination": "local"}, true)
	if code != 201 || cp["status"] != "local_only" || cp["key_version"] != "v2" {
		t.Fatalf("POST audit checkpoint: %d %v", code, cp)
	}
	code, cpList := admin.get("/api/v1/audit/checkpoints")
	cps := cpList["checkpoints"].([]any)
	if code != 200 || len(cps) != 1 || cps[0].(map[string]any)["verified"] != true {
		t.Fatalf("GET audit checkpoints: %d %v", code, cpList)
	}

	// 4. 5-Service Optimizer recommend -> apply -> rollback
	code, rec := admin.get("/api/v1/optimizer/recommend?tier=medium")
	if code != 200 || len(rec["recommendations"].([]any)) != 5 {
		t.Fatalf("GET optimizer/recommend: %d %v", code, rec)
	}
	code, appRes := admin.post("/api/v1/optimizer/apply", map[string]any{"service": "php", "tier": "medium", "reload": false}, true)
	if code != 200 {
		t.Fatalf("POST optimizer/apply: %d %v", code, appRes)
	}
	snapID := int64(appRes["snapshot"].(map[string]any)["id"].(float64))
	code, rbRes := admin.post(fmt.Sprintf("/api/v1/optimizer/rollback/%d", snapID), map[string]any{"reload": false}, true)
	if code != 200 || rbRes["snapshot"].(map[string]any)["status"] != "rolled_back" {
		t.Fatalf("POST optimizer/rollback: %d %v", code, rbRes)
	}

	// 5. WordPress Toolkit: tenant owns site001 -> allowed; site002 -> 403
	code, scanRes := tenant.post("/api/v1/sites/site001/wordpress/scan", nil, true)
	if code != 200 || scanRes["detected"] != true {
		t.Fatalf("tenant wp scan site001: %d %v", code, scanRes)
	}
	if code, _ := tenant.post("/api/v1/sites/site002/wordpress/scan", nil, true); code != 403 {
		t.Fatalf("tenant wp scan site002 = %d, want 403", code)
	}
	code, hardenRes := tenant.post("/api/v1/sites/site001/wordpress/harden", map[string]any{"actions": []string{"wp_config_perms", "disallow_file_edit"}}, true)
	if code != 200 || hardenRes["report"] == nil {
		t.Fatalf("tenant wp harden: %d %v", code, hardenRes)
	}
	code, rcRes := tenant.post("/api/v1/sites/site001/wordpress/redis-cache", map[string]any{"auto_enable": true}, true)
	if code != 200 || rcRes["configured"] != true {
		t.Fatalf("tenant wp redis-cache: %d %v", code, rcRes)
	}
	code, auRes := tenant.put("/api/v1/sites/site001/wordpress/auto-update", map[string]any{"core": "minor", "plugins": true, "themes": false}, true)
	if code != 200 || auRes["plugins"] != true {
		t.Fatalf("tenant wp auto-update: %d %v", code, auRes)
	}

	// 6. Apache Migration Wizard (litehttpd-confconv)
	code, convRes := admin.post("/api/v1/litehttpd/confconv/preview", map[string]any{
		"apache_conf": "<VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www/html\n</VirtualHost>",
		"portmap":     "80:8080",
	}, true)
	if code != 200 || convRes["passed"] != true || len(convRes["vhosts"].([]any)) != 1 {
		t.Fatalf("POST confconv preview: %d %v", code, convRes)
	}
	if code, _ := admin.post("/api/v1/litehttpd/confconv/preview", map[string]any{
		"apache_conf": "Include /etc/shadow",
	}, true); code != 400 {
		t.Fatalf("expected 400 for Include directive, got %d", code)
	}
}
