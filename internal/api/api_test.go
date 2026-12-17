package api

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

import (
	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/cron"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/php"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

// fakeSiteMgr, SiteManager arayüzünün test uygulaması.
type fakeSiteMgr struct {
	created []site.CreateRequest
}

func (f *fakeSiteMgr) Create(ctx context.Context, req site.CreateRequest) (string, error) {
	f.created = append(f.created, req)
	return "site001", nil
}
func (f *fakeSiteMgr) Delete(ctx context.Context, id string) error { return nil }
func (f *fakeSiteMgr) UpdateLimits(ctx context.Context, id string, l site.Limits) error {
	return nil
}
func (f *fakeSiteMgr) SetFeatureFlags(ctx context.Context, id string, flags map[string]bool) error {
	return nil
}

func (f *fakeSiteMgr) ReconcileVhost(ctx context.Context, id string) error {
	return nil
}
func (f *fakeSiteMgr) ListSites(ctx context.Context, userID int64) ([]store.Site, error) {
	return []store.Site{}, nil
}

// testServerWithPriv, gerçek store + auth + fm (LocalBackend) ile test
// sunucusu kurar; sock boş değilse Priv istemcisi o sokete bağlanır.
func testServerWithPriv(t *testing.T, sock string) (*httptest.Server, *store.Store, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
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

	sitesRoot := filepath.ToSlash(filepath.Join(t.TempDir(), "sites"))
	files := fm.New(fm.NewLocalBackend(), au, sitesRoot)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	deps := Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cipher: cipher,
		Cfg: config.Default(), Log: log,
		Sites: &fakeSiteMgr{}, Files: files,
		Uploads: fm.NewUploadService(files, filepath.Join(t.TempDir(), "staging")),
		Archive: fm.NewArchiveService(files),
		Trash:   fm.NewTrashService(files, filepath.Join(t.TempDir(), "trash")),
		Jobs:    jobs.New(st),
	}
	if sock != "" {
		deps.Priv = privclient.New(sock, 5*time.Second)
		deps.LiteHTTPD = litehttpd.NewService(st, deps.Priv, au)
	}
	srv := New(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, sitesRoot
}

func testServer(t *testing.T) (*httptest.Server, *store.Store, string) {
	t.Helper()
	return testServerWithPriv(t, "")
}

// createAdmin, test için admin kullanıcısı üretir; (username, password) döner.
func createAdmin(t *testing.T, st *store.Store, username, password string) {
	t.Helper()
	ctx := context.Background()
	roleID, _ := st.GetRoleIDByName(ctx, "admin")
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertUser(ctx, store.User{
		Username: username, PasswordHash: hash, RoleID: roleID,
		MustChangePassword: false, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
}

// apiClient, cookie jar'lı test istemcisi (CSRF header desteği).
type apiClient struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
	xff    string
}

func testCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newClient(t *testing.T, base string) *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{t: t, base: base, client: &http.Client{Jar: jar}}
}

func (c *apiClient) solveAltcha(username string) string {
	q := ""
	if username != "" {
		q = "?username=" + username
	}
	req, _ := http.NewRequest(http.MethodGet, c.base+"/api/v1/auth/captcha/challenge"+q, nil)
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var ch AltchaChallenge
	if err := json.NewDecoder(resp.Body).Decode(&ch); err != nil {
		return ""
	}
	tok, err := SolveAltchaChallenge(ch)
	if err != nil {
		c.t.Fatalf("solve altcha challenge failed: %v", err)
	}
	return tok
}

func (c *apiClient) postRaw(path string, body any, withCSRF bool) (int, map[string]any) {
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(http.MethodPost, c.base+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (c *apiClient) post(path string, body any, withCSRF bool) (int, map[string]any) {
	if path == "/api/v1/auth/login" {
		switch m := body.(type) {
		case map[string]string:
			if _, has := m["captcha"]; !has {
				cp := make(map[string]string, len(m)+1)
				for k, v := range m {
					cp[k] = v
				}
				if tok := c.solveAltcha(cp["username"]); tok != "" {
					cp["captcha"] = tok
				}
				body = cp
			}
		case map[string]any:
			if _, has := m["captcha"]; !has {
				cp := make(map[string]any, len(m)+1)
				for k, v := range m {
					cp[k] = v
				}
				u, _ := cp["username"].(string)
				if tok := c.solveAltcha(u); tok != "" {
					cp["captcha"] = tok
				}
				body = cp
			}
		}
	}
	return c.postRaw(path, body, withCSRF)
}

func (c *apiClient) get(path string) (int, map[string]any) {
	req, _ := http.NewRequest(http.MethodGet, c.base+path, nil)
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (c *apiClient) put(path string, body any, withCSRF bool) (int, map[string]any) {
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(http.MethodPut, c.base+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestLoginFlowAndForcedChange(t *testing.T) {
	ts, st, _ := testServer(t)
	createAdmin(t, st, "admin-test", "ilk-parola-123")
	c := newClient(t, ts.URL)

	// Yanlış parola → 401.
	if code, _ := c.post("/api/v1/auth/login", map[string]string{"username": "admin-test", "password": "yanlis"}, false); code != 401 {
		t.Fatalf("yanlış parola kodu: %d", code)
	}
	// Doğru giriş.
	code, out := c.post("/api/v1/auth/login", map[string]string{"username": "admin-test", "password": "ilk-parola-123"}, false)
	if code != 200 {
		t.Fatalf("giriş kodu: %d %v", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)
	if c.csrf == "" {
		t.Fatal("csrf token dönmedi")
	}

	// Oturumsuz istek → 401.
	if code, _ := newClient(t, ts.URL).get("/api/v1/status"); code != 401 {
		t.Fatalf("oturumsuz status kodu: %d", code)
	}
	// Oturumlu status → 200.
	if code, _ := c.get("/api/v1/status"); code != 200 {
		t.Fatalf("status kodu: %d", code)
	}

	// CSRF'siz durum değiştirme → 403.
	code, _ = c.post("/api/v1/sites", map[string]string{"domain": "x.com"}, false)
	if code != 403 {
		t.Fatalf("CSRF'siz istek kodu: %d", code)
	}
	// CSRF'li → 201 (fake manager).
	code, _ = c.post("/api/v1/sites", map[string]string{"domain": "x.com", "php_version": "8.3"}, true)
	if code != 201 {
		t.Fatalf("site oluşturma kodu: %d", code)
	}
}

func TestForcedPasswordChangeGate(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	roleID, _ := st.GetRoleIDByName(ctx, "admin")
	hash, _ := auth.HashPassword("varsayilan-12345")
	st.InsertUser(ctx, store.User{
		Username: "admin-new", PasswordHash: hash, RoleID: roleID,
		MustChangePassword: true, Status: "active",
	})
	c := newClient(t, ts.URL)
	code, out := c.post("/api/v1/auth/login", map[string]string{"username": "admin-new", "password": "varsayilan-12345"}, false)
	if code != 200 || out["must_change_password"] != true {
		t.Fatalf("giriş: %d %v", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)

	// Şifre değiştirilmeden site işlemi → 403.
	if code, _ := c.post("/api/v1/sites", map[string]string{"domain": "x.com"}, true); code != 403 {
		t.Fatalf("zorunlu değişim kapısı çalışmadı: %d", code)
	}
	// Şifre değişimi → 200; ardından işlemler açılır.
	code, _ = c.post("/api/v1/auth/change-password",
		map[string]string{"old_password": "varsayilan-12345", "new_password": "yeni-guclu-12345"}, true)
	if code != 200 {
		t.Fatalf("şifre değişimi: %d", code)
	}
	if code, _ := c.post("/api/v1/sites", map[string]string{"domain": "x.com"}, true); code != 201 {
		t.Fatalf("değişim sonrası işlem: %d", code)
	}
}

func TestPATAuth(t *testing.T) {
	ts, st, _ := testServer(t)
	createAdmin(t, st, "admin-pat", "pat-parola-12345")
	c := newClient(t, ts.URL)
	code, out := c.post("/api/v1/auth/login", map[string]string{"username": "admin-pat", "password": "pat-parola-12345"}, false)
	if code != 200 {
		t.Fatal("giriş başarısız")
	}
	c.csrf, _ = out["csrf_token"].(string)

	// PAT üret.
	code, out = c.post("/api/v1/auth/pat", map[string]string{"name": "cli"}, true)
	if code != 201 {
		t.Fatalf("PAT üretimi: %d %v", code, out)
	}
	token, _ := out["token"].(string)
	if len(token) < 20 {
		t.Fatal("token dönmedi")
	}

	// PAT ile doğrudan istek (cookie'siz).
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("PAT isteği: %d", resp.StatusCode)
	}
}

func TestFileAPIWithOptimisticLock(t *testing.T) {
	ts, st, sitesRoot := testServer(t)
	createAdmin(t, st, "admin-f", "f-parola-123456")
	c := newClient(t, ts.URL)
	code, out := c.post("/api/v1/auth/login", map[string]string{"username": "admin-f", "password": "f-parola-123456"}, false)
	if code != 200 {
		t.Fatal("giriş başarısız")
	}
	c.csrf, _ = out["csrf_token"].(string)

	// Site root'un gerçek dizini olsun (fm resolve için).
	if err := os.MkdirAll(filepath.Join(filepath.FromSlash(sitesRoot), "site001", "home"), 0o755); err != nil {
		t.Fatal(err)
	}

	// İlk yazma (kilit yok).
	code, _ = c.put("/api/v1/sites/site001/files/content?path=index.html",
		map[string]string{"content_b64": "aGVsbG8="}, true)
	if code != 200 {
		t.Fatalf("yazma: %d", code)
	}
	// Oku: hash + mtime al.
	code, out = c.get("/api/v1/sites/site001/files/content?path=index.html")
	if code != 200 {
		t.Fatalf("okuma: %d %v", code, out)
	}
	hash, _ := out["sha256"].(string)
	mtime, _ := out["modified_at"].(string)

	// Bayat kilit ile yazma → 409.
	code, _ = c.put("/api/v1/sites/site001/files/content?path=index.html",
		map[string]string{"content_b64": "d29ybGQ=", "expected_hash": "0000", "expected_mtime": mtime}, true)
	if code != 409 {
		t.Fatalf("bayat kilit: %d", code)
	}
	// Güncel kilit ile yazma → 200.
	code, _ = c.put("/api/v1/sites/site001/files/content?path=index.html",
		map[string]string{"content_b64": "d29ybGQ=", "expected_hash": hash, "expected_mtime": mtime}, true)
	if code != 200 {
		t.Fatalf("güncel kilit: %d", code)
	}

	// Traversal denemesi → 403.
	code, _ = c.get("/api/v1/sites/site001/files?path=../../etc")
	if code != 403 {
		t.Fatalf("traversal: %d", code)
	}
}

// fakePrivReq, sahte priv sunucusunun yakaladığı tek istek.
type fakePrivReq struct {
	op   string
	args map[string]any
}

// startFakePriv, JSON satır protokolünü konuşan tek op'luk sahte priv
// sunucusu başlatır; gelen istekleri ch kanalına bırakır.
func startFakePriv(t *testing.T, ch chan<- fakePrivReq) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil && len(line) == 0 {
					return
				}
				var req priv.Request
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				var args map[string]any
				_ = json.Unmarshal(req.Args, &args)
				select {
				case ch <- fakePrivReq{op: req.Op, args: args}:
				default:
				}
				c.Write([]byte("{\"ok\":true,\"data\":{}}\n"))
			}(conn)
		}
	}()
	return sock
}

// TestPasswordChangeSyncsOlsWebAdmin: şifre değişiminde panel, OLS WebAdmin
// tek giriş çiftini helper'a senkronlar (ARCHITECTURE §9.10).
func TestPasswordChangeSyncsOlsWebAdmin(t *testing.T) {
	ch := make(chan fakePrivReq, 4)
	sock := startFakePriv(t, ch)
	ts, st, _ := testServerWithPriv(t, sock)
	createAdmin(t, st, "admin-sync", "eski-parola-12345")
	c := newClient(t, ts.URL)

	code, out := c.post("/api/v1/auth/login",
		map[string]string{"username": "admin-sync", "password": "eski-parola-12345"}, false)
	if code != 200 {
		t.Fatalf("giriş: %d %v", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)

	code, _ = c.post("/api/v1/auth/change-password",
		map[string]string{"old_password": "eski-parola-12345", "new_password": "yeni-guclu-12345"}, true)
	if code != 200 {
		t.Fatalf("şifre değişimi: %d", code)
	}

	select {
	case req := <-ch:
		if req.op != "ols.webadmin_credentials" {
			t.Fatalf("op: %q", req.op)
		}
		if req.args["username"] != "admin-sync" {
			t.Fatalf("username: %v", req.args["username"])
		}
		if req.args["password"] != "yeni-guclu-12345" {
			t.Fatalf("password: %v", req.args["password"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("helper'a senkron isteği gitmedi")
	}
}

// TestNonAdminCannotOverwriteOlsWebAdmin verifies P0 #2: a non-admin user changing
// password or username must NEVER call ols.webadmin_credentials.
func TestNonAdminCannotOverwriteOlsWebAdmin(t *testing.T) {
	ch := make(chan fakePrivReq, 4)
	sock := startFakePriv(t, ch)
	ts, st, _ := testServerWithPriv(t, sock)

	roleID, err := st.GetRoleIDByName(context.Background(), "user")
	if err != nil {
		t.Fatalf("user role: %v", err)
	}
	hash, err := auth.HashPassword("user-parola-12345")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertUser(context.Background(), store.User{
		Username: "tenant1", PasswordHash: hash, RoleID: roleID, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	c := newClient(t, ts.URL)
	code, out := c.post("/api/v1/auth/login",
		map[string]string{"username": "tenant1", "password": "user-parola-12345"}, false)
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)

	code, _ = c.post("/api/v1/auth/change-password",
		map[string]string{"old_password": "user-parola-12345", "new_password": "new-tenant-pw-12345"}, true)
	if code != 200 {
		t.Fatalf("change-password: %d", code)
	}
	code, _ = c.post("/api/v1/auth/change-username",
		map[string]string{"password": "new-tenant-pw-12345", "new_username": "tenant1renamed"}, true)
	if code != 200 {
		t.Fatalf("change-username: %d", code)
	}

	select {
	case req := <-ch:
		t.Fatalf("non-admin user triggered privileged op %q (%v) — WebAdmin takeover regression!", req.op, req.args)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestPublicSettingsExposesAGPLSource verifies /api/v1/settings/public returns
// AGPLv3 license metadata and source URL for unauthenticated users.
func TestPublicSettingsExposesAGPLSource(t *testing.T) {
	ts, _, _ := testServer(t)
	c := newClient(t, ts.URL)
	code, out := c.get("/api/v1/settings/public")
	if code != 200 {
		t.Fatalf("public settings: %d %v", code, out)
	}
	if out["license"] != "AGPL-3.0-or-later" {
		t.Fatalf("unexpected license: %v", out["license"])
	}
	if out["source_url"] != "https://github.com/web-casa/LLStack/tree/v2" {
		t.Fatalf("unexpected source_url: %v", out["source_url"])
	}
}

// TestLiteHTTPDAPIAndAuditJobsIsolation covers M2 routes:
// - site-scoped LiteHTTPD audit / explain / BotChallenge endpoints + tenant isolation + 404/400 validation
// - global admin-only audit chain verification, audit log list, and durable jobs list/get
func TestLiteHTTPDAPIAndAuditJobsIsolation(t *testing.T) {
	ch := make(chan fakePrivReq, 16)
	sock := startFakePriv(t, ch)
	ts, st, _ := testServerWithPriv(t, sock)

	ctx := context.Background()
	createAdmin(t, st, "admin-m2", "admin-m2-password-123")

	userRoleID, err := st.GetRoleIDByName(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	uHash, _ := auth.HashPassword("tenant-a-password-123")
	tenantAID, err := st.InsertUser(ctx, store.User{
		Username: "tenanta", PasswordHash: uHash, RoleID: userRoleID, Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantBID, err := st.InsertUser(ctx, store.User{
		Username: "tenantb", PasswordHash: uHash, RoleID: userRoleID, Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := st.InsertSite(ctx, store.Site{
		ID: "sitea", Name: "sitea.example", LinuxUser: "www-sitea",
		HomeDir: "/srv/llstack/sites/sitea/home", Status: "active", AppType: "php",
		UserID: sql.NullInt64{Int64: tenantAID, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(ctx, store.Site{
		ID: "siteb", Name: "siteb.example", LinuxUser: "www-siteb",
		HomeDir: "/srv/llstack/sites/siteb/home", Status: "active", AppType: "php",
		UserID: sql.NullInt64{Int64: tenantBID, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}

	// Tenant A logs in and manages own site, cannot touch siteb or global audit/jobs.
	ta := newClient(t, ts.URL)
	code, out := ta.post("/api/v1/auth/login", map[string]string{"username": "tenanta", "password": "tenant-a-password-123"}, false)
	if code != 200 {
		t.Fatalf("tenant a login: %d %v", code, out)
	}
	ta.csrf, _ = out["csrf_token"].(string)

	// Own site: GET bot-challenge -> 200
	if code, out := ta.get("/api/v1/sites/sitea/litehttpd/bot-challenge"); code != 200 || out["config"] == nil {
		t.Fatalf("own bot-challenge get: %d %v", code, out)
	}
	// Own site: PUT invalid difficulty -> 400
	if code, _ := ta.put("/api/v1/sites/sitea/litehttpd/bot-challenge", map[string]any{
		"enabled": true, "difficulty": 99,
	}, true); code != 400 {
		t.Fatalf("expected 400 for invalid difficulty, got %d", code)
	}
	// Own site: PUT valid 5D BotChallenge -> 200 + durable job created
	code, out = ta.put("/api/v1/sites/sitea/litehttpd/bot-challenge", map[string]any{
		"enabled": true, "mode": "on-demand", "provider": "altcha", "difficulty": 16,
		"ttl": 3600, "preset": "wp-login", "fail_limit": 5, "fail_window": 300,
		"conn_limit": 20, "max_tries": 5, "block_ttl": 600, "action": "challenge",
		"escalate": "none", "debug_header": true,
	}, true)
	if code != 200 {
		js, _ := st.ListJobs(ctx, 5)
		t.Fatalf("own bot-challenge put: %d %v jobs=%+v", code, out, js)
	}
	jobID, _ := out["job_id"].(string)
	if !strings.HasPrefix(jobID, "job_") {
		t.Fatalf("expected durable job_id, got %q", jobID)
	}
	rendered, _ := out["rendered_block"].(string)
	if !strings.Contains(rendered, "BotChallengeProvider altcha") {
		t.Fatalf("unexpected rendered block: %q", rendered)
	}

	// Own site: audit & explain -> 200
	if code, out := ta.post("/api/v1/sites/sitea/litehttpd/audit", map[string]any{"strict": true}, true); code != 200 || out["job_id"] == "" {
		t.Fatalf("own audit: %d %v", code, out)
	}
	if code, out := ta.post("/api/v1/sites/sitea/litehttpd/explain", map[string]any{"uri": "/wp-login.php", "method": "POST", "ip": "203.0.113.10"}, true); code != 200 {
		t.Fatalf("own explain: %d %v", code, out)
	}

	// Cross-tenant access to siteb -> 403
	if code, _ := ta.get("/api/v1/sites/siteb/litehttpd/bot-challenge"); code != 403 {
		t.Fatalf("cross-tenant bot-challenge get should be 403, got %d", code)
	}
	if code, _ := ta.post("/api/v1/sites/siteb/litehttpd/audit", map[string]any{"strict": true}, true); code != 403 {
		t.Fatalf("cross-tenant audit should be 403, got %d", code)
	}
	// Non-admin access to global audit/jobs -> 403
	for _, path := range []string{"/api/v1/audit/verify", "/api/v1/audit/logs", "/api/v1/jobs", "/api/v1/jobs/" + jobID} {
		if code, _ := ta.get(path); code != 403 {
			t.Fatalf("non-admin %s should be 403, got %d", path, code)
		}
	}

	// Admin verifies audit hash chain, lists audit logs, inspects durable jobs, and checks 404 on unknown site.
	adm := newClient(t, ts.URL)
	code, out = adm.post("/api/v1/auth/login", map[string]string{"username": "admin-m2", "password": "admin-m2-password-123"}, false)
	if code != 200 {
		t.Fatalf("admin login: %d %v", code, out)
	}
	adm.csrf, _ = out["csrf_token"].(string)

	if code, _ := adm.post("/api/v1/sites/nosuchsite/litehttpd/audit", map[string]any{}, true); code != 404 {
		t.Fatalf("missing site should be 404, got %d", code)
	}
	code, rep := adm.get("/api/v1/audit/verify")
	if code != 200 || rep["valid"] != true {
		t.Fatalf("audit verify: %d %v", code, rep)
	}
	code, jobOut := adm.get("/api/v1/jobs/" + jobID)
	if code != 200 || jobOut["status"] != "succeeded" || jobOut["kind"] != "litehttpd.bot_challenge.update" {
		t.Fatalf("job get: %d %v", code, jobOut)
	}
	resp, err := adm.client.Get(ts.URL + "/api/v1/jobs?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("jobs list status: %d", resp.StatusCode)
	}
	var jobList []store.Job
	if err := json.NewDecoder(resp.Body).Decode(&jobList); err != nil || len(jobList) < 2 {
		t.Fatalf("expected >=2 durable jobs, got %d (err=%v)", len(jobList), err)
	}
}

type noopDBEngine struct{}

func (noopDBEngine) CreateDatabase(context.Context, string) error              { return nil }
func (noopDBEngine) DropDatabase(context.Context, string) error                { return nil }
func (noopDBEngine) CreateUser(context.Context, string, string, string) error  { return nil }
func (noopDBEngine) DropUser(context.Context, string, string) error            { return nil }
func (noopDBEngine) SetUserPassword(context.Context, string, string, string) error { return nil }
func (noopDBEngine) GrantAll(context.Context, string, string, string) error    { return nil }
func (noopDBEngine) Ping(context.Context) error                                { return nil }

func (c *apiClient) del(path string, withCSRF bool) (int, map[string]any) {
	req, _ := http.NewRequest(http.MethodDelete, c.base+path, nil)
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestM3APIEndpointsAndTenantIsolation(t *testing.T) {
	ch := make(chan fakePrivReq, 32)
	sock := startFakePriv(t, ch)

	st, err := store.Open(filepath.Join(t.TempDir(), "m3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	au := audit.New(st)
	key, _ := crypto.GenerateKey()
	cipher, _ := crypto.New(key)
	privC := privclient.New(sock, 5*time.Second)

	dbSvc := db.NewService(st, noopDBEngine{}, cipher, au)
	dbSvc.SetEngine(db.EnginePostgreSQL, noopDBEngine{})
	dbSvc.SetQueryRunner(func(ctx context.Context, engine, dbName, user, password, query string) (*db.QueryResult, error) {
		return &db.QueryResult{
			Engine: engine, Database: dbName, Columns: []string{"ok"}, Rows: [][]any{{1}}, RowCount: 1,
		}, nil
	})
	redisSvc := redis.NewService(st, privC, cipher, au)
	phpSvc := php.NewService(st, php.NewPrivOps(privC), nil, au, "/srv/llstack/sites", "/var/lib/llstack/certs")
	cronSvc := cron.NewService(st, privC)

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cipher: cipher,
		Cfg: config.Default(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Priv: privC, DB: dbSvc, Redis: redisSvc, PHP: phpSvc, Cron: cronSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	createAdmin(t, st, "admin-m3", "admin-m3-password-123")
	userRoleID, _ := st.GetRoleIDByName(ctx, "user")
	uHash, _ := auth.HashPassword("tenant-m3-password-123")
	taID, _ := st.InsertUser(ctx, store.User{Username: "ta", PasswordHash: uHash, RoleID: userRoleID, Status: "active"})
	tbID, _ := st.InsertUser(ctx, store.User{Username: "tb", PasswordHash: uHash, RoleID: userRoleID, Status: "active"})

	st.InsertSite(ctx, store.Site{ID: "sitea", Name: "a.example", LinuxUser: "www-sitea", HomeDir: "/srv/llstack/sites/sitea/home", Status: "active", AppType: "php", UserID: sql.NullInt64{Int64: taID, Valid: true}})
	st.InsertSite(ctx, store.Site{ID: "siteb", Name: "b.example", LinuxUser: "www-siteb", HomeDir: "/srv/llstack/sites/siteb/home", Status: "active", AppType: "php", UserID: sql.NullInt64{Int64: tbID, Valid: true}})

	ta := newClient(t, ts.URL)
	code, out := ta.post("/api/v1/auth/login", map[string]string{"username": "ta", "password": "tenant-m3-password-123"}, false)
	if code != 200 {
		t.Fatalf("ta login: %d %v", code, out)
	}
	ta.csrf, _ = out["csrf_token"].(string)

	// 1. /api/v1/system/quota is strict-admin only
	if code, _ := ta.get("/api/v1/system/quota"); code != 403 {
		t.Fatalf("non-admin quota status expected 403, got %d", code)
	}
	// 2. /api/v1/databases/engines is available to authenticated users
	resp, err := ta.client.Get(ts.URL + "/api/v1/databases/engines")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("db engines expected 200, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 3. Create PostgreSQL DB & user on sitea, run read-only SQL, reject DROP, block cross-tenant
	if code, out := ta.post("/api/v1/sites/sitea/databases", map[string]any{"name": "app", "engine": "postgresql"}, true); code != 201 {
		t.Fatalf("create pg db: %d %v", code, out)
	}
	if code, out := ta.post("/api/v1/sites/sitea/db-users", map[string]any{"username": "appu", "password": "", "engine": "postgresql"}, true); code != 201 {
		t.Fatalf("create pg user: %d %v", code, out)
	}
	if code, out := ta.post("/api/v1/sites/sitea/databases/sitea_app/query", map[string]any{"query": "SELECT 1"}, true); code != 200 || out["engine"] != "postgresql" {
		t.Fatalf("readonly sql: %d %v", code, out)
	}
	if code, _ := ta.post("/api/v1/sites/sitea/databases/sitea_app/query", map[string]any{"query": "DROP TABLE users"}, true); code != 400 {
		t.Fatalf("mutating sql should be 400, got %d", code)
	}
	if code, _ := ta.post("/api/v1/sites/siteb/databases/sitea_app/query", map[string]any{"query": "SELECT 1"}, true); code != 403 {
		t.Fatalf("cross-tenant sql should be 403, got %d", code)
	}

	// 4. Per-User Valkey/Redis lifecycle + cross-tenant isolation
	if code, out := ta.post("/api/v1/sites/sitea/redis", map[string]any{"max_memory_mb": 256}, true); code != 200 || out["enabled"] != true || out["password"] == "" {
		t.Fatalf("redis enable: %d %v", code, out)
	}
	if code, _ := ta.get("/api/v1/sites/sitea/redis?ping=1"); code != 200 {
		t.Fatalf("redis get: %d", code)
	}
	if code, _ := ta.post("/api/v1/sites/siteb/redis", map[string]any{"max_memory_mb": 128}, true); code != 403 {
		t.Fatalf("cross-tenant redis enable expected 403, got %d", code)
	}
	if code, _ := ta.del("/api/v1/sites/sitea/redis", true); code != 200 {
		t.Fatalf("redis disable: %d", code)
	}

	// 5. PHP verify-ini & Cron run-now
	if code, _ := ta.post("/api/v1/sites/sitea/php/verify-ini", map[string]any{}, true); code != 200 {
		t.Fatalf("php verify-ini: %d", code)
	}
	if code, _ := ta.post("/api/v1/sites/siteb/php/verify-ini", map[string]any{}, true); code != 403 {
		t.Fatalf("cross-tenant php verify-ini expected 403, got %d", code)
	}
	code, cOut := ta.post("/api/v1/sites/sitea/crons", map[string]any{"schedule": "*/5 * * * *", "command": "/usr/bin/true", "label": "test", "enabled": true}, true)
	if code != 201 {
		t.Fatalf("cron create: %d %v", code, cOut)
	}
	cronID := int64(cOut["id"].(float64))
	cronRunPath := fmt.Sprintf("/api/v1/sites/sitea/crons/%d/run", cronID)
	cronCrossPath := fmt.Sprintf("/api/v1/sites/siteb/crons/%d/run", cronID)
	if code, _ := ta.post(cronRunPath, map[string]any{}, true); code != 200 {
		t.Fatalf("cron run: %d", code)
	}
	if code, _ := ta.post(cronCrossPath, map[string]any{}, true); code != 403 {
		t.Fatalf("cross-tenant cron run expected 403, got %d", code)
	}

	// 6. Admin can access /api/v1/system/quota
	adm := newClient(t, ts.URL)
	code, out = adm.post("/api/v1/auth/login", map[string]string{"username": "admin-m3", "password": "admin-m3-password-123"}, false)
	if code != 200 {
		t.Fatalf("admin login: %d %v", code, out)
	}
	if code, _ := adm.get("/api/v1/system/quota"); code != 200 {
		t.Fatalf("admin quota status expected 200, got %d", code)
	}
}
