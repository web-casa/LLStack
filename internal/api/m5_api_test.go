package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/terminal"
)

type m5MockPriv struct {
	htaccess    string
	bundleValid bool
}

func (m *m5MockPriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	switch op {
	case "file.op":
		return map[string]any{"content_b64": base64.StdEncoding.EncodeToString([]byte(m.htaccess))}, nil
	case "litehttpd.htaccess_update":
		m.htaccess, _ = args["content"].(string)
		return map[string]any{"sha256": "abc123"}, nil
	case "litehttpd.modsec_native_status":
		return map[string]any{"experimental": true, "module_installed": true, "crs_installed": true}, nil
	case "litehttpd.verified_bots_check":
		if m.bundleValid {
			return map[string]any{"valid": true, "bots_count": 4, "cidrs_count": 20}, nil
		}
		return map[string]any{"valid": false, "reason": "verified-bots.conf missing"}, nil
	case "litehttpd.policy_status":
		return map[string]any{"cli_available": true, "priv_key_exists": true, "active_kids": []string{"prod-2026"}}, nil
	case "litehttpd.policy_sign":
		return map[string]any{"site": args["site"], "version": args["version"], "manifest_path": "/etc/litehttpd/manifests/site001.manifest.txt"}, nil
	case "litehttpd.policy_unlock":
		return map[string]any{"site": args["site"], "unlocked": true}, nil
	case "litehttpd.firewalld_status":
		return map[string]any{"state": "ok", "available": true, "status": map[string]any{"active_count": 1}}, nil
	case "litehttpd.firewalld_metrics":
		return map[string]any{"state": "ok", "available": true, "metrics": map[string]any{"litehttpd_ai_policy_allowed_total": 5}}, nil
	default:
		return map[string]any{"ok": true}, nil
	}
}

type m5NoopStream struct{}

func (m5NoopStream) Meta() map[string]any               { return map[string]any{"pid": 123, "unit_name": "llstack-term-x.service"} }
func (m5NoopStream) ReadFrame() (byte, []byte, error)   { return 0, nil, io.EOF }
func (m5NoopStream) WriteStdin([]byte) error            { return nil }
func (m5NoopStream) Resize(uint16, uint16) error        { return nil }
func (m5NoopStream) Close() error                       { return nil }

type m5MockAttacher struct{}

func (m5MockAttacher) AttachTerminal(_ context.Context, _ priv.TermAttachArgs) (terminal.Stream, error) {
	return m5NoopStream{}, nil
}

func TestM5APIGatesOptInAndSecurityGuardrails(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m5api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	au := audit.New(st)
	createAdmin(t, st, "admin-m5", "AdminPass123456!")
	userRoleID, _ := st.GetRoleIDByName(ctx, "user")
	userHash, _ := auth.HashPassword("TenantPass123456!")
	_, err = st.InsertUser(ctx, store.User{Username: "tenant-m5", PasswordHash: userHash, RoleID: userRoleID, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	limits, _ := json.Marshal(site.DefaultLimits())
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "m5.example.com", LinuxUser: "www-site001",
		HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}

	mp := &m5MockPriv{htaccess: "RewriteEngine On\n", bundleValid: false}
	lhSvc := litehttpd.NewServiceWithCaller(st, mp, au)
	termSvc := terminal.NewServiceWithAttacher(st, m5MockAttacher{}, au)

	srv := New(Deps{
		Store: st, Audit: au, Sessions: auth.NewSessionStore(st), Cfg: config.Default(),
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		LiteHTTPD: lhSvc,
		Terminal:  termSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	admin := newClient(t, ts.URL)
	if code, out := admin.post("/api/v1/auth/login", map[string]string{"username": "admin-m5", "password": "AdminPass123456!"}, false); code != 200 {
		t.Fatalf("admin login: %d %v", code, out)
	} else {
		admin.csrf, _ = out["csrf_token"].(string)
	}
	tenant := newClient(t, ts.URL)
	if code, out := tenant.post("/api/v1/auth/login", map[string]string{"username": "tenant-m5", "password": "TenantPass123456!"}, false); code != 200 {
		t.Fatalf("tenant login: %d %v", code, out)
	} else {
		tenant.csrf, _ = out["csrf_token"].(string)
	}

	doReq := func(c *apiClient, method, path, body string) (int, string) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet && c.csrf != "" {
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Both M5 feature flags MUST default to OFF (false).
	code, body := doReq(admin, "GET", "/api/v1/features/m5", "")
	if code != http.StatusOK || !strings.Contains(body, `"litehttpd_advanced":false`) || !strings.Contains(body, `"web_terminal":false`) {
		t.Fatalf("unexpected default m5 flags: code=%d body=%s", code, body)
	}

	// 2. Non-admin tenant MUST be rejected (403) from toggling M5 flags or issuing terminal tickets.
	if code, _ := doReq(tenant, "PUT", "/api/v1/features/m5", `{"web_terminal":true}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 for tenant toggle, got %d", code)
	}

	// 3. Default OFF blocks ModSec bridge write (403) and Web Terminal ticket (403).
	if code, body := doReq(admin, "PUT", "/api/v1/sites/site001/litehttpd/modsec-bridge", `{"mode":"off"}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled litehttpd_advanced, got %d body=%s", code, body)
	}
	if code, body := doReq(admin, "POST", "/api/v1/sites/site001/terminal/ticket", `{"cols":120,"rows":32}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled web_terminal, got %d body=%s", code, body)
	}

	// 4. Enable both opt-in flags as strict admin.
	if code, body := doReq(admin, "PUT", "/api/v1/features/m5", `{"litehttpd_advanced":true,"web_terminal":true}`); code != http.StatusOK {
		t.Fatalf("enable m5 flags failed: code=%d body=%s", code, body)
	}

	// 5. ModSecurity DetectionOnly MUST return 400 Bad Request; On/Off succeeds.
	if code, body := doReq(admin, "PUT", "/api/v1/sites/site001/litehttpd/modsec-bridge", `{"mode":"DetectionOnly"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DetectionOnly, got %d body=%s", code, body)
	}
	if code, body := doReq(admin, "PUT", "/api/v1/sites/site001/litehttpd/modsec-bridge", `{"mode":"off"}`); code != http.StatusOK {
		t.Fatalf("expected 200 for modsec off, got %d body=%s", code, body)
	}

	// 6. AIPolicyVerify with missing verified-bots.conf MUST return 412 Precondition Failed.
	aiBody := `{"enabled":true,"search_action":"allow","ai_train_action":"deny","ai_input_action":"allow","verify_mode":"spoof-deny"}`
	if code, body := doReq(admin, "PUT", "/api/v1/sites/site001/litehttpd/ai-policy", aiBody); code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 when verified-bots.conf invalid, got %d body=%s", code, body)
	}

	// Once bundle is valid, AIPolicyVerify succeeds and returns cache warning.
	mp.bundleValid = true
	code, body = doReq(admin, "PUT", "/api/v1/sites/site001/litehttpd/ai-policy", aiBody)
	if code != http.StatusOK || !strings.Contains(body, "Cache-Control: private, no-store") {
		t.Fatalf("expected 200 + cache warning, got %d body=%s", code, body)
	}

	// 7. Policy signing & firewalld metrics via llstack-priv work cleanly.
	if code, body := doReq(admin, "POST", "/api/v1/sites/site001/litehttpd/policy/sign", `{"mode":"verify","generate_manifest":true}`); code != http.StatusOK {
		t.Fatalf("expected 200 for policy sign, got %d body=%s", code, body)
	}
	if code, body := doReq(admin, "GET", "/api/v1/litehttpd/firewalld/metrics", ""); code != http.StatusOK || !strings.Contains(body, "litehttpd_ai_policy_allowed_total") {
		t.Fatalf("unexpected firewalld metrics: %d body=%s", code, body)
	}
	if code, body := doReq(admin, "POST", "/api/v1/litehttpd/firewalld/flush", `{"all":true}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when flushing all without confirm, got %d body=%s", code, body)
	}

	// 8. Web Terminal ticket works when enabled, rejects cross-origin WS with 403, and immediately returns 403 once toggled back OFF.
	code, body = doReq(admin, "POST", "/api/v1/sites/site001/terminal/ticket", `{"cols":100,"rows":30}`)
	if code != http.StatusOK || !strings.Contains(body, `"ticket"`) {
		t.Fatalf("expected 200 ticket when enabled, got %d body=%s", code, body)
	}
	var tkResp struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal([]byte(body), &tkResp)
	wsReq, _ := http.NewRequest("GET", ts.URL+"/api/v1/sites/site001/terminal/ws?ticket="+tkResp.Ticket, nil)
	wsReq.Header.Set("Origin", "https://evil.attacker.invalid")
	wsResp, err := admin.client.Do(wsReq)
	if err != nil {
		t.Fatal(err)
	}
	wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin WS, got %d", wsResp.StatusCode)
	}
	if code, _ := doReq(admin, "PUT", "/api/v1/features/m5", `{"web_terminal":false}`); code != http.StatusOK {
		t.Fatalf("disable web_terminal failed: %d", code)
	}
	if code, _ := doReq(admin, "POST", "/api/v1/sites/site001/terminal/ticket", `{"cols":100,"rows":30}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 after disabling web_terminal, got %d", code)
	}
}
