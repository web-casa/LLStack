package mcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeMCPSites struct {
	reconciled         int32
	reconciledUnlocked int32
	lockProbe          *ols.SiteLockMap
	lockWasHeld        int32
}

func (f *fakeMCPSites) Create(_ context.Context, _ site.CreateRequest) (string, error) { return "newsite", nil }
func (f *fakeMCPSites) ReconcileVhost(_ context.Context, _ string) error {
	atomic.AddInt32(&f.reconciled, 1)
	return nil
}
func (f *fakeMCPSites) ReconcileVhostUnlocked(_ context.Context, siteID string) error {
	atomic.AddInt32(&f.reconciledUnlocked, 1)
	if f.lockProbe != nil {
		// Verify caller already holds the shared site lock: attempting Lock from a goroutine
		// must NOT complete before we return.
		ch := make(chan struct{})
		go func() {
			u := f.lockProbe.Lock(siteID)
			close(ch)
			u()
		}()
		select {
		case <-ch:
			atomic.StoreInt32(&f.lockWasHeld, 0)
		case <-time.After(30 * time.Millisecond):
			atomic.StoreInt32(&f.lockWasHeld, 1)
		}
	}
	return nil
}

func setupMCPTest(t *testing.T) (*Server, *store.Store, string, string, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "mcp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	au := audit.New(st)
	ctx := context.Background()

	adminRole, _ := st.GetRoleIDByName(ctx, "admin")
	userRole, _ := st.GetRoleIDByName(ctx, "user")
	hash, _ := auth.HashPassword("StrongPass!2026")
	adminID, _ := st.InsertUser(ctx, store.User{Username: "admin", PasswordHash: hash, RoleID: adminRole, Status: "active"})
	tenantID, _ := st.InsertUser(ctx, store.User{Username: "alice", PasswordHash: hash, RoleID: userRole, Status: "active"})

	_ = st.InsertSite(ctx, store.Site{ID: "s1", Name: "s1.test", LinuxUser: "www-s1", HomeDir: "/srv/llstack/sites/s1/home", Status: "active", UserID: sql.NullInt64{Int64: tenantID, Valid: true}})
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "s1", Domain: "s1.test", Kind: "main"})

	mkPAT := func(uid int64, name, scopes string) string {
		tok, _ := auth.NewPAT()
		_, err := st.InsertPATToken(ctx, store.PATToken{UserID: uid, Name: name, TokenHash: auth.HashPAT(tok), Scopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	adminRW := mkPAT(adminID, "admin-rw", "mcp:read,mcp:write")
	adminRO := mkPAT(adminID, "admin-ro", "mcp:read")
	tenantRW := mkPAT(tenantID, "alice-rw", "mcp:read,mcp:write")

	srv := New(Deps{Store: st, Audit: au, Sites: &fakeMCPSites{}, Version: "2.0.0-test"})
	return srv, st, adminRW, adminRO, tenantRW
}

func doRPC(srv *Server, method, pat, origin, sessionID string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://panel.local/mcp", bytes.NewReader(body))
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	rec := httptest.NewRecorder()
	srv.HandleEndpoint(rec, req)
	return rec
}

func TestMCPSecurityBoundariesAndConcurrentProposalReplay(t *testing.T) {
	srv, st, adminRW, adminRO, tenantRW := setupMCPTest(t)
	ctx := context.Background()

	// 1. Disabled by default -> explicit 404 JSON (never 200 HTML)
	rec := doRPC(srv, http.MethodPost, adminRW, "", "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("disabled MCP expected 404 JSON, got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Enable MCP + allow_write
	_ = st.SetSetting(ctx, SettingEnabledKey, "1")
	_ = st.SetSetting(ctx, SettingAllowWriteKey, "1")

	// 2. Cookie-only request (no PAT) MUST be rejected with 401
	cookieReq := httptest.NewRequest(http.MethodPost, "http://panel.local/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	cookieReq.AddCookie(&http.Cookie{Name: "llstack_session", Value: "fake-session"})
	cookieRec := httptest.NewRecorder()
	srv.HandleEndpoint(cookieRec, cookieReq)
	if cookieRec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie auth on /mcp expected 401, got %d", cookieRec.Code)
	}

	// 3. Cross-origin DNS-rebinding attack MUST be rejected with 403
	rec = doRPC(srv, http.MethodPost, adminRW, "https://evil.attacker.com", "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin MCP expected 403, got %d", rec.Code)
	}

	// 4. JSON-RPC batch array MUST be rejected with 400
	rec = doRPC(srv, http.MethodPost, adminRW, "", "", []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("batch JSON-RPC expected 400, got %d", rec.Code)
	}

	// 5. Notifications MUST return 202 Accepted
	rec = doRPC(srv, http.MethodPost, adminRW, "", "", []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification expected 202, got %d", rec.Code)
	}

	// 6. Initialize creates bound Mcp-Session-Id; mismatched PAT cannot hijack session
	rec = doRPC(srv, http.MethodPost, adminRW, "", "", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize expected 200, got %d", rec.Code)
	}
	sid := rec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("expected Mcp-Session-Id header")
	}
	hijack := doRPC(srv, http.MethodPost, tenantRW, "", sid, []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	if hijack.Code != http.StatusNotFound {
		t.Fatalf("session hijack by other PAT expected 404, got %d", hijack.Code)
	}

	// 7. Read-only PAT (mcp:read) MUST be blocked from proposing write tool
	roWrite := doRPC(srv, http.MethodPost, adminRO, "", "", []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_site_domain","arguments":{"site_id":"s1","domain":"ro.s1.test"}}}`))
	var roResp rpcResponse
	_ = json.Unmarshal(roWrite.Body.Bytes(), &roResp)
	if roResp.Error == nil {
		t.Fatalf("expected mcp:read PAT write proposal to fail, got result: %v", roResp.Result)
	}

	// 8. Two-phase Propose-then-Confirm + 10-way concurrent replay attack -> EXACTLY 1 succeeds!
	propRec := doRPC(srv, http.MethodPost, adminRW, "", sid, []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add_site_domain","arguments":{"site_id":"s1","domain":"www.s1.test"}}}`))
	var propRPC struct {
		Result struct {
			Content []struct{ Text string `json:"text"` } `json:"content"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	_ = json.Unmarshal(propRec.Body.Bytes(), &propRPC)
	if propRPC.Error != nil || len(propRPC.Result.Content) == 0 {
		t.Fatalf("propose failed: %+v", propRPC)
	}
	var propData struct {
		ProposalToken string `json:"proposal_token"`
		Tool          string `json:"tool"`
		ArgsSHA256    string `json:"args_sha256"`
	}
	_ = json.Unmarshal([]byte(propRPC.Result.Content[0].Text), &propData)
	if propData.ProposalToken == "" {
		t.Fatalf("empty proposal_token: %s", propRPC.Result.Content[0].Text)
	}

	// 8a. Cross-user steal attempt MUST fail
	stealBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "confirm_action", "arguments": map[string]string{
			"proposal_token": propData.ProposalToken, "tool": propData.Tool, "args_sha256": propData.ArgsSHA256,
		}},
	})
	stealRec := doRPC(srv, http.MethodPost, tenantRW, "", "", stealBody)
	var stealResp rpcResponse
	_ = json.Unmarshal(stealRec.Body.Bytes(), &stealResp)
	if stealResp.Error == nil {
		t.Fatal("cross-user proposal confirmation MUST fail")
	}

	// 8b. 10-way concurrent confirm_action by legitimate PAT -> EXACTLY 1 execution, 9 rejected!
	var wg sync.WaitGroup
	var okCount int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doRPC(srv, http.MethodPost, adminRW, "", sid, stealBody)
			var rr rpcResponse
			_ = json.Unmarshal(r.Body.Bytes(), &rr)
			if rr.Error == nil {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("expected EXACTLY 1 successful confirm under 10-way concurrency, got %d", okCount)
	}
}

func TestBuildSkillTarGzContainsSkillAndReferences(t *testing.T) {
	blob, err := BuildSkillTarGz()
	if err != nil {
		t.Fatalf("BuildSkillTarGz failed: %v", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		found[hdr.Name] = true
	}
	for _, want := range []string{
		"llstack/SKILL.md",
		"llstack/references/mcp-tools.md",
		"llstack/references/security-and-isolation.md",
	} {
		if !found[want] {
			t.Fatalf("skill bundle missing %s (found: %v)", want, found)
		}
	}
}

func startFakePrivUnixServer(t *testing.T, handler func(priv.Request) priv.Response) *privclient.Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var req priv.Request
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				resp := handler(req)
				resp.RequestID = req.RequestID
				b, _ := json.Marshal(resp)
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		}
	}()
	return privclient.New(sock, 3*time.Second)
}

func TestMCPLiteHTTPDv3ReadOnlyAdminTools(t *testing.T) {
	srv, st, _, adminRO, tenantRW := setupMCPTest(t)
	ctx := context.Background()
	_ = st.SetSetting(ctx, SettingEnabledKey, "1")

	// Seed active WordPress site + suspended WordPress site to verify auto-collection.
	_ = st.InsertSite(ctx, store.Site{ID: "wp1", Name: "wp1.test", LinuxUser: "www-wp1", HomeDir: "/srv/llstack/sites/wp1/home", Status: "active", AppType: "wordpress"})
	_ = st.InsertSite(ctx, store.Site{ID: "wp2", Name: "wp2.test", LinuxUser: "www-wp2", HomeDir: "/srv/llstack/sites/wp2/home", Status: "suspended", AppType: "wordpress"})

	var capturedWPSites []string
	var capMu sync.Mutex
	srv.deps.Priv = startFakePrivUnixServer(t, func(req priv.Request) priv.Response {
		switch req.Op {
		case "litehttpd.capabilities":
			return priv.Response{OK: true, Data: map[string]any{"ols_version": "3.4.1", "worker_vault": true}}
		case "litehttpd.telemetry":
			return priv.Response{OK: true, Data: map[string]any{"rtreport_available": true, "rtreport_status": "ok"}}
		case "litehttpd.ols_audit":
			var a struct {
				WPSiteIDs []string `json:"wp_site_ids"`
			}
			_ = json.Unmarshal(req.Args, &a)
			capMu.Lock()
			capturedWPSites = append([]string(nil), a.WPSiteIDs...)
			capMu.Unlock()
			return priv.Response{OK: true, Data: map[string]any{"passed": true, "wp_site_ids": a.WPSiteIDs}}
		default:
			return priv.Response{OK: false, Error: "unexpected op: " + req.Op}
		}
	})

	// 1. tools/list hides all 3 tools from tenantRW and exposes all 3 to read-only adminRO.
	listTenant := doRPC(srv, http.MethodPost, tenantRW, "", "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if body := listTenant.Body.String(); strings.Contains(body, "litehttpd_capabilities") || strings.Contains(body, "litehttpd_ols_audit") || strings.Contains(body, "litehttpd_telemetry") {
		t.Fatalf("tenant tools/list must not include admin-only litehttpd v3 tools: %s", body)
	}
	listAdmin := doRPC(srv, http.MethodPost, adminRO, "", "", []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	for _, want := range []string{"litehttpd_capabilities", "litehttpd_ols_audit", "litehttpd_telemetry"} {
		if !strings.Contains(listAdmin.Body.String(), want) {
			t.Fatalf("adminRO tools/list missing read-only tool %s", want)
		}
	}

	// 2. Calling tools as tenantRW MUST be rejected with -32003.
	for _, name := range []string{"litehttpd_capabilities", "litehttpd_ols_audit", "litehttpd_telemetry"} {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": map[string]any{}},
		})
		rec := doRPC(srv, http.MethodPost, tenantRW, "", "", payload)
		var resp rpcResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Error == nil || resp.Error.Code != -32003 {
			t.Fatalf("tenant calling %s expected -32003, got %+v", name, resp)
		}
	}

	// 3. Calling all 3 tools as read-only adminRO succeeds.
	for _, tc := range []struct {
		name string
		want string
	}{
		{"litehttpd_capabilities", `"ols_version": "3.4.1"`},
		{"litehttpd_telemetry", `"rtreport_status": "ok"`},
		{"litehttpd_ols_audit", `"passed": true`},
	} {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 20, "method": "tools/call",
			"params": map[string]any{"name": tc.name, "arguments": map[string]any{}},
		})
		rec := doRPC(srv, http.MethodPost, adminRO, "", "", payload)
		var resp struct {
			Result struct {
				Content []struct{ Text string `json:"text"` } `json:"content"`
			} `json:"result"`
			Error *rpcError `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Error != nil || len(resp.Result.Content) == 0 || !strings.Contains(resp.Result.Content[0].Text, tc.want) {
			t.Fatalf("adminRO calling %s failed: %s", tc.name, rec.Body.String())
		}
	}

	// Auto-collection included active wp1 and excluded suspended wp2.
	capMu.Lock()
	gotWP := strings.Join(capturedWPSites, ",")
	capMu.Unlock()
	if gotWP != "wp1" {
		t.Fatalf("expected auto-collected wp_site_ids [wp1], got %q", gotWP)
	}

	// 4. Invalid wp_site_id rejected with -32602.
	badPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 30, "method": "tools/call",
		"params": map[string]any{"name": "litehttpd_ols_audit", "arguments": map[string]any{"wp_site_ids": []string{"../evil"}}},
	})
	badRec := doRPC(srv, http.MethodPost, adminRO, "", "", badPayload)
	var badResp rpcResponse
	_ = json.Unmarshal(badRec.Body.Bytes(), &badResp)
	if badResp.Error == nil || badResp.Error.Code != -32602 {
		t.Fatalf("invalid wp_site_id expected -32602, got %+v", badResp)
	}
}

func TestMCPCreateSiteProxyHoldsSharedSiteLockAndUsesUnlockedReconcile(t *testing.T) {
	srv, st, adminRW, _, _ := setupMCPTest(t)
	ctx := context.Background()
	_ = st.SetSetting(ctx, SettingEnabledKey, "1")
	_ = st.SetSetting(ctx, SettingAllowWriteKey, "1")

	locks := ols.NewSiteLockMap()
	fakeSites := &fakeMCPSites{lockProbe: locks}
	srv.deps.Sites = fakeSites
	srv.deps.SiteLocks = locks
	srv.siteLocks = locks

	propPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_site_proxy","arguments":{"site_id":"s1","name":"api1","path_prefix":"/api","upstream_addr":"127.0.0.1:4100"}}}`)
	propRec := doRPC(srv, http.MethodPost, adminRW, "", "", propPayload)
	var propRPC struct {
		Result struct {
			Content []struct{ Text string `json:"text"` } `json:"content"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	_ = json.Unmarshal(propRec.Body.Bytes(), &propRPC)
	if propRPC.Error != nil || len(propRPC.Result.Content) == 0 {
		t.Fatalf("propose create_site_proxy failed: %s", propRec.Body.String())
	}
	var propData struct {
		ProposalToken string `json:"proposal_token"`
		Tool          string `json:"tool"`
		ArgsSHA256    string `json:"args_sha256"`
	}
	_ = json.Unmarshal([]byte(propRPC.Result.Content[0].Text), &propData)

	confirmBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "confirm_action", "arguments": map[string]string{
			"proposal_token": propData.ProposalToken,
			"tool":           propData.Tool,
			"args_sha256":    propData.ArgsSHA256,
		}},
	})
	confirmRec := doRPC(srv, http.MethodPost, adminRW, "", "", confirmBody)
	var confirmResp rpcResponse
	_ = json.Unmarshal(confirmRec.Body.Bytes(), &confirmResp)
	if confirmResp.Error != nil {
		t.Fatalf("confirm create_site_proxy failed: %+v", confirmResp.Error)
	}
	if atomic.LoadInt32(&fakeSites.reconciledUnlocked) != 1 {
		t.Fatalf("expected ReconcileVhostUnlocked called once, got %d (ReconcileVhost=%d)",
			atomic.LoadInt32(&fakeSites.reconciledUnlocked), atomic.LoadInt32(&fakeSites.reconciled))
	}
	if atomic.LoadInt32(&fakeSites.lockWasHeld) != 1 {
		t.Fatalf("expected shared site lock to be held during ReconcileVhostUnlocked")
	}
}
