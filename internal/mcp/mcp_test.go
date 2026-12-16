package mcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeMCPSites struct {
	reconciled int32
}

func (f *fakeMCPSites) Create(_ context.Context, _ site.CreateRequest) (string, error) { return "newsite", nil }
func (f *fakeMCPSites) ReconcileVhost(_ context.Context, _ string) error {
	atomic.AddInt32(&f.reconciled, 1)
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
