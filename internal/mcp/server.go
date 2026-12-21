// Package mcp implements LLStack v2's native MCP Streamable HTTP (2025-03-26) server
// directly inside the Go control plane binary — zero Node.js/Python sidecars, zero Cookie auth,
// PAT scope enforcement, Origin DNS-rebinding defense, and atomic two-phase Propose-then-Confirm.
package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/web-casa/llstack-panel/internal/advisor"
	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	ProtocolVersion        = "2025-03-26"
	maxMCPBodyBytes        = 1 << 20 // 1 MiB
	proposalTTL            = 5 * time.Minute
	maxProposalsPerPATMin  = 20
	maxMCPSessions         = 512
	maxMCPSSEStreams       = 64
	SettingEnabledKey      = "mcp.enabled"
	SettingAllowWriteKey   = "mcp.allow_write"
)

// SiteOps is the subset of site.Manager needed by MCP write tools.
type SiteOps interface {
	Create(ctx context.Context, req site.CreateRequest) (string, error)
	ReconcileVhost(ctx context.Context, id string) error
}

// Deps injects dependencies from the panel API server into the native MCP server.
type Deps struct {
	Store     *store.Store
	Audit     *audit.Service
	Sites     SiteOps
	SiteLocks *ols.SiteLockMap
	Priv      *privclient.Client
	LiteHTTPD advisor.LiteHTTPDCapabilitiesProvider
	Version   string
}

type mcpSession struct {
	ID        string
	UserID    int64
	PATID     int64
	CreatedAt time.Time
	LastSeen  time.Time
}

type authPrincipal struct {
	User    *store.User
	Role    string
	PATID   int64
	Scopes  string
	IsAdmin bool
}

// Server serves Streamable HTTP MCP traffic at /mcp and tool discovery at /mcp/tools.
type Server struct {
	deps      Deps
	siteLocks *ols.SiteLockMap

	mu        sync.Mutex
	sessions  map[string]*mcpSession
	sseActive atomic.Int32
}

func New(deps Deps) *Server {
	locks := deps.SiteLocks
	if locks == nil {
		if lp, ok := deps.Sites.(interface{ SiteLocks() *ols.SiteLockMap }); ok {
			locks = lp.SiteLocks()
		}
	}
	if locks == nil {
		locks = ols.NewSiteLockMap()
	}
	return &Server{
		deps:      deps,
		siteLocks: locks,
		sessions:  make(map[string]*mcpSession),
	}
}

func (s *Server) reconcileSiteVhostUnlocked(ctx context.Context, siteID string) error {
	if s.deps.Sites == nil {
		return nil
	}
	if u, ok := s.deps.Sites.(interface {
		ReconcileVhostUnlocked(ctx context.Context, siteID string) error
	}); ok {
		return u.ReconcileVhostUnlocked(ctx, siteID)
	}
	return s.deps.Sites.ReconcileVhost(ctx, siteID)
}

// IsEnabled checks SQLite system_settings for mcp.enabled == "1".
func (s *Server) IsEnabled(ctx context.Context) bool {
	if s.deps.Store == nil {
		return false
	}
	v, ok, err := s.deps.Store.GetSetting(ctx, SettingEnabledKey)
	return err == nil && ok && (v == "1" || strings.EqualFold(v, "true"))
}

// AllowWrite checks SQLite system_settings for mcp.allow_write == "1".
func (s *Server) AllowWrite(ctx context.Context) bool {
	if s.deps.Store == nil {
		return false
	}
	v, ok, err := s.deps.Store.GetSetting(ctx, SettingAllowWriteKey)
	return err == nil && ok && (v == "1" || strings.EqualFold(v, "true"))
}

// HandleToolsList handles GET /mcp/tools (returns explicit 404 JSON when disabled).
func (s *Server) HandleToolsList(w http.ResponseWriter, r *http.Request) {
	if !s.IsEnabled(r.Context()) {
		writeMCPJSON(w, http.StatusNotFound, map[string]string{"error": "MCP server is disabled"})
		return
	}
	if !checkOrigin(r) {
		writeMCPJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin MCP request rejected"})
		return
	}
	p, errCode, errMsg := s.authenticatePATOnly(r)
	if errCode != 0 {
		writeMCPJSON(w, errCode, map[string]string{"error": errMsg})
		return
	}
	writeMCPJSON(w, http.StatusOK, map[string]any{
		"protocol_version": ProtocolVersion,
		"allow_write":      s.AllowWrite(r.Context()),
		"user":             p.User.Username,
		"role":             p.Role,
		"tools":            s.visibleTools(p),
	})
}

// HandleEndpoint handles GET / POST / DELETE /mcp following MCP Streamable HTTP 2025-03-26.
func (s *Server) HandleEndpoint(w http.ResponseWriter, r *http.Request) {
	// Hard Constraint #10: When disabled, ALWAYS return 404 JSON (never 200 SPA HTML).
	if !s.IsEnabled(r.Context()) {
		writeMCPJSON(w, http.StatusNotFound, map[string]string{"error": "MCP server is disabled"})
		return
	}
	// Origin DNS-rebinding defense: allow absent Origin (CLI/Claude Code/Codex), reject cross-origin.
	if !checkOrigin(r) {
		writeMCPJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin MCP request rejected"})
		return
	}
	// Hard Constraint #10: PAT-only auth; Cookie sessions strictly rejected with 401.
	p, errCode, errMsg := s.authenticatePATOnly(r)
	if errCode != 0 {
		writeMCPJSON(w, errCode, map[string]string{"error": errMsg})
		return
	}

	switch r.Method {
	case http.MethodDelete:
		sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if sid == "" {
			writeMCPJSON(w, http.StatusBadRequest, map[string]string{"error": "Mcp-Session-Id header required"})
			return
		}
		if !s.deleteSession(sid, p.User.ID, p.PATID) {
			writeMCPJSON(w, http.StatusNotFound, map[string]string{"error": "session not found"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case http.MethodGet:
		// Streamable HTTP GET opens an optional server-push SSE channel or returns 405 if not requested.
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			writeMCPJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST JSON-RPC to /mcp or send Accept: text/event-stream"})
			return
		}
		sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if sid != "" && !s.validateSession(sid, p.User.ID, p.PATID) {
			writeMCPJSON(w, http.StatusNotFound, map[string]string{"error": "invalid or expired Mcp-Session-Id"})
			return
		}
		if s.sseActive.Add(1) > maxMCPSSEStreams {
			s.sseActive.Add(-1)
			writeMCPJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent MCP SSE streams"})
			return
		}
		defer s.sseActive.Add(-1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			_, _ = fmt.Fprintf(w, ": llstack-mcp %s connected\n\n", ProtocolVersion)
			f.Flush()
		}
		timer := time.NewTimer(10 * time.Minute)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
		case <-timer.C:
		}
		return

	case http.MethodPost:
		s.handleJSONRPC(w, r, p)
		return

	default:
		writeMCPJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) handleJSONRPC(w http.ResponseWriter, r *http.Request, p *authPrincipal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBodyBytes+1))
	if err != nil {
		writeMCPJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}
	if len(body) > maxMCPBodyBytes {
		writeMCPJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds 1 MiB limit"})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeMCPJSON(w, http.StatusBadRequest, map[string]string{"error": "empty JSON-RPC body"})
		return
	}
	// Hard Constraint #10: Reject JSON-RPC batch arrays explicitly.
	if trimmed[0] == '[' {
		writeMCPJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON-RPC batching is disabled for security"})
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeMCPJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
		})
		return
	}

	// MCP 2025-03-26: Notifications (no ID or notifications/*) return 202 Accepted with empty body.
	if strings.HasPrefix(req.Method, "notifications/") || len(bytes.TrimSpace(req.ID)) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Session binding validation (initialize creates a new session; subsequent methods validate if header sent).
	sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if req.Method == "initialize" {
		var err error
		sid, err = s.createSession(p.User.ID, p.PATID)
		if err != nil {
			writeMCPJSON(w, http.StatusInternalServerError, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32000, Message: "failed to allocate MCP session"},
			})
			return
		}
		w.Header().Set("Mcp-Session-Id", sid)
	} else if sid != "" {
		if !s.validateSession(sid, p.User.ID, p.PATID) {
			writeMCPJSON(w, http.StatusNotFound, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32001, Message: "invalid or mismatched Mcp-Session-Id"},
			})
			return
		}
		w.Header().Set("Mcp-Session-Id", sid)
	}

	var result any
	var rpcErr *rpcError

	switch req.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "llstack-mcp",
				"version": s.deps.Version,
			},
		}
	case "ping":
		result = map[string]any{"ok": true, "timestamp": time.Now().UTC().Format(time.RFC3339)}
	case "tools/list":
		result = map[string]any{"tools": s.visibleTools(p)}
	case "tools/call":
		result, rpcErr = s.handleToolCall(r.Context(), p, req.Params)
	case "resources/list":
		result = map[string]any{"resources": listResources()}
	case "resources/read":
		result, rpcErr = s.handleResourceRead(r.Context(), p, req.Params)
	case "prompts/list":
		result = map[string]any{"prompts": listPrompts()}
	case "prompts/get":
		result, rpcErr = s.handlePromptGet(req.Params)
	default:
		rpcErr = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}

	writeMCPJSON(w, http.StatusOK, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  result,
		Error:   rpcErr,
	})
}

// authenticatePATOnly enforces strict PAT-only Bearer auth (Cookie sessions strictly rejected 401),
// active user check, !MustChangePassword, and mcp:read scope.
func (s *Server) authenticatePATOnly(r *http.Request) (*authPrincipal, int, string) {
	ah := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(ah, "Bearer ap_") {
		return nil, http.StatusUnauthorized, "MCP requires Authorization: Bearer ap_<PAT> (cookie sessions are rejected)"
	}
	rawTok := strings.TrimPrefix(ah, "Bearer ")
	hash := auth.HashPAT(rawTok)
	tok, err := s.deps.Store.GetPATTokenByHash(r.Context(), hash)
	if err != nil {
		return nil, http.StatusInternalServerError, "authentication error"
	}
	if tok == nil {
		return nil, http.StatusUnauthorized, "invalid PAT token"
	}
	if tok.ExpiresAt.Valid && strings.TrimSpace(tok.ExpiresAt.String) != "" {
		exp, parseErr := time.Parse(time.RFC3339, tok.ExpiresAt.String)
		if parseErr != nil || !exp.After(time.Now().UTC()) {
			return nil, http.StatusUnauthorized, "PAT token expired"
		}
	}
	u, err := s.deps.Store.GetUserByID(r.Context(), tok.UserID)
	if err != nil || u == nil {
		return nil, http.StatusUnauthorized, "token owner not found"
	}
	if u.Status != "active" {
		return nil, http.StatusForbidden, "user account is disabled"
	}
	if u.MustChangePassword {
		return nil, http.StatusForbidden, "default password must be changed before using MCP"
	}
	if !store.HasScope(tok.Scopes, "mcp:read") {
		return nil, http.StatusForbidden, "PAT lacks mcp:read scope"
	}
	roleName, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	_ = s.deps.Store.TouchPATToken(r.Context(), tok.ID)
	return &authPrincipal{
		User:    u,
		Role:    roleName,
		PATID:   tok.ID,
		Scopes:  tok.Scopes,
		IsAdmin: roleName == "admin",
	}, 0, ""
}

// checkOrigin allows requests without an Origin header (CLI/Claude Code/Codex) and
// same-origin requests, while rejecting cross-origin browser requests (DNS rebinding guard).
func checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (s *Server) createSession(userID, patID int64) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("entropy unavailable")
	}
	id := "mcp_" + hex.EncodeToString(b[:])
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Prune idle sessions older than 2 hours
	for k, se := range s.sessions {
		if now.Sub(se.LastSeen) > 2*time.Hour {
			delete(s.sessions, k)
		}
	}
	// Cap total in-memory sessions to bound memory under repeated initialize calls.
	for len(s.sessions) >= maxMCPSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, se := range s.sessions {
			if oldestKey == "" || se.LastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = se.LastSeen
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[id] = &mcpSession{ID: id, UserID: userID, PATID: patID, CreatedAt: now, LastSeen: now}
	return id, nil
}

func (s *Server) validateSession(sid string, userID, patID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[sid]
	if !ok || se.UserID != userID || se.PATID != patID {
		return false
	}
	se.LastSeen = time.Now().UTC()
	return true
}

func (s *Server) deleteSession(sid string, userID, patID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[sid]
	if !ok || se.UserID != userID || se.PATID != patID {
		return false
	}
	delete(s.sessions, sid)
	return true
}

func (s *Server) createProposal(ctx context.Context, p *authPrincipal, tool string, normArgs any, summary string) (map[string]any, error) {
	if !s.AllowWrite(ctx) {
		return nil, errors.New("MCP write tools are disabled by server policy (enable mcp.allow_write in MCP Hub)")
	}
	if !store.HasScope(p.Scopes, "mcp:write") {
		return nil, errors.New("PAT lacks mcp:write scope")
	}
	// Match SQLite strftime('%Y-%m-%dT%H:%M:%fZ','now') millisecond format exactly and fail-closed on DB errors.
	sinceISO := time.Now().UTC().Add(-1 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	recent, err := s.deps.Store.CountRecentMCPProposalsByPAT(ctx, p.PATID, sinceISO)
	if err != nil {
		return nil, fmt.Errorf("proposal rate limit check failed: %w", err)
	}
	if recent >= maxProposalsPerPATMin {
		return nil, fmt.Errorf("proposal rate limit exceeded (%d/min per PAT)", maxProposalsPerPATMin)
	}

	argsBytes, err := json.Marshal(normArgs)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(argsBytes)
	argsSHA := hex.EncodeToString(sum[:])

	var tokRaw [20]byte // 160-bit CSPRNG token
	if _, err := rand.Read(tokRaw[:]); err != nil {
		return nil, fmt.Errorf("entropy unavailable")
	}
	token := "prop_" + hex.EncodeToString(tokRaw[:])
	expUnix := time.Now().UTC().Add(proposalTTL).Unix()

	if err := s.deps.Store.InsertMCPProposal(ctx, store.MCPProposal{
		Token:         token,
		UserID:        p.User.ID,
		PATID:         p.PATID,
		Tool:          tool,
		ArgsJSON:      string(argsBytes),
		ArgsSHA256:    argsSHA,
		Summary:       summary,
		ExpiresAtUnix: expUnix,
	}); err != nil {
		return nil, err
	}

	if s.deps.Audit != nil {
		s.deps.Audit.Write(ctx, audit.Event{
			User:   p.User.Username,
			Action: "mcp.propose." + tool,
			Target: tool,
			Result: "pending",
			Extra:  map[string]any{"pat_id": p.PATID, "args_sha256": argsSHA, "summary": summary},
		})
	}

	return map[string]any{
		"status":          "proposal_created",
		"requires_confirm": true,
		"proposal_token":  token,
		"tool":            tool,
		"args_sha256":     argsSHA,
		"summary":         summary,
		"expires_at":      time.Unix(expUnix, 0).UTC().Format(time.RFC3339),
		"next_step":       "Review the summary and call confirm_action with proposal_token, tool, and args_sha256 to execute.",
	}, nil
}

func (s *Server) canAccessSite(ctx context.Context, p *authPrincipal, siteID string) (*store.Site, error) {
	st, err := s.deps.Store.GetSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, errors.New("site not found")
	}
	if !p.IsAdmin && (!st.UserID.Valid || st.UserID.Int64 != p.User.ID) {
		return nil, errors.New("forbidden: access denied to this site")
	}
	return st, nil
}

func (s *Server) evalAdvisor(ctx context.Context) (*advisor.Report, error) {
	svc := advisor.New(s.deps.Store, s.deps.Audit)
	if s.deps.LiteHTTPD != nil {
		svc.SetLiteHTTPD(s.deps.LiteHTTPD)
	}
	return svc.Evaluate(ctx)
}

func writeMCPJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
