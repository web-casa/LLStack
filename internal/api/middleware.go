package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/store"
)

type ctxKey string

const (
	ctxRequestID ctxKey = "request_id"
	ctxClientIP  ctxKey = "client_ip"
	ctxUser      ctxKey = "user"
	ctxSessionID ctxKey = "session_id"
	ctxIsPAT     ctxKey = "is_pat"
	ctxPATID     ctxKey = "pat_id"
	ctxPATScopes ctxKey = "pat_scopes"
)

const sessionCookie = "llstack_session"

// requestIDMiddleware attaches X-Request-ID (also into audit context) and the
// trusted-proxy-verified client IP so all downstream handlers and audit logs share them.
func (s *Server) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rid := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if rid == "" || len(rid) > 64 {
			rid = auth.NewRequestID()
		}
		w.Header().Set("X-Request-ID", rid)
		// Baseline browser defense-in-depth headers on all panel & API responses.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		ctx := context.WithValue(r.Context(), ctxRequestID, rid)
		ctx = audit.ContextWithRequestID(ctx, rid)
		ctx = context.WithValue(ctx, ctxClientIP, s.resolveClientIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func sanitizeLogPath(p string) string {
	if strings.HasPrefix(p, "/api/v1/webhooks/git/") {
		return "/api/v1/webhooks/git/<redacted>"
	}
	return p
}

func isPublicGitWebhookPath(p string) bool {
	if strings.HasPrefix(p, "/api/v1/webhooks/git/") {
		return true
	}
	if strings.HasPrefix(p, "/api/v1/sites/") && strings.HasSuffix(p, "/webhooks/git") {
		// Exact shape: /api/v1/sites/{id}/webhooks/git (6 slash-separated segments, leading empty)
		parts := strings.Split(p, "/")
		return len(parts) == 7 && parts[4] != ""
	}
	return false
}

// recoverMiddleware, panic'leri yakalar ve 500 döner (asla çökmemeli).
func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.deps.Log.Error("panic", "error", fmt.Sprint(rec), "path", sanitizeLogPath(r.URL.Path))
				writeErr(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// publicPaths, oturum gerektirmeyen API uç noktaları.
var publicPaths = map[string]bool{
	"POST /api/v1/auth/login":             true,
	"GET /api/v1/auth/captcha/challenge":  true,
	"GET /api/v1/settings/public":         true,
}

// mustChangeExempt lists endpoints reachable while MustChangePassword is true.
// Note: CSRF is NOT skipped for these endpoints; state-changing requests still require X-CSRF-Token.
var mustChangeExempt = map[string]bool{
	"POST /api/v1/auth/change-password": true,
	"POST /api/v1/auth/logout":          true,
	"GET /api/v1/auth/me":               true,
}

// authMiddleware: session/PAT doğrulama + CSRF + zorunlu şifre değişimi.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Web UI istekleri (SPA + asset'ler) herkese açıktır — güvenlik
		// API katmanındadır; UI kendi router'ıyla oturumsuz kullanıcıyı
		// /login'e yönlendirir.
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}

		key := r.Method + " " + r.URL.Path
		if publicPaths[key] || (r.Method == http.MethodPost && isPublicGitWebhookPath(r.URL.Path)) {
			next.ServeHTTP(w, r)
			return
		}

		ctx := r.Context()
		user, sessionID, patID, patScopes, isPAT, err := s.authenticate(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		ctx = context.WithValue(ctx, ctxUser, user)
		ctx = context.WithValue(ctx, ctxSessionID, sessionID)
		ctx = context.WithValue(ctx, ctxIsPAT, isPAT)
		ctx = context.WithValue(ctx, ctxPATID, patID)
		ctx = context.WithValue(ctx, ctxPATScopes, patScopes)
		if !isPAT && sessionID != "" {
			_ = s.deps.Store.TouchSession(ctx, sessionID)
		}

		// Hard Constraint #10: PAT scope isolation on REST API.
		// 1. No PAT (of any scope) may self-mint new PATs via POST /api/v1/auth/pat.
		if isPAT && r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/pat" {
			writeErr(w, http.StatusForbidden, "PAT tokens cannot mint new PAT tokens; use interactive web session")
			return
		}
		// 2. Restricted MCP PATs (without api:full) may NEVER access ANY REST /api/ endpoints
		// (including GET file downloads, database exports, or logs); they are strictly confined to /mcp.
		if isPAT && !store.HasScope(patScopes, "api:full") {
			writeErr(w, http.StatusForbidden, "MCP-scoped PAT cannot access REST API endpoints; use /mcp")
			return
		}

		// CSRF: enforce constant-time X-CSRF-Token on ALL session-authenticated state-changing requests
		// (including change-password and logout; never piggyback on mustChangeExempt).
		if !isPAT && r.Method != http.MethodGet && r.Method != http.MethodHead {
			token, err := s.deps.Sessions.CSRFToken(ctx, sessionID)
			provided := r.Header.Get("X-CSRF-Token")
			if err != nil || token == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
				writeErr(w, http.StatusForbidden, "CSRF verification failed")
				return
			}
		}

		// Zorunlu şifre değişimi (ilk kurulum): diğer her şey engellenir.
		if user.MustChangePassword && !mustChangeExempt[key] {
			writeErr(w, http.StatusForbidden, "default password must be changed first")
			return
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// authenticate, session cookie veya Authorization PAT ile kimlik doğrular.
func (s *Server) authenticate(r *http.Request) (user *store.User, sessionID string, patID int64, patScopes string, isPAT bool, err error) {
	// PAT öncelikli: Authorization: Bearer ap_...
	if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ap_") {
		hash := auth.HashPAT(strings.TrimPrefix(ah, "Bearer "))
		tok, err := s.deps.Store.GetPATTokenByHash(r.Context(), hash)
		if err != nil {
			return nil, "", 0, "", false, fmt.Errorf("authentication error")
		}
		if tok == nil {
			return nil, "", 0, "", false, fmt.Errorf("invalid token")
		}
		if tok.ExpiresAt.Valid && strings.TrimSpace(tok.ExpiresAt.String) != "" {
			exp, parseErr := time.Parse(time.RFC3339, tok.ExpiresAt.String)
			if parseErr != nil || !exp.After(time.Now().UTC()) {
				return nil, "", 0, "", false, fmt.Errorf("token expired")
			}
		}
		u, err := s.deps.Store.GetUserByID(r.Context(), tok.UserID)
		if err != nil || u == nil {
			return nil, "", 0, "", false, fmt.Errorf("invalid token")
		}
		if u.Status != "active" {
			return nil, "", 0, "", false, fmt.Errorf("user account disabled")
		}
		_ = s.deps.Store.TouchPATToken(r.Context(), tok.ID)
		return u, "", tok.ID, tok.Scopes, true, nil
	}

	// Session cookie.
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, "", 0, "", false, fmt.Errorf("no session")
	}
	u, err := s.deps.Sessions.Validate(r.Context(), c.Value)
	if err != nil {
		return nil, "", 0, "", false, fmt.Errorf("invalid session")
	}
	return u, c.Value, 0, "", false, nil
}

// userFromCtx, bağlamdaki kullanıcıyı döndürür.
func userFromCtx(ctx context.Context) (*store.User, bool) {
	u, ok := ctx.Value(ctxUser).(*store.User)
	return u, ok && u != nil
}

// requireAdmin, aslında genel erişim kontrolüdür (admin ise her şeye, değilse sadece sahip olduğu sitelere izin verir).
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return nil, false
	}
	role, err := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	if err != nil {
		role = "user"
	}
	if role == "admin" {
		return u, true
	}

	siteID := r.PathValue("id")
	if siteID != "" {
		st, err := s.deps.Store.GetSite(r.Context(), siteID)
		if err == nil && st != nil && st.UserID.Valid {
			// Is the authenticated user the site owner?
			if u.ID == st.UserID.Int64 {
				return u, true
			}
		}
	}

	writeErr(w, http.StatusForbidden, "access denied (insufficient privileges or site not owned)")
	return nil, false
}

// requireStrictAdmin enforces global admin role only (never grants site-owner access).
func (s *Server) requireStrictAdmin(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	u, role, ok := s.requireAuth(w, r)
	if !ok {
		return nil, false
	}
	if role != "admin" {
		writeErr(w, http.StatusForbidden, "admin role required")
		return nil, false
	}
	return u, true
}

// requireAuth, kullanıcının login olmasını sağlar ve rolünü döner.
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (*store.User, string, bool) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return nil, "", false
	}
	role, err := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	if err != nil {
		role = "user"
	}
	return u, role, true
}

const maxThrottleKeys = 10000

// loginThrottle provides bounded-memory sliding-window throttling for independent IP and account keys.
type loginThrottle struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	max      int
	window   time.Duration
}

func newLoginThrottle(max int, window time.Duration) *loginThrottle {
	return &loginThrottle{attempts: map[string][]time.Time{}, max: max, window: window}
}

func (t *loginThrottle) pruneLocked(now time.Time) {
	cutoff := now.Add(-t.window)
	for k, list := range t.attempts {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(t.attempts, k)
		} else {
			t.attempts[k] = kept
		}
	}
}

// Check returns true if the key is under the limit within the current window.
func (t *loginThrottle) Check(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-t.window)
	recent := t.attempts[key][:0]
	for _, ts := range t.attempts[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(t.attempts, key)
	} else {
		t.attempts[key] = recent
	}
	return len(recent) < t.max
}

// Record logs a failed attempt while keeping the tracking map bounded in memory.
func (t *loginThrottle) Record(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.attempts) >= maxThrottleKeys {
		t.pruneLocked(now)
	}
	if len(t.attempts) >= maxThrottleKeys {
		// Evict the oldest key (earliest latest-activity timestamp) rather than a random map entry.
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, list := range t.attempts {
			var latest time.Time
			if len(list) > 0 {
				latest = list[len(list)-1]
			}
			if first || latest.Before(oldestTS) {
				oldestKey = k
				oldestTS = latest
				first = false
			}
		}
		if oldestKey != "" {
			delete(t.attempts, oldestKey)
		}
	}
	t.attempts[key] = append(t.attempts[key], now)
}

// Count returns the number of recent failures recorded within the active sliding window.
func (t *loginThrottle) Count(key string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-t.window)
	recent := t.attempts[key][:0]
	for _, ts := range t.attempts[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(t.attempts, key)
	} else {
		t.attempts[key] = recent
	}
	return len(recent)
}

// Reset clears failure history for a key after successful authentication.
func (t *loginThrottle) Reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.attempts, key)
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isHTTPSRequest reports whether the request arrived over TLS or via a trusted HTTPS reverse proxy.
func (s *Server) isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.deps.Cfg != nil && s.deps.Cfg.Listen.TLSTerminated {
		return true
	}
	if remote, ok := parseRemoteAddr(r.RemoteAddr); ok && s.isTrustedProxy(remote) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			return true
		}
	}
	return false
}

// resolveClientIP extracts the true client IP, honoring X-Forwarded-For ONLY when RemoteAddr
// belongs to configured trusted_proxies (scanning right-to-left for the first untrusted hop).
func (s *Server) resolveClientIP(r *http.Request) string {
	remote, ok := parseRemoteAddr(r.RemoteAddr)
	if !ok {
		return "unknown"
	}
	if s.isTrustedProxy(remote) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				candStr := strings.TrimSpace(parts[i])
				cand, err := netip.ParseAddr(candStr)
				if err != nil {
					continue
				}
				cand = cand.Unmap()
				if !s.isTrustedProxy(cand) {
					return cand.String()
				}
			}
		}
	}
	return remote.String()
}

// clientIP returns the trusted-proxy-verified client IP resolved by requestIDMiddleware,
// falling back strictly to RemoteAddr (never trusting spoofed X-Forwarded-For headers).
func clientIP(r *http.Request) string {
	if v, ok := r.Context().Value(ctxClientIP).(string); ok && v != "" {
		return v
	}
	if remote, ok := parseRemoteAddr(r.RemoteAddr); ok {
		return remote.String()
	}
	return "unknown"
}

// canAccessSite checks whether the authenticated user (global admin or site owner) may access siteID.
func (s *Server) canAccessSite(w http.ResponseWriter, r *http.Request, siteID string) (*store.User, bool) {
	u, role, ok := s.requireAuth(w, r)
	if !ok {
		return nil, false
	}
	if role == "admin" {
		return u, true
	}
	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err == nil && st != nil && st.UserID.Valid && st.UserID.Int64 == u.ID {
		return u, true
	}
	writeErr(w, http.StatusForbidden, "access denied (insufficient privileges or site not owned)")
	return nil, false
}
