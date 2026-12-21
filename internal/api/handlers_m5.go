package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/terminal"
)

func (s *Server) logAndWriteM5Err(w http.ResponseWriter, op string, err error, code int, publicMsg string) {
	if s.deps.Log != nil {
		s.deps.Log.Warn("m5 api error", "op", op, "error", err)
	}
	writeErr(w, code, publicMsg)
}

func (s *Server) writeM5LiteHTTPDErr(w http.ResponseWriter, op string, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, litehttpd.ErrFeatureDisabled):
		writeErr(w, http.StatusForbidden, "LiteHTTPD advanced security feature is disabled (enable in M5 feature flags)")
	case errors.Is(err, litehttpd.ErrConflict):
		s.logAndWriteM5Err(w, op, err, http.StatusConflict, fallbackMsg)
	case errors.Is(err, litehttpd.ErrNotFound):
		s.logAndWriteM5Err(w, op, err, http.StatusNotFound, fallbackMsg)
	case errors.Is(err, litehttpd.ErrModSecDetectionOnlyBlocked):
		writeErr(w, http.StatusBadRequest, litehttpd.ErrModSecDetectionOnlyBlocked.Error())
	case errors.Is(err, litehttpd.ErrVerifiedBotsPreflight):
		writeErr(w, http.StatusPreconditionFailed, "verified-bots.conf preflight failed (blocked to prevent fail-closed HTTP 500)")
	case errors.Is(err, litehttpd.ErrWorkerVaultHS256Unsupported):
		writeErr(w, http.StatusPreconditionFailed, litehttpd.ErrWorkerVaultHS256Unsupported.Error())
	case errors.Is(err, litehttpd.ErrInvalidInput):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, litehttpd.ErrAuditRejected):
		writeErr(w, http.StatusUnprocessableEntity, "litehttpd-audit --strict rejected the proposed .htaccess rules")
	default:
		// Distinguish validation errors from priv helper vs unexpected internal/backend failures.
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "conflict") {
			s.logAndWriteM5Err(w, op, err, http.StatusConflict, fallbackMsg)
		} else if strings.Contains(msg, "invalid") || strings.Contains(msg, "refusing") || strings.Contains(msg, "required") ||
			strings.Contains(msg, "requires") || strings.Contains(msg, "specify either") ||
			strings.Contains(msg, "must be") || strings.Contains(msg, "unknown") || strings.Contains(msg, "not found") ||
			strings.Contains(msg, "already exists") {
			s.logAndWriteM5Err(w, op, err, http.StatusBadRequest, fallbackMsg)
		} else {
			s.logAndWriteM5Err(w, op, err, http.StatusInternalServerError, fallbackMsg)
		}
	}
}

// --- M5 Opt-In Feature Flags ---

func (s *Server) handleM5FeaturesGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var lhAdv, webTerm, webTermPrivNet bool
	webTermPrivNet = true
	if s.deps.LiteHTTPD != nil {
		lhAdv, _ = s.deps.LiteHTTPD.IsAdvancedSecurityEnabled(r.Context())
	}
	if s.deps.Terminal != nil {
		webTerm, _ = s.deps.Terminal.IsEnabled(r.Context())
		webTermPrivNet = s.deps.Terminal.IsPrivateNetworkEnabled(r.Context())
	}
	activeGlobal := 0
	if s.deps.Terminal != nil {
		activeGlobal, _ = s.deps.Terminal.ActiveCount("")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"litehttpd_advanced":           lhAdv,
		"web_terminal":                 webTerm,
		"web_terminal_private_network": webTermPrivNet,
		"web_terminal_active_sessions": activeGlobal,
		"experimental_badges": map[string]string{
			"modsec_native_crs":  "experimental",
			"litehttpd_advanced": "opt-in",
			"web_terminal":       "opt-in-default-off",
		},
	})
}

func (s *Server) handleM5FeaturesPut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		LiteHTTPDAdvanced         *bool `json:"litehttpd_advanced"`
		WebTerminal               *bool `json:"web_terminal"`
		WebTerminalPrivateNetwork *bool `json:"web_terminal_private_network"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.LiteHTTPDAdvanced != nil {
		if s.deps.LiteHTTPD == nil {
			writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
			return
		}
		if err := s.deps.LiteHTTPD.SetAdvancedSecurityEnabled(r.Context(), *req.LiteHTTPDAdvanced, u.Username, clientIP(r)); err != nil {
			s.logAndWriteM5Err(w, "m5.features.litehttpd_advanced", err, http.StatusInternalServerError, "failed to update litehttpd advanced security flag")
			return
		}
	}
	if req.WebTerminal != nil || req.WebTerminalPrivateNetwork != nil {
		if s.deps.Terminal == nil {
			writeErr(w, http.StatusServiceUnavailable, "terminal service unavailable")
			return
		}
		var curEnabled bool
		if req.WebTerminal != nil {
			curEnabled = *req.WebTerminal
		} else {
			var err error
			curEnabled, err = s.deps.Terminal.IsEnabled(r.Context())
			if err != nil {
				s.logAndWriteM5Err(w, "m5.features.web_terminal.read", err, http.StatusInternalServerError, "failed to read current web terminal state")
				return
			}
		}
		if err := s.deps.Terminal.SetConfig(r.Context(), curEnabled, req.WebTerminalPrivateNetwork, u.Username, clientIP(r)); err != nil {
			s.logAndWriteM5Err(w, "m5.features.web_terminal", err, http.StatusInternalServerError, "failed to update web terminal feature flag")
			return
		}
	}
	s.handleM5FeaturesGet(w, r)
}

// --- M5-1: ModSecurity 3.0.17 Separated Bridge vs Native CRS ---

func (s *Server) handleModSecBridgeGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	cfg, native, err := s.deps.LiteHTTPD.GetModSecBridge(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.modsec_bridge.get", err, "failed to load modsec bridge settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":   siteID,
		"bridge": cfg,
		"native": native,
		"allowed_bridge_modes": []string{"inherit", "on", "off"},
		"detection_only_note":  litehttpd.ErrModSecDetectionOnlyBlocked.Error(),
	})
}

func (s *Server) handleModSecBridgePut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var cfg litehttpd.ModSecBridgeConfig
	if !decodeBody(w, r, &cfg) {
		return
	}
	saved, res, err := s.deps.LiteHTTPD.SaveModSecBridge(r.Context(), siteID, cfg, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.modsec_bridge.put", err, "failed to update modsec bridge")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":   siteID,
		"bridge": saved,
		"result": res,
	})
}

func (s *Server) handleModSecNativeGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetModSecNativeStatus(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.modsec_native.get", err, "failed to probe native ModSecurity/CRS status")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- M5-1: AIPolicy + VerifiedBot + AIPolicyVerify ---

func (s *Server) handleVerifiedBotsGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.CheckVerifiedBotsBundle(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.verified_bots.get", err, "failed to inspect verified-bots.conf")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerifiedBotsUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.UpdateVerifiedBotsBundle(r.Context(), u.Username, clientIP(r))
	if err != nil {
		if errors.Is(err, litehttpd.ErrFeatureDisabled) {
			writeErr(w, http.StatusForbidden, "LiteHTTPD advanced security feature is disabled")
			return
		}
		if errors.Is(err, litehttpd.ErrVerifiedBotsPreflight) {
			if res != nil {
				writeJSON(w, http.StatusPreconditionFailed, res)
				return
			}
			writeErr(w, http.StatusPreconditionFailed, "verified-bots.conf preflight failed (blocked to prevent fail-closed HTTP 500)")
			return
		}
		if res != nil {
			writeJSON(w, http.StatusBadGateway, res)
			return
		}
		s.logAndWriteM5Err(w, "litehttpd.verified_bots.update", err, http.StatusBadGateway, "verified-bots sync failed (previous valid bundle preserved if present)")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAIPolicyGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	cfg, block, err := s.deps.LiteHTTPD.GetAIPolicy(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.ai_policy.get", err, "failed to load AIPolicy configuration")
		return
	}
	bundle, _ := s.deps.LiteHTTPD.CheckVerifiedBotsBundle(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"site":                siteID,
		"config":              cfg,
		"rendered_block":      block,
		"cache_warning":       cfg.CacheImpactWarning(),
		"verified_bots_check": bundle,
	})
}

func (s *Server) handleAIPolicyPut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var cfg litehttpd.AIPolicyConfig
	if !decodeBody(w, r, &cfg) {
		return
	}
	saved, res, err := s.deps.LiteHTTPD.SaveAIPolicy(r.Context(), siteID, cfg, u.Username, clientIP(r))
	if err != nil {
		if errors.Is(err, litehttpd.ErrVerifiedBotsPreflight) {
			writeJSON(w, http.StatusPreconditionFailed, map[string]any{
				"error":               err.Error(),
				"verified_bots_check": res,
			})
			return
		}
		s.writeM5LiteHTTPDErr(w, "litehttpd.ai_policy.put", err, "failed to save AIPolicy configuration")
		return
	}
	block, _ := litehttpd.RenderAIPolicyBlock(saved)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         saved,
		"rendered_block": block,
		"cache_warning":  saved.CacheImpactWarning(),
		"result":         res,
	})
}

// --- M5-1: Ed25519 .htaccess Policy Integrity ---

func (s *Server) handlePolicyStatusGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := strings.TrimSpace(r.URL.Query().Get("site"))
	if siteID != "" && !s.verifySiteExists(w, r, siteID) {
		return
	}
	res, err := s.deps.LiteHTTPD.GetPolicyStatus(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.status", err, "failed to query Ed25519 policy status")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePolicyKeygen(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		KeyID  string `json:"kid"`
		Rotate bool   `json:"rotate"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.GeneratePolicyKey(r.Context(), req.KeyID, req.Rotate, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.keygen", err, "failed to generate or rotate policy key")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePolicyRevokeKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		KeyID string `json:"kid"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.RevokePolicyKey(r.Context(), req.KeyID, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.revoke", err, "failed to revoke policy key")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePolicySign(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req litehttpd.SignSitePolicyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	rec, res, err := s.deps.LiteHTTPD.SignSitePolicy(r.Context(), siteID, req, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.sign", err, "failed to sign site .htaccess policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site_policy": rec,
		"result":      res,
	})
}

func (s *Server) handlePolicyVerify(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	res, err := s.deps.LiteHTTPD.VerifySitePolicy(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.verify", err, "failed to verify site .htaccess signature")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePolicyUnlock(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.UnlockSitePolicy(r.Context(), siteID, req.Confirm, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.policy.unlock", err, "emergency policy unlock failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- M5-1: litehttpd-firewalld & Restricted SHM Metrics ---

func (s *Server) handleLitehttpdFirewalldStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	res, err := s.deps.LiteHTTPD.GetFirewalldStatus(r.Context(), source)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.status", err, "failed to query litehttpd-firewalld status")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldMetrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetFirewalldMetrics(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.metrics", err, "failed to read LiteHTTPD SHM metrics")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldBan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		Target string `json:"target"`
		TTL    int64  `json:"ttl"`
		Source string `json:"source"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.BanFirewalldTarget(r.Context(), req.Target, req.TTL, req.Source, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.ban", err, "failed to ban target via litehttpd-firewalld")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldUnban(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.UnbanFirewalldTarget(r.Context(), req.Target, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.unban", err, "failed to unban target via litehttpd-firewalld")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldFlush(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		Source  string `json:"source"`
		All     bool   `json:"all"`
		Confirm string `json:"confirm"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.FlushFirewalld(r.Context(), req.Source, req.All, req.Confirm, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.flush", err, "failed to flush litehttpd-firewalld bans")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- M5-2: Sandboxed Web Terminal (Default OFF, Explicit Opt-In) ---

func (s *Server) handleTerminalSessionsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Terminal == nil {
		writeErr(w, http.StatusServiceUnavailable, "terminal service unavailable")
		return
	}
	siteID := strings.TrimSpace(r.URL.Query().Get("site"))
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	sessions, err := s.deps.Terminal.ListSessions(r.Context(), siteID, limit)
	if err != nil {
		s.logAndWriteM5Err(w, "terminal.sessions.list", err, http.StatusInternalServerError, "failed to list terminal sessions")
		return
	}
	enabled, _ := s.deps.Terminal.IsEnabled(r.Context())
	globalActive, siteActive := s.deps.Terminal.ActiveCount(siteID)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":          enabled,
		"private_network":  s.deps.Terminal.IsPrivateNetworkEnabled(r.Context()),
		"active_global":    globalActive,
		"active_for_site":  siteActive,
		"sessions":         sessions,
	})
}

func (s *Server) handleTerminalTicketIssue(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Terminal == nil {
		writeErr(w, http.StatusServiceUnavailable, "terminal service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	if r.ContentLength > 0 {
		if !decodeBody(w, r, &req) {
			return
		}
	}
	tk, err := s.deps.Terminal.IssueTicket(r.Context(), siteID, u.ID, u.Username, clientIP(r), req.Cols, req.Rows)
	if err != nil {
		switch {
		case errors.Is(err, terminal.ErrFeatureDisabled):
			writeErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, terminal.ErrTooManySessions):
			writeErr(w, http.StatusTooManyRequests, err.Error())
		default:
			s.logAndWriteM5Err(w, "terminal.ticket", err, http.StatusBadRequest, "failed to issue terminal ticket")
		}
		return
	}
	writeJSON(w, http.StatusOK, tk)
}

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Terminal == nil {
		writeErr(w, http.StatusServiceUnavailable, "terminal service unavailable")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		writeErr(w, http.StatusUnauthorized, "terminal ticket is required")
		return
	}
	if err := s.deps.Terminal.ServeWS(w, r, siteID, ticket, u.ID); err != nil {
		switch {
		case errors.Is(err, terminal.ErrFeatureDisabled), errors.Is(err, terminal.ErrOriginRejected):
			writeErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, terminal.ErrInvalidTicket):
			writeErr(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, terminal.ErrTooManySessions):
			writeErr(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, terminal.ErrBackendUnavailable):
			writeErr(w, http.StatusServiceUnavailable, err.Error())
		default:
			if s.deps.Log != nil {
				s.deps.Log.Warn("terminal ws ended", "site", siteID, "error", err)
			}
		}
	}
}
