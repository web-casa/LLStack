package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/store"
)

const maxOLSAuditAutoWPSites = 64

// decodeOptionalBodyLimit decodes an optional JSON request body, permitting EOF (empty body).
func decodeOptionalBodyLimit(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func collectActiveWPSiteIDs(ctx context.Context, st *store.Store, maxCount int) ([]string, error) {
	if st == nil || maxCount <= 0 {
		return nil, nil
	}
	sites, err := st.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	active := make(map[string]bool, len(sites))
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, s := range sites {
		if s.Status != "active" {
			continue
		}
		active[s.ID] = true
		if strings.EqualFold(s.AppType, "wordpress") && !seen[s.ID] {
			seen[s.ID] = true
			out = append(out, s.ID)
			if len(out) >= maxCount {
				return out, nil
			}
		}
	}
	wpInstances, err := st.ListWPInstances(ctx)
	if err != nil {
		return nil, err
	}
	for _, wp := range wpInstances {
		if !active[wp.SiteID] || seen[wp.SiteID] {
			continue
		}
		seen[wp.SiteID] = true
		out = append(out, wp.SiteID)
		if len(out) >= maxCount {
			return out, nil
		}
	}
	return out, nil
}

// --- LiteHTTPD v3.4.1 Capabilities, Telemetry, OLS Audit & Global Config ---

func (s *Server) handleLitehttpdCapabilities(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetCapabilities(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.capabilities", err, "failed to probe LiteHTTPD capabilities")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdTelemetry(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetTelemetry(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.telemetry", err, "failed to read LiteHTTPD telemetry")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdOLSAudit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		WPSiteIDs []string `json:"wp_site_ids"`
	}
	if !decodeOptionalBodyLimit(w, r, &req, 1<<16) {
		return
	}
	wpSiteIDs := req.WPSiteIDs
	if len(wpSiteIDs) == 0 && s.deps.Store != nil {
		collected, err := collectActiveWPSiteIDs(r.Context(), s.deps.Store, maxOLSAuditAutoWPSites)
		if err != nil {
			s.logAndWriteM5Err(w, "litehttpd.ols_audit.collect_wp", err, http.StatusInternalServerError, "failed to list WordPress sites for OLS audit")
			return
		}
		wpSiteIDs = collected
	}
	res, err := s.deps.LiteHTTPD.RunOLSAudit(r.Context(), wpSiteIDs, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.ols_audit", err, "failed to run LiteHTTPD OLS audit")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdGlobalConfigGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetGlobalConfig(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.global_config.get", err, "failed to read LiteHTTPD global config")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdGlobalConfigPut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	var req struct {
		Config         map[string]any `json:"config"`
		ExpectedSHA256 string         `json:"expected_sha256"`
		Reload         *bool          `json:"reload"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	expectedSHA := strings.TrimSpace(req.ExpectedSHA256)
	if expectedSHA == "" {
		writeErr(w, http.StatusBadRequest, "expected_sha256 is required")
		return
	}
	if req.Config == nil {
		writeErr(w, http.StatusBadRequest, "config is required")
		return
	}
	payload := map[string]any{
		"config":          req.Config,
		"expected_sha256": expectedSHA,
	}
	if req.Reload != nil {
		payload["reload"] = *req.Reload
	}
	res, err := s.deps.LiteHTTPD.SaveGlobalConfig(r.Context(), payload, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.global_config.put", err, "failed to update LiteHTTPD global config")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- LiteHTTPD v3.4.1 Firewalld Dynamic Whitelist ---

func (s *Server) handleLitehttpdFirewalldWhitelist(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service unavailable")
		return
	}
	res, err := s.deps.LiteHTTPD.GetFirewalldWhitelist(r.Context())
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.whitelist", err, "failed to read litehttpd-firewalld whitelist")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldAllow(w http.ResponseWriter, r *http.Request) {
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
		Note   string `json:"note"`
		Force  bool   `json:"force"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.AllowFirewalldTarget(r.Context(), req.Target, req.Note, req.Force, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.allow", err, "failed to allowlist target via litehttpd-firewalld")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLitehttpdFirewalldUnallow(w http.ResponseWriter, r *http.Request) {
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
	res, err := s.deps.LiteHTTPD.UnallowFirewalldTarget(r.Context(), req.Target, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.firewalld.unallow", err, "failed to remove target from litehttpd-firewalld whitelist")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- LiteHTTPD v3.4.1 Per-Site Edge Auth (API Keys & JWT Verify) ---

func (s *Server) handleEdgeAuthGet(w http.ResponseWriter, r *http.Request) {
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
	cfg, block, err := s.deps.LiteHTTPD.GetEdgeAuth(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.get", err, "failed to load EdgeAuth configuration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         cfg,
		"version":        litehttpd.EdgeAuthVersion(cfg),
		"rendered_block": block,
	})
}

func (s *Server) handleEdgeAuthPut(w http.ResponseWriter, r *http.Request) {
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
		litehttpd.EdgeAuthConfig
		ExpectedVersion string `json:"expected_version,omitempty"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	saved, res, err := s.deps.LiteHTTPD.SaveEdgeAuthCAS(r.Context(), siteID, req.EdgeAuthConfig, req.ExpectedVersion, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.put", err, "failed to save EdgeAuth configuration")
		return
	}
	block, _ := litehttpd.RenderEdgeAuthBlock(siteID, saved)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         saved,
		"version":        litehttpd.EdgeAuthVersion(saved),
		"rendered_block": block,
		"result":         res,
	})
}

func (s *Server) handleEdgeAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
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
		Label      string `json:"label"`
		RateCount  int    `json:"rate_count"`
		RateWindow int    `json:"rate_window"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	key, plaintext, res, err := s.deps.LiteHTTPD.CreateEdgeAPIKey(r.Context(), siteID, req.Label, req.RateCount, req.RateWindow, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.api_key_create", err, "failed to create Edge API key")
		return
	}
	cfg, block, err := s.deps.LiteHTTPD.GetEdgeAuth(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.api_key_create.reload", err, "Edge API key created, but failed to reload EdgeAuth configuration")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"site":           siteID,
		"key":            key,
		"plaintext_key":  plaintext,
		"config":         cfg,
		"version":        litehttpd.EdgeAuthVersion(cfg),
		"rendered_block": block,
		"result":         res,
	})
}

func (s *Server) handleEdgeAPIKeyDelete(w http.ResponseWriter, r *http.Request) {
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
	keyID := r.PathValue("keyId")
	saved, res, err := s.deps.LiteHTTPD.DeleteEdgeAPIKey(r.Context(), siteID, keyID, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.api_key_delete", err, "failed to delete Edge API key")
		return
	}
	block, _ := litehttpd.RenderEdgeAuthBlock(siteID, saved)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         saved,
		"version":        litehttpd.EdgeAuthVersion(saved),
		"rendered_block": block,
		"result":         res,
	})
}

func (s *Server) handleEdgeJWTSecretSync(w http.ResponseWriter, r *http.Request) {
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
		SecretID string `json:"secret_id"`
		Secret   string `json:"secret"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.SyncEdgeJWTSecret(r.Context(), siteID, req.SecretID, req.Secret, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.jwt_secret_sync", err, "failed to sync Edge JWT HS256 secret")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// Never echo plaintext secret back to the caller.
	writeJSON(w, http.StatusOK, map[string]any{
		"site":      siteID,
		"secret_id": req.SecretID,
		"path":      res["path"],
		"sha256":    res["sha256"],
	})
}

func (s *Server) handleEdgeJWTSecretDelete(w http.ResponseWriter, r *http.Request) {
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
	secretID := r.PathValue("secretId")
	res, err := s.deps.LiteHTTPD.DeleteEdgeJWTSecret(r.Context(), siteID, secretID, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.edge_auth.jwt_secret_delete", err, "failed to delete Edge JWT HS256 secret")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- LiteHTTPD v3.4.1 Per-Site ESI Security ---

func (s *Server) handleESISecurityGet(w http.ResponseWriter, r *http.Request) {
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
	cfg, block, err := s.deps.LiteHTTPD.GetESISecurity(r.Context(), siteID)
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.esi_security.get", err, "failed to load ESI security configuration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         cfg,
		"rendered_block": block,
	})
}

func (s *Server) handleESISecurityPut(w http.ResponseWriter, r *http.Request) {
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
	var cfg litehttpd.ESISecurityConfig
	if !decodeBody(w, r, &cfg) {
		return
	}
	saved, res, err := s.deps.LiteHTTPD.SaveESISecurity(r.Context(), siteID, cfg, u.Username, clientIP(r))
	if err != nil {
		s.writeM5LiteHTTPDErr(w, "litehttpd.esi_security.put", err, "failed to save ESI security configuration")
		return
	}
	block, _ := litehttpd.RenderESISecurityBlock(saved)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           siteID,
		"config":         saved,
		"rendered_block": block,
		"result":         res,
	})
}
