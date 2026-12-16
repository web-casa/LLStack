package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/web-casa/llstack-panel/internal/store"
)

// --- M3: Quota Status, Multi-Engine DB & Read-Only SQL, Per-User Valkey/Redis, PHP Verify, Cron Run ---

func (s *Server) handleQuotaStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Priv == nil {
		writeErr(w, http.StatusServiceUnavailable, "privileged helper not configured")
		return
	}
	data, err := s.deps.Priv.Call(r.Context(), "quota.status", map[string]any{})
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Warn("quota.status failed", "error", err)
		}
		writeErr(w, http.StatusBadGateway, "failed to query filesystem quota status")
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) handleDBEngines(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireAuth(w, r); !ok {
		return
	}
	if s.deps.DB == nil {
		writeErr(w, http.StatusServiceUnavailable, "database service not configured")
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DB.ListEngines(r.Context()))
}

func (s *Server) handleDBReadOnlyQuery(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.DB == nil {
		writeErr(w, http.StatusServiceUnavailable, "database service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	dbName := r.PathValue("name")
	var req struct {
		Query string `json:"query"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.DB.ExecuteReadOnlySQL(r.Context(), siteID, dbName, req.Query)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRedisGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Redis == nil {
		writeErr(w, http.StatusServiceUnavailable, "redis service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	ping := r.URL.Query().Get("ping") == "1" || r.URL.Query().Get("ping") == "true"
	status, err := s.deps.Redis.Get(r.Context(), siteID, ping)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleRedisEnable(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Redis == nil {
		writeErr(w, http.StatusServiceUnavailable, "redis service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		MaxMemoryMB    int  `json:"max_memory_mb"`
		RotatePassword bool `json:"rotate_password"`
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}
	res, err := s.deps.Redis.Enable(r.Context(), siteID, req.MaxMemoryMB, req.RotatePassword)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRedisDisable(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Redis == nil {
		writeErr(w, http.StatusServiceUnavailable, "redis service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	if err := s.deps.Redis.Disable(r.Context(), siteID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "disabled", "site_id": siteID})
}

func (s *Server) handlePHPVerifyIni(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.PHP == nil {
		writeErr(w, http.StatusServiceUnavailable, "php service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	res, err := s.deps.PHP.VerifySiteIni(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCronRun(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Cron == nil {
		writeErr(w, http.StatusServiceUnavailable, "cron service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	jobID, err := strconv.ParseInt(r.PathValue("jobid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid job id")
		return
	}
	if err := s.deps.Cron.RunNow(r.Context(), siteID, jobID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cron job not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "triggered", "site_id": siteID, "job_id": jobID})
}
