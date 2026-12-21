package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
)

// verifySiteExists ensures the target site exists in SQLite before invoking site-scoped priv ops.
// Fails closed (503) if Store is not configured.
func (s *Server) verifySiteExists(w http.ResponseWriter, r *http.Request, siteID string) bool {
	if s.deps.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "store not configured")
		return false
	}
	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("verifySiteExists failed", "site", siteID, "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to verify site")
		return false
	}
	if st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return false
	}
	return true
}

func mapLitehttpdErr(err error) (int, string) {
	switch {
	case errors.Is(err, jobs.ErrInProgress):
		return http.StatusConflict, "another operation is already in progress for this site"
	case errors.Is(err, litehttpd.ErrConflict):
		return http.StatusConflict, err.Error()
	case errors.Is(err, litehttpd.ErrModSecDetectionOnlyBlocked):
		return http.StatusBadRequest, litehttpd.ErrModSecDetectionOnlyBlocked.Error()
	case errors.Is(err, litehttpd.ErrInvalidInput):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, litehttpd.ErrAuditRejected):
		return http.StatusUnprocessableEntity, "litehttpd-audit --strict rejected the proposed .htaccess"
	case strings.Contains(strings.ToLower(err.Error()), "conflict"):
		return http.StatusConflict, "operation conflicted with a concurrent update"
	default:
		return http.StatusBadGateway, "litehttpd operation failed"
	}
}

// --- LiteHTTPD Native Features ---

func (s *Server) handleLitehttpdAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}

	var req struct {
		Strict bool `json:"strict"`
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

	var (
		res   map[string]any
		jobID string
		err   error
	)
	if s.deps.Jobs != nil {
		var jobRes any
		job, jErr := s.deps.Jobs.RunSync(r.Context(), "litehttpd.audit", siteID, req, func(ctx context.Context) (any, error) {
			out, callErr := s.deps.LiteHTTPD.AuditSite(ctx, siteID, req.Strict)
			jobRes = out
			return out, callErr
		})
		if job != nil {
			jobID = job.ID
		}
		err = jErr
		res, _ = jobRes.(map[string]any)
	} else {
		res, err = s.deps.LiteHTTPD.AuditSite(r.Context(), siteID, req.Strict)
	}
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Warn("litehttpd audit failed", "site", siteID, "error", err)
		}
		code, msg := mapLitehttpdErr(err)
		writeErr(w, code, msg)
		return
	}
	out := make(map[string]any, len(res)+1)
	for k, v := range res {
		out[k] = v
	}
	if jobID != "" {
		out["job_id"] = jobID
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleLitehttpdExplain(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}

	var req litehttpd.ExplainRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.ExplainRequest(r.Context(), siteID, req)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Warn("litehttpd explain failed", "site", siteID, "error", err)
		}
		code, msg := mapLitehttpdErr(err)
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBotChallengeGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	cfg, block, err := s.deps.LiteHTTPD.GetBotChallenge(r.Context(), siteID)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("get bot_challenge failed", "site", siteID, "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to load bot_challenge configuration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":         cfg,
		"rendered_block": block,
	})
}

func (s *Server) handleBotChallengePut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}

	var req litehttpd.BotChallengeConfig
	if !decodeBody(w, r, &req) {
		return
	}
	if _, err := req.NormalizeAndValidate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var (
		norm  litehttpd.BotChallengeConfig
		apply map[string]any
		jobID string
		err   error
	)
	if s.deps.Jobs != nil {
		job, jErr := s.deps.Jobs.RunSync(r.Context(), "litehttpd.bot_challenge.update", siteID, req, func(ctx context.Context) (any, error) {
			var callErr error
			norm, apply, callErr = s.deps.LiteHTTPD.SaveBotChallenge(ctx, siteID, req, u.Username, clientIP(r))
			if callErr != nil {
				return nil, callErr
			}
			return apply, nil
		})
		if job != nil {
			jobID = job.ID
		}
		err = jErr
	} else {
		norm, apply, err = s.deps.LiteHTTPD.SaveBotChallenge(r.Context(), siteID, req, u.Username, clientIP(r))
	}
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Warn("save bot_challenge failed", "site", siteID, "error", err)
		}
		code, msg := mapLitehttpdErr(err)
		writeErr(w, code, msg)
		return
	}
	block, _ := litehttpd.RenderBotChallengeBlock(norm)
	resp := map[string]any{
		"config":         norm,
		"rendered_block": block,
		"apply":          apply,
	}
	if jobID != "" {
		resp["job_id"] = jobID
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Tamper-Evident Audit Chain & Durable Jobs (Global Admin Only) ---

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Audit == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit service not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	report, err := s.deps.Audit.VerifyChain(ctx)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("audit verify failed", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "audit verification failed")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Audit == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit service not configured")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	logs, err := s.deps.Audit.List(r.Context(), limit)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("audit list failed", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleJobsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Jobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "jobs queue not configured")
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	list, err := s.deps.Jobs.List(r.Context(), limit)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("jobs list failed", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to load jobs")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleJobGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Jobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "jobs queue not configured")
		return
	}
	jobID := r.PathValue("jobId")
	job, err := s.deps.Jobs.Get(r.Context(), jobID)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("job get failed", "job_id", jobID, "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to load job")
		return
	}
	if job == nil {
		writeErr(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}
