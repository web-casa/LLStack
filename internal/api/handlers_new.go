package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/cron"
	"github.com/web-casa/llstack-panel/internal/logger"
	"github.com/web-casa/llstack-panel/internal/security"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/wordpress"
)

// Deps'e yeni servisler eklendi — server.go'daki Deps struct'ı güncellenmeli.
// Bu dosya: Cron, Metrics, Security, Health, Logs handler'ları.

// --- Cron ---

func (s *Server) handleCronList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	jobs, err := s.deps.Cron.List(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, jobs)
}

func (s *Server) handleCronCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	var req cron.CreateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	id, err := s.deps.Cron.Create(r.Context(), siteID, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) handleCronUpdate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	jobID, err := strconv.ParseInt(r.PathValue("jobid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid job id")
		return
	}
	var req cron.CreateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Cron.Update(r.Context(), siteID, jobID, req); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cron job not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleCronDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	jobID, err := strconv.ParseInt(r.PathValue("jobid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid job id")
		return
	}
	if err := s.deps.Cron.Delete(r.Context(), siteID, jobID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "cron job not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Metrics ---

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	hours := 24
	if h := r.URL.Query().Get("hours"); h != "" {
		if v, err := strconv.Atoi(h); err == nil && v > 0 && v <= 168 {
			hours = v
		}
	}
	data, err := s.deps.Store.ListMetrics(r.Context(), siteID, hours)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, data)
}

// --- Security ---

func (s *Server) handleSecurityGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	wafEnabled, err := s.deps.Security.GetWAF(r.Context(), siteID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "site not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	profile, err := s.deps.Security.GetProfile(r.Context(), siteID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "site not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":     profile,
		"profiles":    security.Profiles,
		"waf_enabled": wafEnabled,
	})
}

func (s *Server) handleSecuritySet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	var req struct {
		Profile string `json:"profile"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Security.SetProfile(r.Context(), siteID, req.Profile); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "site not found")
		case errors.Is(err, security.ErrInvalidProfile):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSecurityWAF(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Security.SetWAF(r.Context(), siteID, req.Enabled); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "site not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Health ---

func (s *Server) handleHealthCheck(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	report := s.deps.Health.Run(r.Context())
	code := http.StatusOK
	if !report.Overall {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, report)
}

// --- Live Logs (SSE / EventSource) ---

func (s *Server) handleLogsTail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	logFile := r.URL.Query().Get("file")
	if logFile != "access" && logFile != "error" {
		logFile = "access"
	}

	opts := logger.TailOptions{
		SiteID:   siteID,
		LogFile:  logFile,
		LogsRoot: s.deps.Cfg.Paths.SitesRoot,
	}
	if s.deps.Priv != nil {
		opts.PrivRead = func(pctx context.Context, sid, lf string, offset int64, maxBytes, tailBytes int) (string, int64, error) {
			res, err := s.deps.Priv.Call(pctx, "logs.read_chunk", map[string]any{
				"site":       sid,
				"file":       lf,
				"offset":     offset,
				"max_bytes":  maxBytes,
				"tail_bytes": tailBytes,
			})
			if err != nil {
				return "", offset, err
			}
			content, _ := res["content"].(string)
			nextOff := offset
			if f, ok := res["next_offset"].(float64); ok {
				nextOff = int64(f)
			} else if n, ok := res["next_offset"].(int64); ok {
				nextOff = n
			}
			return content, nextOff, nil
		}
	}

	// Preflight log accessibility BEFORE committing HTTP 200 SSE headers so permission
	// or missing-site failures surface cleanly instead of closing an empty 200 stream.
	initial, nextOff, err := logger.Preflight(r.Context(), opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "site logs directory not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	lines := make(chan logger.TailLine, 64)
	ctx := r.Context()

	s.goSafe("logs.tail."+siteID, func() {
		defer close(lines)
		_ = logger.TailFrom(ctx, opts, initial, nextOff, lines)
	})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}
	enc := json.NewEncoder(w)

	for line := range lines {
		_, _ = w.Write([]byte("data: "))
		_ = enc.Encode(line)
		_, _ = w.Write([]byte("\n"))
		if canFlush {
			flusher.Flush()
		}
	}
}

// --- S3 & Cloudflare R2 Remote Storage ---

func (s *Server) handleS3SettingsGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	endpoint, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_endpoint")
	bucket, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_bucket")
	region, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_region")
	accessKey, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_access_key")
	secretKey, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_secret_key")
	enabled, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_enabled")
	timeoutStr, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_response_header_timeout_sec")
	timeoutSec, _ := strconv.Atoi(timeoutStr)

	writeJSON(w, http.StatusOK, map[string]any{
		"endpoint":                    endpoint,
		"bucket":                      bucket,
		"region":                      region,
		"access_key":                  accessKey,
		"enabled":                     enabled == "1",
		"has_secret":                  secretKey != "",
		"response_header_timeout_sec": timeoutSec,
	})
}

func (s *Server) handleS3SettingsSave(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	var req struct {
		Endpoint                 string `json:"endpoint"`
		Bucket                   string `json:"bucket"`
		Region                   string `json:"region"`
		AccessKey                string `json:"access_key"`
		SecretKey                string `json:"secret_key"`
		Enabled                  bool   `json:"enabled"`
		ResponseHeaderTimeoutSec *int   `json:"response_header_timeout_sec"`
	}
	if !decodeBody(w, r, &req) {
		return
	}

	var encSecret string
	if req.SecretKey != "" {
		if s.deps.Cipher == nil {
			writeErr(w, http.StatusInternalServerError, "encryption cipher unavailable; refusing plaintext s3 secret key")
			return
		}
		var err error
		encSecret, err = s.deps.Cipher.EncryptSetting(req.SecretKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to encrypt s3 secret key")
			return
		}
	}

	en := "0"
	if req.Enabled {
		en = "1"
	}
	kv := [][2]string{
		{"s3_endpoint", req.Endpoint},
		{"s3_bucket", req.Bucket},
		{"s3_region", req.Region},
		{"s3_access_key", req.AccessKey},
		{"s3_enabled", en},
	}
	if req.ResponseHeaderTimeoutSec != nil {
		kv = append(kv, [2]string{"s3_response_header_timeout_sec", strconv.Itoa(*req.ResponseHeaderTimeoutSec)})
	}
	if encSecret != "" {
		kv = append(kv, [2]string{"s3_secret_key", encSecret})
	}
	for _, pair := range kv {
		if err := s.deps.Store.SetSetting(r.Context(), pair[0], pair[1]); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to persist s3 setting "+pair[0]+": "+err.Error())
			return
		}
	}

	stagingDir := ""
	if s.deps.Cfg != nil && s.deps.Cfg.Paths.DataDir != "" {
		stagingDir = filepath.Join(s.deps.Cfg.Paths.DataDir, "tmp")
	}

	// Update live S3 storage engine (explicitly clearing in-memory client when disabled).
	if !req.Enabled {
		if s.deps.Backups != nil {
			s.deps.Backups.SetS3Storage(nil)
		}
	} else if req.Endpoint != "" && req.Bucket != "" && req.AccessKey != "" {
		sec := req.SecretKey
		if sec == "" {
			raw, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_secret_key")
			if s.deps.Cipher != nil {
				sec, _ = s.deps.Cipher.DecryptSetting(raw)
			} else {
				sec = raw
			}
		}
		timeoutSec := 0
		if req.ResponseHeaderTimeoutSec != nil {
			timeoutSec = *req.ResponseHeaderTimeoutSec
		} else if prevTO, ok, _ := s.deps.Store.GetSetting(r.Context(), "s3_response_header_timeout_sec"); ok && prevTO != "" {
			timeoutSec, _ = strconv.Atoi(prevTO)
		}
		s3Storage := backup.NewS3Storage(backup.S3Config{
			Endpoint:                 req.Endpoint,
			Bucket:                   req.Bucket,
			Region:                   req.Region,
			AccessKey:                req.AccessKey,
			SecretKey:                sec,
			StagingDir:               stagingDir,
			ResponseHeaderTimeoutSec: timeoutSec,
		})
		if s.deps.Backups != nil {
			s.deps.Backups.SetS3Storage(s3Storage)
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleS3Test(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	var req struct {
		Endpoint                 string `json:"endpoint"`
		Bucket                   string `json:"bucket"`
		Region                   string `json:"region"`
		AccessKey                string `json:"access_key"`
		SecretKey                string `json:"secret_key"`
		ResponseHeaderTimeoutSec int    `json:"response_header_timeout_sec"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.SecretKey == "" {
		raw, _, _ := s.deps.Store.GetSetting(r.Context(), "s3_secret_key")
		if s.deps.Cipher != nil {
			req.SecretKey, _ = s.deps.Cipher.DecryptSetting(raw)
		} else {
			req.SecretKey = raw
		}
	}
	stagingDir := ""
	if s.deps.Cfg != nil && s.deps.Cfg.Paths.DataDir != "" {
		stagingDir = filepath.Join(s.deps.Cfg.Paths.DataDir, "tmp")
	}

	s3Storage := backup.NewS3Storage(backup.S3Config{
		Endpoint:                 req.Endpoint,
		Bucket:                   req.Bucket,
		Region:                   req.Region,
		AccessKey:                req.AccessKey,
		SecretKey:                req.SecretKey,
		StagingDir:               stagingDir,
		ResponseHeaderTimeoutSec: req.ResponseHeaderTimeoutSec,
	})

	if err := s3Storage.TestConnection(r.Context()); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- WordPress 1-Click Installer ---

func (s *Server) handleWordpressInstall(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	var req wordpress.InstallRequest
	if !decodeBody(w, r, &req) {
		return
	}

	res, err := s.deps.Wordpress.Install(r.Context(), siteID, req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

