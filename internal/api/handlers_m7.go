package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/mcp"
	"github.com/web-casa/llstack-panel/internal/migratev1"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	sqliteMagicHeader     = "SQLite format 3\x00"
	maxMigrateUploadBytes = 128 << 20 // 128 MiB
	migratePlanTTL        = 15 * time.Minute
)

type migrateUploadSlot struct {
	ID        string
	Path      string
	SHA256    string
	Size      int64
	CreatedAt time.Time
}

type migratePlanSlot struct {
	PlanID        string
	UploadID      string
	SnapshotPath  string
	SnapshotSHA   string
	PlanHash      string
	SkipConflicts bool
	Secret        []byte // held ONLY in process memory; zeroed on consume or expiry
	ExpiresAt     time.Time
}

// --- M7-a: Panel Own Domain & Auto-HTTPS ---

func (s *Server) panelListenPort() int {
	if s.deps.Cfg != nil {
		if _, pStr, err := net.SplitHostPort(strings.TrimSpace(s.deps.Cfg.Listen.Address)); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p >= 1024 && p <= 65535 {
				return p
			}
		}
	}
	return 8080
}

func (s *Server) handlePanelDomainGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	cfg, err := s.deps.Store.GetPanelDomainConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":             cfg,
		"emergency_loopback": fmt.Sprintf("http://127.0.0.1:%d", s.panelListenPort()),
	})
}

func (s *Server) handlePanelDomainPrecheck(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	if err := ols.ValidateDomain(dom); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing, _ := s.deps.Store.GetDomainByName(r.Context(), dom); existing != nil {
		writeErr(w, http.StatusConflict, "domain is already assigned to site "+existing.SiteID)
		return
	}
	dCtx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(dCtx, dom)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":   dom,
		"resolved": err == nil && len(ips) > 0,
		"ips":      ips,
		"conflict": false,
	})
}

func (s *Server) handlePanelDomainPut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain       string `json:"domain"`
		HTTPSEnabled bool   `json:"https_enabled"`
		HSTSEnabled  bool   `json:"hsts_enabled"`
		ACMEEmail    string `json:"acme_email"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	if err := ols.ValidateDomain(dom); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Bidirectional exclusivity against site domains table
	if existing, _ := s.deps.Store.GetDomainByName(r.Context(), dom); existing != nil {
		writeErr(w, http.StatusConflict, "domain is already bound to managed site "+existing.SiteID)
		return
	}

	acmeRoot := ols.DefaultACMEWebroot
	certsRoot := "/etc/llstack/certs"
	if s.deps.Cfg != nil && s.deps.Cfg.SSL.ACMEWebroot != "" {
		acmeRoot = s.deps.Cfg.SSL.ACMEWebroot
	}

	certPath := filepath.ToSlash(filepath.Join(certsRoot, dom, "fullchain.pem"))
	keyPath := filepath.ToSlash(filepath.Join(certsRoot, dom, "privkey.pem"))
	status := "http_ready"
	if req.HTTPSEnabled {
		status = "https_active"
	}

	if s.deps.Priv != nil {
		if _, err := s.deps.Priv.Call(r.Context(), "panel.vhost_apply", map[string]any{
			"domain":        dom,
			"panel_port":    s.panelListenPort(),
			"acme_webroot":  acmeRoot,
			"cert_path":     certPath,
			"key_path":      keyPath,
			"https_enabled": req.HTTPSEnabled,
			"hsts_enabled":  req.HSTSEnabled,
		}); err != nil {
			writeErr(w, http.StatusBadGateway, "panel vhost apply failed: "+err.Error())
			return
		}
	}

	cfg := store.PanelDomainConfig{
		Domain:       dom,
		HTTPSEnabled: req.HTTPSEnabled,
		HSTSEnabled:  req.HSTSEnabled,
		ACMEEmail:    strings.TrimSpace(req.ACMEEmail),
		Status:       status,
	}
	if err := s.deps.Store.SavePanelDomainConfig(r.Context(), cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Store.SetSetting(r.Context(), "panel.domain", dom)
	if req.HTTPSEnabled {
		_ = s.deps.Store.SetSetting(r.Context(), "panel.https_enabled", "1")
	} else {
		_ = s.deps.Store.SetSetting(r.Context(), "panel.https_enabled", "0")
	}

	s.auditAction(r.Context(), u.Username, "panel.domain.bind", dom, map[string]any{
		"https_enabled": req.HTTPSEnabled,
		"hsts_enabled":  req.HSTSEnabled,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             status,
		"config":             cfg,
		"emergency_loopback": fmt.Sprintf("http://127.0.0.1:%d", s.panelListenPort()),
	})
}

func (s *Server) handlePanelDomainDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Priv != nil {
		if _, err := s.deps.Priv.Call(r.Context(), "panel.vhost_remove", map[string]any{}); err != nil {
			writeErr(w, http.StatusBadGateway, "panel vhost remove failed: "+err.Error())
			return
		}
	}
	_ = s.deps.Store.SavePanelDomainConfig(r.Context(), store.PanelDomainConfig{Status: "unbound"})
	_ = s.deps.Store.SetSetting(r.Context(), "panel.domain", "")
	_ = s.deps.Store.SetSetting(r.Context(), "panel.https_enabled", "0")
	s.auditAction(r.Context(), u.Username, "panel.domain.unbind", "system", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "unbound"})
}

// --- M7-b: v1 -> v2 Migration Wizard Web UI (Hard Constraint #8) ---

func (s *Server) migrateUploadsDir() (string, error) {
	if s.deps.Cfg != nil && strings.TrimSpace(s.deps.Cfg.Database.Path) != "" {
		return filepath.Join(filepath.Dir(s.deps.Cfg.Database.Path), "migrate-uploads"), nil
	}
	if s.deps.Cfg != nil && strings.TrimSpace(s.deps.Cfg.Paths.DataDir) != "" {
		return filepath.Join(s.deps.Cfg.Paths.DataDir, "migrate-uploads"), nil
	}
	return "", fmt.Errorf("panel database directory not configured")
}

func (s *Server) pruneExpiredMigrateSlotsLocked(now time.Time) {
	for id, pl := range s.migratePlans {
		if now.After(pl.ExpiresAt) {
			clear(pl.Secret)
			delete(s.migratePlans, id)
		}
	}
	for id, up := range s.migrateUploads {
		if now.Sub(up.CreatedAt) > time.Hour {
			_ = os.Remove(up.Path)
			delete(s.migrateUploads, id)
		}
	}
}

func (s *Server) handleMigrateV1Upload(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMigrateUploadBytes+1024)
	data, err := io.ReadAll(io.LimitReader(r.Body, maxMigrateUploadBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read uploaded database: "+err.Error())
		return
	}
	if len(data) > maxMigrateUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "uploaded v1 database exceeds 128 MiB limit")
		return
	}
	if len(data) < len(sqliteMagicHeader) || string(data[:len(sqliteMagicHeader)]) != sqliteMagicHeader {
		writeErr(w, http.StatusBadRequest, "invalid file: missing SQLite format 3 magic header")
		return
	}

	dir, dirErr := s.migrateUploadsDir()
	if dirErr != nil {
		writeErr(w, http.StatusServiceUnavailable, dirErr.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "prepare upload dir failed")
		return
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	uploadID := "migup_" + hex.EncodeToString(rnd[:])
	dstPath := filepath.Join(dir, uploadID+".db")
	if err := os.WriteFile(dstPath, data, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "persist uploaded db failed")
		return
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	s.migrateMu.Lock()
	s.pruneExpiredMigrateSlotsLocked(time.Now().UTC())
	s.migrateUploads[uploadID] = &migrateUploadSlot{
		ID:        uploadID,
		Path:      dstPath,
		SHA256:    shaHex,
		Size:      int64(len(data)),
		CreatedAt: time.Now().UTC(),
	}
	s.migrateMu.Unlock()

	s.auditAction(r.Context(), u.Username, "migrate_v1.upload", uploadID, map[string]any{"size": len(data), "sha256": shaHex})
	writeJSON(w, http.StatusCreated, map[string]any{
		"upload_id": uploadID,
		"size":      len(data),
		"sha256":    shaHex,
	})
}

func (s *Server) handleMigrateV1DryRun(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		UploadID      string `json:"upload_id"`
		JWTSecret     string `json:"jwt_secret"`
		SkipConflicts bool   `json:"skip_conflicts"`
	}
	if !decodeBody(w, r, &req) {
		return
	}

	s.migrateMu.Lock()
	s.pruneExpiredMigrateSlotsLocked(time.Now().UTC())
	up, exists := s.migrateUploads[strings.TrimSpace(req.UploadID)]
	s.migrateMu.Unlock()
	if !exists || up == nil {
		writeErr(w, http.StatusNotFound, "uploaded v1 database not found or expired")
		return
	}

	// Hard Constraint #8: TargetDBPath is ALWAYS fixed server-side (never client-supplied);
	// DisableDiskSecretProbe is ALWAYS true in Web UI.
	targetDBPath := ""
	if s.deps.Cfg != nil {
		targetDBPath = s.deps.Cfg.Database.Path
	}
	opts := migratev1.Options{
		SourceDBPath:           up.Path,
		TargetDBPath:           targetDBPath,
		V1Secret:               strings.TrimSpace(req.JWTSecret),
		DisableDiskSecretProbe: true,
		SkipConflicts:          req.SkipConflicts,
		Actor:                  u.Username,
	}
	rep, err := migratev1.Run(r.Context(), "dry-run", opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "dry-run failed: "+err.Error())
		return
	}

	// Compute deterministic plan_hash bound to immutable snapshot SHA-256 + options.
	h := sha256.New()
	fmt.Fprintf(h, "%s|skip=%v|sites=%d|users=%d", up.SHA256, req.SkipConflicts, rep.Counts["sites"], rep.Counts["users"])
	planHash := hex.EncodeToString(h.Sum(nil))

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	planID := "migplan_" + hex.EncodeToString(rnd[:])

	var secCopy []byte
	if trimmed := strings.TrimSpace(req.JWTSecret); trimmed != "" {
		secCopy = []byte(trimmed)
	}

	s.migrateMu.Lock()
	s.migratePlans[planID] = &migratePlanSlot{
		PlanID:        planID,
		UploadID:      up.ID,
		SnapshotPath:  up.Path,
		SnapshotSHA:   up.SHA256,
		PlanHash:      planHash,
		SkipConflicts: req.SkipConflicts,
		Secret:        secCopy,
		ExpiresAt:     time.Now().UTC().Add(migratePlanTTL),
	}
	s.migrateMu.Unlock()

	s.auditAction(r.Context(), u.Username, "migrate_v1.dry_run", planID, map[string]any{
		"plan_hash": planHash,
		"ready":     rep.Ready,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"plan_id":    planID,
		"plan_hash":  planHash,
		"expires_at": time.Now().UTC().Add(migratePlanTTL).Format(time.RFC3339),
		"report":     rep,
	})
}

func (s *Server) handleMigrateV1Apply(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		PlanID   string `json:"plan_id"`
		PlanHash string `json:"plan_hash"`
		Confirm  string `json:"confirm"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Confirm != "APPLY-MIGRATE-V1" {
		writeErr(w, http.StatusBadRequest, "explicit confirmation token APPLY-MIGRATE-V1 is required")
		return
	}

	s.migrateMu.Lock()
	s.pruneExpiredMigrateSlotsLocked(time.Now().UTC())
	plan, exists := s.migratePlans[strings.TrimSpace(req.PlanID)]
	if exists {
		delete(s.migratePlans, plan.PlanID) // one-shot consumption
	}
	s.migrateMu.Unlock()

	if !exists || plan == nil {
		writeErr(w, http.StatusNotFound, "migration plan not found, expired, or already consumed")
		return
	}
	defer clear(plan.Secret) // ALWAYS zero jwt_secret bytes on exit

	if plan.PlanHash != strings.TrimSpace(req.PlanHash) {
		writeErr(w, http.StatusConflict, "plan_hash mismatch — re-run dry-run before applying")
		return
	}

	// Re-verify immutable uploaded snapshot SHA-256 on disk before apply!
	rawSnap, err := os.ReadFile(plan.SnapshotPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "uploaded snapshot no longer accessible")
		return
	}
	curSum := sha256.Sum256(rawSnap)
	if hex.EncodeToString(curSum[:]) != plan.SnapshotSHA {
		writeErr(w, http.StatusConflict, "uploaded v1 database changed after dry-run (hash mismatch)")
		return
	}

	targetDBPath := ""
	if s.deps.Cfg != nil {
		targetDBPath = s.deps.Cfg.Database.Path
	}
	if targetDBPath == "" {
		writeErr(w, http.StatusServiceUnavailable, "target v2 database path not configured")
		return
	}
	targetMasterKey := s.deps.MasterKey
	if len(targetMasterKey) == 0 && s.deps.Cfg != nil && strings.TrimSpace(s.deps.Cfg.Paths.DataDir) != "" {
		kp := filepath.Join(s.deps.Cfg.Paths.DataDir, "master.key")
		if b, rErr := os.ReadFile(kp); rErr == nil && len(b) == 32 {
			targetMasterKey = b
		}
	}
	opts := migratev1.Options{
		SourceDBPath:           plan.SnapshotPath,
		TargetDBPath:           targetDBPath,
		TargetMasterKey:        targetMasterKey,
		V1Secret:               string(plan.Secret),
		DisableDiskSecretProbe: true,
		SkipConflicts:          plan.SkipConflicts,
		Actor:                  u.Username,
	}
	rep, err := migratev1.Run(r.Context(), "apply", opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "migration apply failed: "+err.Error())
		return
	}

	// Clean up uploaded file once applied
	_ = os.Remove(plan.SnapshotPath)
	s.auditAction(r.Context(), u.Username, "migrate_v1.apply", plan.PlanID, map[string]any{
		"plan_hash": plan.PlanHash,
		"applied":   rep.Applied,
		"imported":  rep.ImportedCounts,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "applied",
		"report": rep,
	})
}

// --- M7-c: MCP Hub Admin API & Skill Tarball ---

func (s *Server) handleMCPStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	baseURL := "http://127.0.0.1:" + strconv.Itoa(s.panelListenPort())
	if cfg, err := s.deps.Store.GetPanelDomainConfig(r.Context()); err == nil && cfg != nil && cfg.Domain != "" {
		scheme := "http"
		if cfg.HTTPSEnabled {
			scheme = "https"
		}
		baseURL = scheme + "://" + cfg.Domain
	} else if s.isHTTPSRequest(r) && r.Host != "" {
		// Only reflect Host when validated under trusted HTTPS reverse proxy; otherwise keep safe loopback URL.
		baseURL = "https://" + r.Host
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":          s.mcp.IsEnabled(r.Context()),
		"allow_write":      s.mcp.AllowWrite(r.Context()),
		"protocol_version": mcp.ProtocolVersion,
		"endpoint":         strings.TrimRight(baseURL, "/") + "/mcp",
		"snippets":         mcp.BuildClientSnippets(baseURL),
	})
}

func (s *Server) handleMCPConfigPut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Enabled    *bool `json:"enabled"`
		AllowWrite *bool `json:"allow_write"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Enabled != nil {
		val := "0"
		if *req.Enabled {
			val = "1"
		}
		_ = s.deps.Store.SetSetting(r.Context(), mcp.SettingEnabledKey, val)
	}
	if req.AllowWrite != nil {
		val := "0"
		if *req.AllowWrite {
			val = "1"
		}
		_ = s.deps.Store.SetSetting(r.Context(), mcp.SettingAllowWriteKey, val)
	}
	s.auditAction(r.Context(), u.Username, "mcp.config.update", "system", map[string]any{
		"enabled":     s.mcp.IsEnabled(r.Context()),
		"allow_write": s.mcp.AllowWrite(r.Context()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     s.mcp.IsEnabled(r.Context()),
		"allow_write": s.mcp.AllowWrite(r.Context()),
	})
}

func (s *Server) handleMCPProposalsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.Store.ListMCPProposals(r.Context(), 0, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleMCPSkillDownload(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireAuth(w, r); !ok {
		return
	}
	blob, err := mcp.BuildSkillTarGz()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "build skill bundle failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="llstack-skill.tar.gz"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, bytes.NewReader(blob))
}
