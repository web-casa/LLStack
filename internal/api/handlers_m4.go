package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/optimizer"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/wordpress"
)

func (s *Server) logAndWriteM4Err(w http.ResponseWriter, op string, err error, code int, publicMsg string) {
	if s.deps.Log != nil {
		s.deps.Log.Warn("m4 api error", "op", op, "error", err)
	}
	writeErr(w, code, publicMsg)
}

// --- M4: Signed Backups & Automated Restore Rehearsal ---

func (s *Server) handleBackupSigningKeyGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Backups == nil || s.deps.Backups.Signer() == nil {
		writeErr(w, http.StatusServiceUnavailable, "backup signing keyring is not configured")
		return
	}
	kr := s.deps.Backups.Signer()
	writeJSON(w, http.StatusOK, map[string]any{
		"active_version": kr.ActiveKeyVersion(),
		"keys":           kr.ExportPublicKeys(),
	})
}

func (s *Server) handleBackupSigningKeyRotate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Backups == nil || s.deps.Backups.Signer() == nil {
		writeErr(w, http.StatusServiceUnavailable, "backup signing keyring is not configured")
		return
	}
	kr := s.deps.Backups.Signer()
	pub, err := kr.Rotate()
	if err != nil {
		s.logAndWriteM4Err(w, "backup.signing_key.rotate", err, http.StatusInternalServerError, "failed to rotate backup signing key")
		return
	}
	if s.deps.Audit != nil {
		_ = s.deps.Audit.Write(r.Context(), audit.Event{
			User:   u.Username,
			IP:     clientIP(r),
			Action: "backup.signing_key.rotate",
			Target: pub.Version,
			Result: "success",
			Extra:  map[string]any{"fingerprint": pub.Fingerprint},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_version": kr.ActiveKeyVersion(),
		"new_key":        pub,
		"keys":           kr.ExportPublicKeys(),
	})
}

func (s *Server) handleBackupRehearse(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Backups == nil {
		writeErr(w, http.StatusServiceUnavailable, "backup service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	backupID, err := strconv.ParseInt(r.PathValue("backupId"), 10, 64)
	if err != nil || backupID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid backupId")
		return
	}

	tier := "L1"
	if r.Body != nil {
		var req struct {
			Tier string `json:"tier"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		if dec.Decode(&req) == nil && strings.EqualFold(strings.TrimSpace(req.Tier), "L2") {
			tier = "L2"
		}
	}
	var rep *store.BackupRehearsal
	if tier == "L2" {
		rep, err = s.deps.Backups.RehearseRestoreL2(r.Context(), siteID, backupID)
	} else {
		rep, err = s.deps.Backups.RehearseRestore(r.Context(), siteID, backupID)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "backup not found")
		return
	}
	if errors.Is(err, backup.ErrRehearsalRunning) {
		writeErr(w, http.StatusConflict, "a restore rehearsal is already in progress for this site")
		return
	}
	if rep != nil {
		// Return structured rehearsal evidence (passed or failed) so UI can inspect exact proof.
		writeJSON(w, http.StatusOK, rep)
		return
	}
	s.logAndWriteM4Err(w, "backup.rehearse", err, http.StatusBadRequest, "restore rehearsal could not be started")
}

func (s *Server) handleBackupRehearsalsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Backups == nil {
		writeErr(w, http.StatusServiceUnavailable, "backup service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	list, err := s.deps.Backups.ListRehearsals(r.Context(), siteID, 30)
	if err != nil {
		s.logAndWriteM4Err(w, "backup.rehearsals.list", err, http.StatusInternalServerError, "failed to load restore rehearsals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rehearsals": list})
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Backups == nil {
		writeErr(w, http.StatusServiceUnavailable, "backup service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	backupID, err := strconv.ParseInt(r.PathValue("backupId"), 10, 64)
	if err != nil || backupID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid backupId")
		return
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	wantConfirm := "RESTORE-BACKUP-" + strconv.FormatInt(backupID, 10)
	if req.Confirm != wantConfirm {
		writeErr(w, http.StatusBadRequest, "explicit confirmation token "+wantConfirm+" is required")
		return
	}
	rec, err := s.deps.Store.GetBackupByID(r.Context(), backupID)
	if err != nil || rec == nil || rec.SiteID != siteID {
		writeErr(w, http.StatusNotFound, "backup not found")
		return
	}
	res, err := s.deps.Backups.Restore(r.Context(), siteID, rec.Location)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "backup not found")
			return
		}
		if errors.Is(err, backup.ErrBackupRunning) {
			writeErr(w, http.StatusConflict, "another backup or restore is already running for this site")
			return
		}
		s.logAndWriteM4Err(w, "backup.restore", err, http.StatusBadRequest, "backup restore failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"backup_id":      backupID,
		"location":       rec.Location,
		"files_restored": res.FilesRestored,
		"files_count":    res.FilesCount,
		"bytes_restored": res.BytesRestored,
		"dbs_restored":   res.DBsRestored,
		"duration_ms":    res.DurationMS,
	})
}

// --- M4: External Signed Audit Chain Checkpoints ---

func (s *Server) handleAuditCheckpointsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Checkpoints == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit checkpoint manager is not configured")
		return
	}
	list, err := s.deps.Checkpoints.List(r.Context(), 30)
	if err != nil {
		s.logAndWriteM4Err(w, "audit.checkpoints.list", err, http.StatusInternalServerError, "failed to load audit checkpoints")
		return
	}
	type verifiedCP struct {
		store.AuditCheckpoint
		Verified bool `json:"verified"`
	}
	out := make([]verifiedCP, 0, len(list))
	for _, cp := range list {
		out = append(out, verifiedCP{
			AuditCheckpoint: cp,
			Verified:        s.deps.Checkpoints.VerifyCheckpoint(cp) == nil,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkpoints": out})
}

func (s *Server) handleAuditCheckpointCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Checkpoints == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit checkpoint manager is not configured")
		return
	}
	var req struct {
		Destination string `json:"destination"`
		WebhookURL  string `json:"webhook_url"`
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
	cp, err := s.deps.Checkpoints.CreateAndPush(r.Context(), req.Destination, req.WebhookURL)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Warn("audit checkpoint create/push failed", "destination", req.Destination, "error", err)
		}
		if cp != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":      "audit checkpoint push failed",
				"checkpoint": cp,
			})
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid checkpoint request or audit chain integrity failed")
		return
	}
	writeJSON(w, http.StatusCreated, cp)
}

// --- M4: 5-Service Configuration Optimizer + 6 Server-Tier Presets ---

func (s *Server) handleOptimizerProfile(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Optimizer == nil {
		writeErr(w, http.StatusServiceUnavailable, "optimizer service is not configured")
		return
	}
	prof, err := s.deps.Optimizer.Profile(r.Context())
	if err != nil {
		s.logAndWriteM4Err(w, "optimizer.profile", err, http.StatusInternalServerError, "failed to collect hardware profile")
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handleOptimizerRecommend(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Optimizer == nil {
		writeErr(w, http.StatusServiceUnavailable, "optimizer service is not configured")
		return
	}
	tier := r.URL.Query().Get("tier")
	service := r.URL.Query().Get("service")
	phpVer := r.URL.Query().Get("php_version")

	recs, prof, err := s.deps.Optimizer.Recommend(r.Context(), tier, service, phpVer)
	if err != nil {
		s.logAndWriteM4Err(w, "optimizer.recommend", err, http.StatusBadRequest, "failed to compute optimizer recommendations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":         prof,
		"recommendations": recs,
	})
}

func (s *Server) handleOptimizerApply(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Optimizer == nil {
		writeErr(w, http.StatusServiceUnavailable, "optimizer service is not configured")
		return
	}
	var req optimizer.ApplyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	req.Actor = u.Username
	res, err := s.deps.Optimizer.Apply(r.Context(), req)
	if err != nil {
		s.logAndWriteM4Err(w, "optimizer.apply", err, http.StatusBadRequest, "failed to apply optimizer configuration")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOptimizerSnapshots(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Optimizer == nil {
		writeErr(w, http.StatusServiceUnavailable, "optimizer service is not configured")
		return
	}
	list, err := s.deps.Optimizer.ListSnapshots(r.Context(), 50)
	if err != nil {
		s.logAndWriteM4Err(w, "optimizer.snapshots", err, http.StatusInternalServerError, "failed to load optimizer snapshots")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": list})
}

func (s *Server) handleOptimizerRollback(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Optimizer == nil {
		writeErr(w, http.StatusServiceUnavailable, "optimizer service is not configured")
		return
	}
	snapID, err := strconv.ParseInt(r.PathValue("snapId"), 10, 64)
	if err != nil || snapID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid snapId")
		return
	}
	var req struct {
		Reload bool `json:"reload"`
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
	res, err := s.deps.Optimizer.Rollback(r.Context(), snapID, req.Reload, u.Username)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "snapshot not found")
		return
	}
	if err != nil {
		s.logAndWriteM4Err(w, "optimizer.rollback", err, http.StatusBadRequest, "failed to roll back optimizer snapshot")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- M4: WordPress Toolkit & Wordfence CVE Scanner ---

func (s *Server) handleWPInstancesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	list, err := s.deps.Wordpress.ListInstances(r.Context())
	if err != nil {
		s.logAndWriteM4Err(w, "wp.instances.list", err, http.StatusInternalServerError, "failed to list WordPress instances")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": list})
}

func (s *Server) handleWPVulnStatus(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireAuth(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	st, err := s.deps.Wordpress.VulnerabilityStatus(r.Context())
	if err != nil {
		s.logAndWriteM4Err(w, "wp.vuln.status", err, http.StatusInternalServerError, "failed to load vulnerability database status")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleWPVulnSync(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	st, err := s.deps.Wordpress.SyncVulnerabilities(r.Context(), u.Username)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.vuln.sync", err, http.StatusBadGateway, "failed to sync Wordfence vulnerability feed")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleWPSiteGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	inst, err := s.deps.Wordpress.GetInstance(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.site.get", err, http.StatusInternalServerError, "failed to load WordPress instance")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"detected": inst != nil,
		"instance": inst,
	})
}

func (s *Server) handleWPSiteScan(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	res, err := s.deps.Wordpress.ScanSite(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.site.scan", err, http.StatusBadGateway, "failed to scan WordPress installation")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWPOptionsGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	opts, err := s.deps.Wordpress.GetOptions(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.options.get", err, http.StatusBadRequest, "failed to read WordPress options")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"options": opts})
}

func (s *Server) handleWPOptionsPatch(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Options map[string]string `json:"options"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.UpdateOptions(r.Context(), siteID, req.Options, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.options.patch", err, http.StatusBadRequest, "failed to update WordPress options")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWPUsersList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	users, err := s.deps.Wordpress.ListUsers(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.users.list", err, http.StatusBadRequest, "failed to list WordPress users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleWPUserPassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	uid := r.PathValue("uid")
	var req struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.ChangeUserPassword(r.Context(), siteID, uid, req.Password, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.users.password", err, http.StatusBadRequest, "failed to update WordPress user password")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWPPluginsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	list, err := s.deps.Wordpress.ListPlugins(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.plugins.list", err, http.StatusBadRequest, "failed to list WordPress plugins")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": list})
}

func (s *Server) handleWPPluginInstall(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Slug     string `json:"slug"`
		Activate bool   `json:"activate"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.InstallPlugin(r.Context(), siteID, req.Slug, req.Activate, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.plugins.install", err, http.StatusBadRequest, "failed to install WordPress plugin")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "slug": req.Slug})
}

func (s *Server) handleWPPluginPatch(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	slug := r.PathValue("slug")
	var req struct {
		Action string `json:"action"` // activate | deactivate | update
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.MutatePlugin(r.Context(), siteID, slug, req.Action, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.plugins.patch", err, http.StatusBadRequest, "failed to modify WordPress plugin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slug": slug, "action": req.Action})
}

func (s *Server) handleWPPluginDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	slug := r.PathValue("slug")
	if err := s.deps.Wordpress.MutatePlugin(r.Context(), siteID, slug, "delete", u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.plugins.delete", err, http.StatusBadRequest, "failed to delete WordPress plugin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slug": slug})
}

func (s *Server) handleWPThemesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	list, err := s.deps.Wordpress.ListThemes(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.themes.list", err, http.StatusBadRequest, "failed to list WordPress themes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"themes": list})
}

func (s *Server) handleWPThemeInstall(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Slug     string `json:"slug"`
		Activate bool   `json:"activate"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.InstallTheme(r.Context(), siteID, req.Slug, req.Activate, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.themes.install", err, http.StatusBadRequest, "failed to install WordPress theme")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "slug": req.Slug})
}

func (s *Server) handleWPThemePatch(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	slug := r.PathValue("slug")
	var req struct {
		Action string `json:"action"` // activate | update
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Wordpress.MutateTheme(r.Context(), siteID, slug, req.Action, u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.themes.patch", err, http.StatusBadRequest, "failed to modify WordPress theme")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slug": slug, "action": req.Action})
}

func (s *Server) handleWPThemeDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	slug := r.PathValue("slug")
	if err := s.deps.Wordpress.MutateTheme(r.Context(), siteID, slug, "delete", u.Username); err != nil {
		s.logAndWriteM4Err(w, "wp.themes.delete", err, http.StatusBadRequest, "failed to delete WordPress theme")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slug": slug})
}

func (s *Server) handleWPAutoUpdateGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	pol, err := s.deps.Wordpress.GetAutoUpdate(r.Context(), siteID)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.auto_update.get", err, http.StatusBadRequest, "failed to load auto-update policy")
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleWPAutoUpdatePut(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req wordpress.AutoUpdatePolicy
	if !decodeBody(w, r, &req) {
		return
	}
	pol, err := s.deps.Wordpress.SetAutoUpdate(r.Context(), siteID, req, u.Username)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.auto_update.put", err, http.StatusBadRequest, "failed to save auto-update policy")
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleWPRedisCache(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		AutoEnable bool `json:"auto_enable"`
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
	res, err := s.deps.Wordpress.ConfigureRedisCache(r.Context(), siteID, req.AutoEnable, u.Username)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.redis_cache", err, http.StatusBadRequest, "failed to configure WordPress Redis object cache")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWPSecurityScan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	rep, err := s.deps.Wordpress.SecurityScan(r.Context(), siteID, u.Username)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.security_scan", err, http.StatusBadRequest, "WordPress security scan failed")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleWPHarden(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.Wordpress == nil {
		writeErr(w, http.StatusServiceUnavailable, "wordpress service is not configured")
		return
	}
	siteID := r.PathValue("id")
	if !s.verifySiteExists(w, r, siteID) {
		return
	}
	var req struct {
		Actions []string `json:"actions"`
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
	rep, applied, err := s.deps.Wordpress.Harden(r.Context(), siteID, req.Actions, u.Username)
	if err != nil {
		s.logAndWriteM4Err(w, "wp.harden", err, http.StatusBadRequest, "WordPress hardening failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"applied": applied,
		"report":  rep,
	})
}

// --- M4: Apache Migration Wizard (litehttpd-confconv sandbox) ---

func (s *Server) handleLitehttpdConfConvPreview(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	if s.deps.LiteHTTPD == nil {
		writeErr(w, http.StatusServiceUnavailable, "litehttpd service is not configured")
		return
	}
	var req litehttpd.ConfConvRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.deps.LiteHTTPD.ConvertApacheConfig(r.Context(), req, u.Username, clientIP(r))
	if err != nil {
		code, msg := mapLitehttpdErr(err)
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
