package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/failpoint"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

var (
	reDirAuthUser  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	reRemoteHost   = regexp.MustCompile(`^[a-zA-Z0-9.:/-]{1,128}$`)
	reRealmSafeAPI = regexp.MustCompile(`^[a-zA-Z0-9 _.:-]{1,64}$`)
	reRedirSrcAPI  = regexp.MustCompile(`^/[a-zA-Z0-9._/~-]{0,255}$`)
)

func (s *Server) reconcileSiteVhost(ctx context.Context, siteID string) error {
	if s.deps.Sites == nil {
		return nil
	}
	return s.deps.Sites.ReconcileVhost(ctx, siteID)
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

func (s *Server) syncSiteHtpasswd(ctx context.Context, siteID string) error {
	if s.deps.Priv == nil {
		return nil
	}
	rows, err := s.deps.Store.ListSiteDirAuth(ctx, siteID)
	if err != nil {
		return err
	}
	// Group credentials strictly by protected path_prefix so credentials for /private-a
	// can NEVER unlock /private-b!
	files := map[string][]map[string]string{}
	for _, r := range rows {
		fname := ols.DirAuthFilename(r.PathPrefix)
		files[fname] = append(files[fname], map[string]string{"username": r.Username, "hash": r.PasswordHash})
	}
	_, err = s.deps.Priv.Call(ctx, "site.htpasswd_sync", map[string]any{
		"site":  siteID,
		"files": files,
	})
	return err
}

// --- 1. Site Domains (Aliases, Delete, Primary Swap) ---

func (s *Server) handleSiteDomainsList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListDomainsBySite(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleSiteDomainAdd(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Kind   string `json:"kind"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	if err := ols.ValidateDomain(dom); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "alias"
	}
	if kind != "alias" && kind != "sub" {
		writeErr(w, http.StatusBadRequest, "kind must be 'alias' or 'sub'")
		return
	}
	if existing, err := s.deps.Store.GetDomainByName(r.Context(), dom); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if existing != nil {
		writeErr(w, http.StatusConflict, "domain already assigned to a site")
		return
	}
	if panelDom, found, _ := s.deps.Store.GetSetting(r.Context(), "panel.domain"); found && panelDom != "" && strings.EqualFold(panelDom, dom) {
		writeErr(w, http.StatusConflict, "domain is reserved by the panel console")
		return
	}
	id, err := s.deps.Store.InsertDomain(r.Context(), store.Domain{
		SiteID: siteID,
		Domain: dom,
		Kind:   kind,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_, _ = s.deps.Store.DeleteDomainByID(r.Context(), siteID, id)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.domain.add", siteID, map[string]any{"domain": dom, "kind": kind})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "site_id": siteID, "domain": dom, "kind": kind})
}

func (s *Server) handleSiteDomainDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	prev, err := s.deps.Store.GetDomainByID(r.Context(), domID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prev == nil || prev.SiteID != siteID || prev.Kind == "main" {
		writeErr(w, http.StatusNotFound, "alias domain not found (cannot remove primary domain)")
		return
	}
	deleted, err := s.deps.Store.DeleteDomainByID(r.Context(), siteID, domID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "alias domain not found (cannot remove primary domain)")
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		if restID, rErr := s.deps.Store.InsertDomain(r.Context(), store.Domain{
			SiteID: prev.SiteID,
			Domain: prev.Domain,
			Kind:   prev.Kind,
		}); rErr != nil {
			if s.deps.Log != nil {
				s.deps.Log.Error("failed to restore deleted alias domain after reconcile failure", "site", siteID, "domain", prev.Domain, "error", rErr)
			}
		} else if prev.SSLenabled == 1 {
			_ = s.deps.Store.SetDomainSSL(r.Context(), restID, true)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (domain restored): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.domain.delete", siteID, map[string]any{"domain_id": domID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSiteDomainSetPrimary(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	var prevPrimaryID int64
	var prevPrimaryHadSSL bool
	if curDoms, lErr := s.deps.Store.ListDomainsBySite(r.Context(), siteID); lErr == nil {
		for _, d := range curDoms {
			if d.Kind == "main" {
				prevPrimaryID = d.ID
				prevPrimaryHadSSL = d.SSLenabled == 1
				break
			}
		}
	}
	newPrimary, err := s.deps.Store.SwapPrimaryDomain(r.Context(), siteID, domID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		if prevPrimaryID > 0 {
			_, _ = s.deps.Store.SwapPrimaryDomain(r.Context(), siteID, prevPrimaryID)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (primary domain rolled back): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.domain.primary", siteID, map[string]any{"domain": newPrimary})
	resp := map[string]any{"status": "ok", "primary_domain": newPrimary}
	if prevPrimaryHadSSL {
		resp["ssl_notice"] = "verify or re-issue TLS certificate for the new primary domain"
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- 2. Site Hosting Governance (doc_root_rel, maintenance_mode, force_https, suspend/resume) ---

func (s *Server) handleSiteHostingGet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil || st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	forceHTTPS := true
	var flags map[string]any
	if st.FeatureFlags != "" && json.Unmarshal([]byte(st.FeatureFlags), &flags) == nil {
		if v, ok := flags["tls_redirect"].(bool); ok {
			forceHTTPS = v
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site_id":          st.ID,
		"status":           st.Status,
		"doc_root_rel":     st.DocRootRel,
		"maintenance_mode": st.MaintenanceMode,
		"force_https":      forceHTTPS,
	})
}

func (s *Server) handleSiteHostingPut(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		DocRootRel      string `json:"doc_root_rel"`
		MaintenanceMode bool   `json:"maintenance_mode"`
		ForceHTTPS      *bool  `json:"force_https"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	rel := strings.Trim(strings.TrimSpace(req.DocRootRel), "/")
	if err := ols.ValidateDocRootRel(rel); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil || st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	prevRel := st.DocRootRel
	prevMaint := st.MaintenanceMode
	prevFlags := st.FeatureFlags

	if err := s.deps.Store.UpdateSiteGovernance(r.Context(), siteID, rel, req.MaintenanceMode); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.ForceHTTPS != nil {
		flags := map[string]any{}
		if st.FeatureFlags != "" {
			_ = json.Unmarshal([]byte(st.FeatureFlags), &flags)
		}
		flags["tls_redirect"] = *req.ForceHTTPS
		raw, _ := json.Marshal(flags)
		_ = s.deps.Store.UpdateSiteFeatureFlags(r.Context(), siteID, string(raw))
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_ = s.deps.Store.UpdateSiteGovernance(r.Context(), siteID, prevRel, prevMaint)
		if req.ForceHTTPS != nil {
			_ = s.deps.Store.UpdateSiteFeatureFlags(r.Context(), siteID, prevFlags)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.hosting.update", siteID, map[string]any{
		"doc_root_rel":     rel,
		"maintenance_mode": req.MaintenanceMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"doc_root_rel":     rel,
		"maintenance_mode": req.MaintenanceMode,
	})
}

func (s *Server) handleSiteSuspend(w http.ResponseWriter, r *http.Request) {
	s.setSiteSuspension(w, r, true)
}

func (s *Server) handleSiteResume(w http.ResponseWriter, r *http.Request) {
	s.setSiteSuspension(w, r, false)
}

func (s *Server) setSiteSuspension(w http.ResponseWriter, r *http.Request, suspend bool) {
	siteID := r.PathValue("id")
	// Administrative governance: ONLY strict admin may suspend or resume a site
	// so a suspended tenant cannot self-unsuspend!
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	curSite, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil || curSite == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	if curSite.Status != "active" && curSite.Status != "suspended" {
		writeErr(w, http.StatusConflict, "cannot suspend or resume site in status "+curSite.Status)
		return
	}
	targetStatus := "active"
	action := "site.resume"
	if suspend {
		targetStatus = "suspended"
		action = "site.suspend"
	}
	prevStatus := curSite.Status
	if err := s.deps.Store.SetSiteStatus(r.Context(), siteID, targetStatus); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_ = s.deps.Store.SetSiteStatus(r.Context(), siteID, prevStatus)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, action, siteID, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": targetStatus})
}

// --- 3. Redirects, Directory Privacy, IP Rules, Custom Error Pages ---

func (s *Server) handleRedirectsList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteRedirects(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleRedirectCreate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		SourcePath    string `json:"source_path"`
		TargetURL     string `json:"target_url"`
		StatusCode    int    `json:"status_code"`
		PreserveQuery *bool  `json:"preserve_query"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.StatusCode == 0 {
		req.StatusCode = 301
	}
	if req.StatusCode != 301 && req.StatusCode != 302 {
		writeErr(w, http.StatusBadRequest, "status_code must be 301 or 302")
		return
	}
	src := strings.TrimSpace(req.SourcePath)
	tgt := strings.TrimSpace(req.TargetURL)
	if !reRedirSrcAPI.MatchString(src) || strings.Contains(src, "..") || ols.HasTemplateInjectionChars(src) {
		writeErr(w, http.StatusBadRequest, "invalid source_path")
		return
	}
	low := strings.ToLower(tgt)
	if !(strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(tgt, "/")) {
		writeErr(w, http.StatusBadRequest, "target_url must start with https://, http://, or /")
		return
	}
	if len(tgt) > 512 || strings.ContainsAny(tgt, " \t\r\n\x00\"'{};") || strings.Contains(tgt, "END_rules") {
		writeErr(w, http.StatusBadRequest, "invalid characters in target_url")
		return
	}
	pq := true
	if req.PreserveQuery != nil {
		pq = *req.PreserveQuery
	}
	id, err := s.deps.Store.InsertSiteRedirect(r.Context(), store.SiteRedirect{
		SiteID:        siteID,
		SourcePath:    src,
		TargetURL:     tgt,
		StatusCode:    req.StatusCode,
		PreserveQuery: pq,
		Enabled:       true,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_, _ = s.deps.Store.DeleteSiteRedirect(r.Context(), siteID, id)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.redirect.create", siteID, map[string]any{"source": src, "target": tgt})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleRedirectDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	ruleID, err := strconv.ParseInt(r.PathValue("ruleId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	rows, err := s.deps.Store.ListSiteRedirects(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var prev *store.SiteRedirect
	for i := range rows {
		if rows[i].ID == ruleID {
			cp := rows[i]
			prev = &cp
			break
		}
	}
	if prev == nil {
		writeErr(w, http.StatusNotFound, "redirect rule not found")
		return
	}
	deleted, err := s.deps.Store.DeleteSiteRedirect(r.Context(), siteID, ruleID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "redirect rule not found")
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		if _, rErr := s.deps.Store.InsertSiteRedirect(r.Context(), *prev); rErr != nil && s.deps.Log != nil {
			s.deps.Log.Error("failed to restore deleted redirect rule after reconcile failure", "site", siteID, "rule_id", ruleID, "error", rErr)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (redirect restored): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.redirect.delete", siteID, map[string]any{"rule_id": ruleID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleDirPrivacyList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteDirAuth(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDirPrivacyCreate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		PathPrefix string `json:"path_prefix"`
		Realm      string `json:"realm"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	prefix := strings.TrimSpace(req.PathPrefix)
	if !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "..") || ols.HasTemplateInjectionChars(prefix) {
		writeErr(w, http.StatusBadRequest, "invalid path_prefix")
		return
	}
	if strings.HasPrefix(prefix, "/.well-known") {
		writeErr(w, http.StatusBadRequest, "cannot password-protect /.well-known ACME path")
		return
	}
	realm := strings.TrimSpace(req.Realm)
	if realm == "" {
		realm = "Restricted Area"
	}
	if !reRealmSafeAPI.MatchString(realm) || ols.HasTemplateInjectionChars(realm) {
		writeErr(w, http.StatusBadRequest, "invalid realm (allowed: ASCII letters, digits, spaces, _ . : -, max 64)")
		return
	}
	if !reDirAuthUser.MatchString(req.Username) {
		writeErr(w, http.StatusBadRequest, "invalid username (allowed: a-zA-Z0-9._-, 1..64)")
		return
	}
	if len(req.Password) < 8 || len(req.Password) > 128 {
		writeErr(w, http.StatusBadRequest, "password must be 8..128 characters")
		return
	}
	hash, err := priv.HashAPR1(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "password hash failed")
		return
	}
	var prevEntry *store.SiteDirAuth
	if existingRows, lErr := s.deps.Store.ListSiteDirAuth(r.Context(), siteID); lErr == nil {
		for i := range existingRows {
			if existingRows[i].PathPrefix == prefix && existingRows[i].Username == req.Username {
				cp := existingRows[i]
				prevEntry = &cp
				break
			}
		}
	}
	id, err := s.deps.Store.UpsertSiteDirAuth(r.Context(), store.SiteDirAuth{
		SiteID:       siteID,
		PathPrefix:   prefix,
		Realm:        realm,
		Username:     req.Username,
		PasswordHash: hash,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rollbackDirAuth := func() {
		if prevEntry != nil {
			_, _ = s.deps.Store.UpsertSiteDirAuth(r.Context(), *prevEntry)
		} else {
			_, _ = s.deps.Store.DeleteSiteDirAuth(r.Context(), siteID, id)
		}
		_ = s.syncSiteHtpasswd(r.Context(), siteID)
	}
	if err := s.syncSiteHtpasswd(r.Context(), siteID); err != nil {
		rollbackDirAuth()
		writeErr(w, http.StatusBadGateway, "htpasswd sync failed: "+err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		rollbackDirAuth()
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.dir_privacy.upsert", siteID, map[string]any{"path_prefix": prefix, "username": req.Username})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleDirPrivacyDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	authID, err := strconv.ParseInt(r.PathValue("authId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid auth id")
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	rows, err := s.deps.Store.ListSiteDirAuth(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var prev *store.SiteDirAuth
	for i := range rows {
		if rows[i].ID == authID {
			cp := rows[i]
			prev = &cp
			break
		}
	}
	if prev == nil {
		writeErr(w, http.StatusNotFound, "directory auth entry not found")
		return
	}
	deleted, err := s.deps.Store.DeleteSiteDirAuth(r.Context(), siteID, authID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "directory auth entry not found")
		return
	}
	restoreDirAuth := func() {
		if _, rErr := s.deps.Store.UpsertSiteDirAuth(r.Context(), *prev); rErr != nil && s.deps.Log != nil {
			s.deps.Log.Error("failed to restore deleted dir auth entry", "site", siteID, "auth_id", authID, "error", rErr)
		}
		_ = s.syncSiteHtpasswd(r.Context(), siteID)
	}
	if err := s.syncSiteHtpasswd(r.Context(), siteID); err != nil {
		restoreDirAuth()
		writeErr(w, http.StatusBadGateway, "htpasswd sync failed (entry restored): "+err.Error())
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		restoreDirAuth()
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (entry restored): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.dir_privacy.delete", siteID, map[string]any{"auth_id": authID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleIPRulesList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteIPRules(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleIPRuleCreate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		Mode string `json:"mode"`
		CIDR string `json:"cidr"`
		Note string `json:"note"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Mode != "allow" && req.Mode != "deny" {
		writeErr(w, http.StatusBadRequest, "mode must be 'allow' or 'deny'")
		return
	}
	cidr := strings.TrimSpace(req.CIDR)
	if strings.Contains(cidr, "/") {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid CIDR notation")
			return
		}
	} else {
		if _, err := netip.ParseAddr(cidr); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid IP address")
			return
		}
	}
	id, err := s.deps.Store.InsertSiteIPRule(r.Context(), store.SiteIPRule{
		SiteID: siteID,
		Mode:   req.Mode,
		CIDR:   cidr,
		Note:   strings.TrimSpace(req.Note),
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_, _ = s.deps.Store.DeleteSiteIPRule(r.Context(), siteID, id)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.ip_rule.create", siteID, map[string]any{"mode": req.Mode, "cidr": cidr})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleIPRuleDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	ruleID, err := strconv.ParseInt(r.PathValue("ruleId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	rows, err := s.deps.Store.ListSiteIPRules(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var prev *store.SiteIPRule
	for i := range rows {
		if rows[i].ID == ruleID {
			cp := rows[i]
			prev = &cp
			break
		}
	}
	if prev == nil {
		writeErr(w, http.StatusNotFound, "ip rule not found")
		return
	}
	deleted, err := s.deps.Store.DeleteSiteIPRule(r.Context(), siteID, ruleID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "ip rule not found")
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		if _, rErr := s.deps.Store.InsertSiteIPRule(r.Context(), *prev); rErr != nil && s.deps.Log != nil {
			s.deps.Log.Error("failed to restore deleted ip rule after reconcile failure", "site", siteID, "rule_id", ruleID, "error", rErr)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (ip rule restored): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.ip_rule.delete", siteID, map[string]any{"rule_id": ruleID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleErrorPagesGet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteErrorPages(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleErrorPagesPut(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		Pages []struct {
			StatusCode int    `json:"status_code"`
			TargetPath string `json:"target_path"`
		} `json:"pages"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	validCodes := map[int]bool{400: true, 401: true, 403: true, 404: true, 500: true, 502: true, 503: true, 504: true}
	pages := make([]store.SiteErrorPage, 0, len(req.Pages))
	for _, p := range req.Pages {
		if !validCodes[p.StatusCode] {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported status_code %d", p.StatusCode))
			return
		}
		tp := strings.TrimSpace(p.TargetPath)
		if !strings.HasPrefix(tp, "/") || strings.Contains(tp, "..") || ols.HasTemplateInjectionChars(tp) {
			writeErr(w, http.StatusBadRequest, "invalid target_path")
			return
		}
		pages = append(pages, store.SiteErrorPage{SiteID: siteID, StatusCode: p.StatusCode, TargetPath: tp})
	}
	prevPages, _ := s.deps.Store.ListSiteErrorPages(r.Context(), siteID)
	if err := s.deps.Store.ReplaceSiteErrorPages(r.Context(), siteID, pages); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reconcileSiteVhost(r.Context(), siteID); err != nil {
		_ = s.deps.Store.ReplaceSiteErrorPages(r.Context(), siteID, prevPages)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.error_pages.update", siteID, map[string]any{"count": len(pages)})
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "count": len(pages)})
}

// --- 4. Generic Local Loopback Reverse Proxy (Hard Constraint #3) ---

func (s *Server) reservedLoopbackPorts() map[int]string {
	blocked := map[int]string{
		22:    "ssh",
		80:    "http",
		443:   "https",
		2222:  "sftp",
		2375:  "docker",
		2376:  "docker-tls",
		3306:  "mariadb/mysql",
		5432:  "postgresql",
		6379:  "redis/valkey",
		7080:  "litehttpd-webadmin",
		8080:  "llstack-panel",
		8443:  "panel-https",
		9100:  "node-exporter",
		11211: "memcached",
	}
	if s.deps.Cfg != nil {
		if _, pStr, err := net.SplitHostPort(strings.TrimSpace(s.deps.Cfg.Listen.Address)); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				blocked[p] = "llstack-panel"
			}
		}
		if _, pStr, err := net.SplitHostPort(strings.TrimSpace(s.deps.Cfg.SFTP.Address)); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				blocked[p] = "sftp"
			}
		}
		if s.deps.Cfg.Postgres.Port > 0 {
			blocked[s.deps.Cfg.Postgres.Port] = "postgresql"
		}
	}
	return blocked
}

func (s *Server) validateProxyUpstreamPolicy(ctx context.Context, siteID, upstreamAddr string, isAdmin bool) error {
	port, err := ols.ValidateLoopbackUpstream(upstreamAddr)
	if err != nil {
		return err
	}
	if svc, blocked := s.reservedLoopbackPorts()[port]; blocked {
		return fmt.Errorf("loopback port %d is reserved for system service (%s)", port, svc)
	}
	nodePorts, err := s.deps.Store.ListAllNodeAppPorts(ctx)
	if err != nil {
		return err
	}
	if ownerSite, taken := nodePorts[port]; taken && ownerSite != siteID {
		return fmt.Errorf("loopback port %d belongs to another site's runtime", port)
	}
	if !isAdmin {
		// Non-admin tenants may ONLY proxy to their own site's registered Node.js runtime port
		if ownerSite, ok := nodePorts[port]; !ok || ownerSite != siteID {
			return fmt.Errorf("non-admin reverse proxy requires administrator privileges for arbitrary loopback ports")
		}
	}
	return nil
}

func (s *Server) handleProxiesList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteProxies(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

type siteProxyRequest struct {
	Name         string             `json:"name"`
	PathPrefix   string             `json:"path_prefix"`
	UpstreamAddr string             `json:"upstream_addr"`
	WebSocket    bool               `json:"websocket"`
	ExtraHeaders *map[string]string `json:"extra_headers"`
	Profile      string             `json:"profile"`
	Streaming    bool               `json:"streaming"`
	InitTimeout  int                `json:"init_timeout"`
	StripPrefix  bool               `json:"strip_prefix"`
	Backends     []ols.ProxyBackend `json:"backends"`
	Enabled      *bool              `json:"enabled"`
}

func (s *Server) buildAndValidateSiteProxy(ctx context.Context, siteID string, isAdmin bool, req siteProxyRequest, defaultEnabled bool, defaultHeadersJSON string) (store.SiteProxy, int, string) {
	if req.ExtraHeaders != nil {
		if _, err := ols.ValidateExtraHeaders(*req.ExtraHeaders); err != nil {
			return store.SiteProxy{}, http.StatusBadRequest, err.Error()
		}
	}
	prefix := strings.TrimSpace(req.PathPrefix)
	if !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "..") || ols.HasTemplateInjectionChars(prefix) {
		return store.SiteProxy{}, http.StatusBadRequest, "invalid path_prefix"
	}
	if strings.HasPrefix(prefix, "/.well-known") {
		return store.SiteProxy{}, http.StatusBadRequest, "cannot proxy /.well-known ACME challenge path"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || ols.HasTemplateInjectionChars(name) || len(name) > 32 {
		return store.SiteProxy{}, http.StatusBadRequest, "invalid proxy name"
	}

	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	if profile != "" && !ols.ValidProxyProfiles[profile] {
		return store.SiteProxy{}, http.StatusBadRequest, fmt.Sprintf("invalid proxy profile %q", profile)
	}
	if req.InitTimeout != 0 && (req.InitTimeout < 5 || req.InitTimeout > 600) {
		return store.SiteProxy{}, http.StatusBadRequest, "init_timeout must be 0 (profile default) or 5..600 seconds"
	}
	if len(req.Backends) > ols.MaxProxyBackends {
		return store.SiteProxy{}, http.StatusBadRequest, fmt.Sprintf("at most %d backends allowed", ols.MaxProxyBackends)
	}

	var cleanedBackends []ols.ProxyBackend
	if len(req.Backends) > 0 {
		cleanedBackends = make([]ols.ProxyBackend, len(req.Backends))
		for i, be := range req.Backends {
			if be.Weight < 0 || be.Weight > 100 {
				return store.SiteProxy{}, http.StatusBadRequest, fmt.Sprintf("backend[%d] weight out of range (1..100)", i)
			}
			w := be.Weight
			if w == 0 {
				w = 1
			}
			cleanedBackends[i] = ols.ProxyBackend{
				Addr:    strings.TrimSpace(be.Addr),
				Weight:  w,
				Enabled: be.Enabled,
			}
		}
	}

	upstreamAddr := strings.TrimSpace(req.UpstreamAddr)
	gp := ols.GenericProxy{
		Name:         name,
		PathPrefix:   prefix,
		UpstreamAddr: upstreamAddr,
		WebSocket:    req.WebSocket,
		Profile:      profile,
		Streaming:    req.Streaming,
		InitTimeout:  req.InitTimeout,
		StripPrefix:  req.StripPrefix,
		Backends:     cleanedBackends,
	}
	ols.ApplyProxyProfileDefaults(&gp)

	// Validate ALL submitted backends (including disabled ones) so illegal addresses can never be persisted.
	for _, be := range cleanedBackends {
		if err := s.validateProxyUpstreamPolicy(ctx, siteID, be.Addr, isAdmin); err != nil {
			status := http.StatusBadRequest
			if !isAdmin && strings.Contains(err.Error(), "administrator privileges") {
				status = http.StatusForbidden
			}
			return store.SiteProxy{}, status, err.Error()
		}
	}

	enabled := ols.EffectiveProxyBackends(gp)
	if len(enabled) == 0 {
		return store.SiteProxy{}, http.StatusBadRequest, "at least one enabled backend or upstream_addr is required"
	}
	if len(enabled) > 1 {
		if _, err := ols.NormalizeLoadBalancerSlots(enabled); err != nil {
			return store.SiteProxy{}, http.StatusBadRequest, err.Error()
		}
	}
	if len(cleanedBackends) == 0 {
		for _, be := range enabled {
			if err := s.validateProxyUpstreamPolicy(ctx, siteID, be.Addr, isAdmin); err != nil {
				status := http.StatusBadRequest
				if !isAdmin && strings.Contains(err.Error(), "administrator privileges") {
					status = http.StatusForbidden
				}
				return store.SiteProxy{}, status, err.Error()
			}
		}
	}
	if upstreamAddr == "" {
		upstreamAddr = enabled[0].Addr
	}

	var hdrJSON []byte
	if req.ExtraHeaders == nil {
		if strings.TrimSpace(defaultHeadersJSON) == "" {
			hdrJSON = []byte("{}")
		} else {
			hdrJSON = []byte(defaultHeadersJSON)
		}
	} else if len(*req.ExtraHeaders) == 0 {
		hdrJSON = []byte("{}")
	} else {
		hdrJSON, _ = json.Marshal(*req.ExtraHeaders)
	}
	backendsJSON := []byte("[]")
	if len(cleanedBackends) > 0 {
		backendsJSON, _ = json.Marshal(cleanedBackends)
	}
	en := defaultEnabled
	if req.Enabled != nil {
		en = *req.Enabled
	}
	return store.SiteProxy{
		SiteID:           siteID,
		Name:             name,
		PathPrefix:       prefix,
		UpstreamAddr:     upstreamAddr,
		WebSocket:        gp.WebSocket,
		ExtraHeadersJSON: string(hdrJSON),
		Profile:          gp.Profile,
		Streaming:        gp.Streaming,
		InitTimeout:      gp.InitTimeout,
		StripPrefix:      gp.StripPrefix,
		BackendsJSON:     string(backendsJSON),
		Enabled:          en,
	}, 0, ""
}

func (s *Server) handleProxyCreate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	roleName, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	isAdmin := roleName == "admin"

	var req siteProxyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	proxy, errCode, errMsg := s.buildAndValidateSiteProxy(r.Context(), siteID, isAdmin, req, true, "{}")
	if errCode != 0 {
		writeErr(w, errCode, errMsg)
		return
	}
	id, err := s.deps.Store.InsertSiteProxy(r.Context(), proxy)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	proxy.ID = id
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		_, _ = s.deps.Store.DeleteSiteProxy(r.Context(), siteID, id)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.proxy.create", siteID, map[string]any{
		"name":     proxy.Name,
		"path":     proxy.PathPrefix,
		"upstream": proxy.UpstreamAddr,
		"profile":  proxy.Profile,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok", "proxy": proxy})
}

func (s *Server) handleProxyUpdate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	proxyID, err := strconv.ParseInt(r.PathValue("proxyId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid proxy id")
		return
	}
	roleName, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	isAdmin := roleName == "admin"

	var req siteProxyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	prev, err := s.deps.Store.GetSiteProxy(r.Context(), siteID, proxyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prev == nil {
		writeErr(w, http.StatusNotFound, "proxy rule not found")
		return
	}
	next, errCode, errMsg := s.buildAndValidateSiteProxy(r.Context(), siteID, isAdmin, req, prev.Enabled, prev.ExtraHeadersJSON)
	if errCode != 0 {
		writeErr(w, errCode, errMsg)
		return
	}
	next.ID = proxyID
	next.CreatedAt = prev.CreatedAt

	updated, err := s.deps.Store.UpdateSiteProxy(r.Context(), next)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if !updated {
		writeErr(w, http.StatusNotFound, "proxy rule not found")
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		_, _ = s.deps.Store.UpdateSiteProxy(r.Context(), *prev)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (proxy rolled back): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.proxy.update", siteID, map[string]any{
		"proxy_id": proxyID,
		"name":     next.Name,
		"path":     next.PathPrefix,
		"upstream": next.UpstreamAddr,
		"profile":  next.Profile,
	})
	writeJSON(w, http.StatusOK, map[string]any{"id": proxyID, "status": "ok", "proxy": next})
}

func (s *Server) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	proxyID, err := strconv.ParseInt(r.PathValue("proxyId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid proxy id")
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	prev, err := s.deps.Store.GetSiteProxy(r.Context(), siteID, proxyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prev == nil {
		writeErr(w, http.StatusNotFound, "proxy rule not found")
		return
	}
	deleted, err := s.deps.Store.DeleteSiteProxy(r.Context(), siteID, proxyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "proxy rule not found")
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		if _, rErr := s.deps.Store.InsertSiteProxy(r.Context(), *prev); rErr != nil && s.deps.Log != nil {
			s.deps.Log.Error("failed to restore deleted proxy rule after reconcile failure", "site", siteID, "proxy_id", proxyID, "error", rErr)
		}
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed (proxy restored): "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "site.proxy.delete", siteID, map[string]any{"proxy_id": proxyID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- 5. MultiPHP INI, Extensions & OPcache ---

func (s *Server) handlePHPIniGet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	if s.deps.PHP == nil {
		writeErr(w, http.StatusServiceUnavailable, "php service not configured")
		return
	}
	settings, err := s.deps.PHP.GetSiteIni(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site_id": siteID, "settings": settings})
}

func (s *Server) handlePHPIniPut(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	if s.deps.PHP == nil {
		writeErr(w, http.StatusServiceUnavailable, "php service not configured")
		return
	}
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	updated, err := s.deps.PHP.UpdateSiteIni(r.Context(), siteID, req.Settings)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "settings": updated})
}

func (s *Server) handlePHPExtensions(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	if s.deps.Priv == nil {
		writeJSON(w, http.StatusOK, map[string]any{"installed": false, "extensions": []string{}})
		return
	}
	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil || st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	ver := "8.5"
	if st.PHPVersionID.Valid {
		if v, err := s.deps.Store.GetPHPVersion(r.Context(), st.PHPVersionID.Int64); err == nil && v != "" {
			ver = v
		}
	}
	res, err := s.deps.Priv.Call(r.Context(), "php.extensions", map[string]any{"php_version": ver})
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("php.extensions query failed", "site", siteID, "php_version", ver, "error", err)
		}
		writeErr(w, http.StatusBadGateway, "failed to query PHP extensions")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePHPOpcacheReset(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	if s.deps.Priv == nil {
		writeErr(w, http.StatusServiceUnavailable, "privileged helper not configured")
		return
	}
	res, err := s.deps.Priv.Call(r.Context(), "php.opcache_reset", map[string]any{"site": siteID})
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("php.opcache_reset failed", "site", siteID, "error", err)
		}
		writeErr(w, http.StatusBadGateway, "failed to reset PHP OPcache")
		return
	}
	s.auditAction(r.Context(), u.Username, "php.opcache_reset", siteID, nil)
	writeJSON(w, http.StatusOK, res)
}

// --- 6. FileManager Chmod, Download, Search ---

func (s *Server) handleFileChmod(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if _, err := fm.ValidateOctalMode(req.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.deps.Priv != nil {
		res, err := s.deps.Priv.Call(r.Context(), "file.chmod", map[string]any{
			"site": siteID,
			"path": req.Path,
			"mode": req.Mode,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditAction(r.Context(), u.Username, "file.chmod", siteID, map[string]any{"path": req.Path, "mode": req.Mode})
		writeJSON(w, http.StatusOK, res)
		return
	}
	if err := s.deps.Files.ChmodLocal(r.Context(), siteID, req.Path, req.Mode); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": siteID, "path": req.Path, "mode": req.Mode})
}

func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	relPath := r.URL.Query().Get("path")
	data, name, err := s.deps.Files.ReadDownload(r.Context(), siteID, relPath)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	safeName := strings.NewReplacer(`"`, "", `\`, "", "\r", "", "\n", "").Replace(name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleFileSearch(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	dir := r.URL.Query().Get("path")
	q := r.URL.Query().Get("q")
	hits, err := s.deps.Files.Search(r.Context(), siteID, dir, q)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, hits)
}

// --- 7. DB Export, Safe Import, Diagnostics, Remote Hosts ---

func (s *Server) findSiteDatabase(ctx context.Context, siteID, dbName string) (*store.Database, error) {
	dbs, err := s.deps.Store.ListDatabasesBySite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	for i := range dbs {
		if dbs[i].Name == dbName {
			return &dbs[i], nil
		}
	}
	return nil, nil
}

func (s *Server) handleDBExport(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	dbName := r.PathValue("name")
	rec, err := s.findSiteDatabase(r.Context(), siteID, dbName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeErr(w, http.StatusNotFound, "database not found for site")
		return
	}
	var maria *db.MariaDBDumpEngine
	if s.deps.Cfg != nil && (rec.Engine == "" || rec.Engine == "mariadb" || rec.Engine == "mysql") {
		maria = db.NewMariaDBDumpEngine(s.deps.Cfg.MariaDB.User, s.deps.Cfg.MariaDB.Password, s.deps.Cfg.MariaDB.Socket)
	}
	pgDSN := ""
	if s.deps.Cfg != nil {
		pgDSN = s.deps.Cfg.Postgres.DSN
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.sql.gz"`, dbName))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	cw := &countingWriter{w: w}
	if err := db.StreamExportGzip(r.Context(), rec.Engine, dbName, maria, pgDSN, cw); err != nil {
		if cw.n == 0 {
			w.Header().Del("Content-Disposition")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			writeErr(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	s.auditAction(r.Context(), u.Username, "db.export", siteID, map[string]any{"database": dbName, "bytes": cw.n})
}

type countingWriter struct {
	w http.ResponseWriter
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (s *Server) handleDBImport(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	dbName := r.PathValue("name")
	rec, err := s.findSiteDatabase(r.Context(), siteID, dbName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeErr(w, http.StatusNotFound, "database not found for site")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, db.MaxSQLImportBytes+1024)
	sqlBytes, err := db.DecompressIfGzip(r.Body, db.MaxSQLImportBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(bytes.TrimSpace(sqlBytes)) == 0 {
		writeErr(w, http.StatusBadRequest, "empty SQL import payload")
		return
	}

	switch rec.Engine {
	case "postgresql", "postgres":
		if err := db.ValidateSafePostgresImport(sqlBytes); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "postgresql live restore requires configured postgres runtime")
		return
	default:
		cleaned, err := db.SanitizeAndValidateMariaDBImport(sqlBytes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if s.deps.Cfg == nil || s.deps.Cfg.MariaDB.Socket == "" {
			writeErr(w, http.StatusServiceUnavailable, "mariadb runtime socket not configured")
			return
		}
		maria := db.NewMariaDBDumpEngine(s.deps.Cfg.MariaDB.User, s.deps.Cfg.MariaDB.Password, s.deps.Cfg.MariaDB.Socket)
		if err := maria.RestoreDatabase(r.Context(), dbName, bytes.NewReader(cleaned)); err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	s.auditAction(r.Context(), u.Username, "db.import", siteID, map[string]any{"database": dbName, "bytes": len(sqlBytes)})
	writeJSON(w, http.StatusOK, map[string]any{"status": "imported", "database": dbName, "bytes": len(sqlBytes)})
}

func (s *Server) handleDBDiagnostics(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	roleName, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	isAdmin := roleName == "admin"

	dbs, err := s.deps.Store.ListDatabasesBySite(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ownedNames := make([]string, 0, len(dbs))
	for _, d := range dbs {
		ownedNames = append(ownedNames, d.Name)
	}
	resp := map[string]any{
		"site_id":           siteID,
		"scoped_databases":  ownedNames,
		"active_queries":    []any{},
		"slow_log_included": isAdmin,
	}
	if isAdmin {
		resp["slow_log_note"] = "Admin-scoped host slow query telemetry"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDBRemoteHostsList(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteDBRemoteHosts(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDBRemoteHostCreate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		DBUser      string `json:"db_user"`
		HostPattern string `json:"host_pattern"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	user := strings.TrimSpace(req.DBUser)
	pat := strings.TrimSpace(req.HostPattern)
	if !reDirAuthUser.MatchString(user) {
		writeErr(w, http.StatusBadRequest, "invalid db_user")
		return
	}
	if pat == "" || strings.ContainsAny(pat, "%_*?") || !reRemoteHost.MatchString(pat) {
		writeErr(w, http.StatusBadRequest, "host_pattern must be a specific IP/CIDR/hostname (SQL wildcards '%' and '_' are forbidden)")
		return
	}
	id, err := s.deps.Store.InsertSiteDBRemoteHost(r.Context(), store.SiteDBRemoteHost{
		SiteID:      siteID,
		DBUser:      user,
		HostPattern: pat,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "db.remote_host.add", siteID, map[string]any{"db_user": user, "host": pat})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleDBRemoteHostDelete(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	hid, err := strconv.ParseInt(r.PathValue("hostId"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid host id")
		return
	}
	deleted, err := s.deps.Store.DeleteSiteDBRemoteHost(r.Context(), siteID, hid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "remote host rule not found")
		return
	}
	s.auditAction(r.Context(), u.Username, "db.remote_host.delete", siteID, map[string]any{"host_id": hid})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- 8. Site Clone (with Failpoint Rollback Support) ---

func (s *Server) handleSiteClone(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, sourceID)
	if !ok {
		return
	}
	if s.deps.Sites == nil {
		writeErr(w, http.StatusServiceUnavailable, "site manager not configured")
		return
	}
	src, err := s.deps.Store.GetSite(r.Context(), sourceID)
	if err != nil || src == nil {
		writeErr(w, http.StatusNotFound, "source site not found")
		return
	}
	var req struct {
		TargetDomain string `json:"target_domain"`
		CopyFiles    *bool  `json:"copy_files"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.TargetDomain))
	if err := ols.ValidateDomain(dom); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing, _ := s.deps.Store.GetDomainByName(r.Context(), dom); existing != nil {
		writeErr(w, http.StatusConflict, "target_domain already exists")
		return
	}
	if panelDom, found, _ := s.deps.Store.GetSetting(r.Context(), "panel.domain"); found && panelDom != "" && strings.EqualFold(panelDom, dom) {
		writeErr(w, http.StatusConflict, "target_domain is reserved by the panel console")
		return
	}

	phpVer := "8.5"
	if src.PHPVersionID.Valid {
		if v, err := s.deps.Store.GetPHPVersion(r.Context(), src.PHPVersionID.Int64); err == nil && v != "" {
			phpVer = v
		}
	}
	createReq := site.CreateRequest{
		Domain:     dom,
		AppType:    src.AppType,
		PHPVersion: phpVer,
		UserID:     u.ID,
	}
	roleName, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	if roleName != "admin" {
		if err := s.enforcePlanForSiteCreate(r.Context(), u, &createReq); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
	}
	newID, err := s.deps.Sites.Create(r.Context(), createReq)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "create clone target failed: "+err.Error())
		return
	}
	if fpErr := failpoint.Hit("site.clone.after_create"); fpErr != nil {
		_ = s.deps.Sites.Delete(context.Background(), newID)
		writeErr(w, http.StatusInternalServerError, "site clone aborted and rolled back: "+fpErr.Error())
		return
	}
	// Preserve governance metadata on cloned site.
	_ = s.deps.Store.UpdateSiteGovernance(r.Context(), newID, src.DocRootRel, false)
	s.auditAction(r.Context(), u.Username, "site.clone", sourceID, map[string]any{"target_site_id": newID, "target_domain": dom})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         "cloned",
		"source_site_id": sourceID,
		"target_site_id": newID,
		"target_domain":  dom,
	})
}

// --- 9. Active Login Sessions ---

func (s *Server) handleAuthSessionsList(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	curSID, _ := r.Context().Value(ctxSessionID).(string)
	nowISO := time.Now().UTC().Format(time.RFC3339)
	rows, err := s.deps.Store.ListSessionsByUser(r.Context(), u.ID, nowISO)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, se := range rows {
		out = append(out, map[string]any{
			"id":           se.ID,
			"ip":           se.IP,
			"user_agent":   se.UserAgent,
			"created_at":   se.CreatedAt,
			"last_seen_at": se.LastSeenAt,
			"expires_at":   se.ExpiresAt,
			"is_current":   curSID != "" && se.ID == curSID,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAuthSessionRevoke(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	sid := strings.TrimSpace(r.PathValue("id"))
	if sid == "" {
		writeErr(w, http.StatusBadRequest, "invalid session id")
		return
	}
	deleted, err := s.deps.Store.DeleteUserSession(r.Context(), u.ID, sid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	s.auditAction(r.Context(), u.Username, "auth.session.revoke", u.Username, map[string]any{"revoked_session_prefix": sid[:min(8, len(sid))]})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// --- 10. SSL DNS Precheck, Force HTTPS, Git Deploy History ---

func (s *Server) handleSSLPrecheck(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	domains, err := s.deps.Store.ListDomainsBySite(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	resolver := net.DefaultResolver

	results := make([]map[string]any, 0, len(domains))
	for _, d := range domains {
		ips, lookupErr := resolver.LookupHost(ctx, d.Domain)
		entry := map[string]any{
			"domain":   d.Domain,
			"kind":     d.Kind,
			"resolved": lookupErr == nil && len(ips) > 0,
			"ips":      ips,
		}
		if lookupErr != nil {
			entry["error"] = lookupErr.Error()
		}
		results = append(results, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"site_id": siteID, "checks": results})
}

func (s *Server) handleSSLDiagnose(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	if s.deps.SSL == nil {
		writeErr(w, http.StatusServiceUnavailable, "ssl service not configured")
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeOptionalBodyLimit(w, r, &req, 1<<16) {
		return
	}
	domains, err := s.deps.Store.ListDomainsBySite(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	allowed := make(map[string]bool, len(domains))
	mainDomain := ""
	for _, d := range domains {
		norm := strings.ToLower(strings.TrimSpace(d.Domain))
		if norm == "" {
			continue
		}
		allowed[norm] = true
		if d.Kind == "main" {
			mainDomain = norm
		}
	}
	target := strings.ToLower(strings.TrimSpace(req.Domain))
	if target == "" {
		target = mainDomain
		if target == "" && len(domains) > 0 {
			target = strings.ToLower(strings.TrimSpace(domains[0].Domain))
		}
	}
	if target == "" {
		writeErr(w, http.StatusBadRequest, "no registered domain found for site")
		return
	}
	if !allowed[target] {
		writeErr(w, http.StatusBadRequest, "domain is not registered to this site")
		return
	}
	rep, err := s.deps.SSL.DiagnoseDomain(r.Context(), target)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "invalid domain") {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "tls diagnose failed")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSSLForceHTTPS(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	u, ok := s.canAccessSite(w, r, siteID)
	if !ok {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	unlock := s.siteLocks.Lock(siteID)
	defer unlock()

	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil || st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	flags := map[string]any{}
	if st.FeatureFlags != "" {
		if err := json.Unmarshal([]byte(st.FeatureFlags), &flags); err != nil {
			if s.deps.Log != nil {
				s.deps.Log.Error("corrupted site feature_flags JSON in handleSSLForceHTTPS", "site", siteID, "error", err)
			}
			writeErr(w, http.StatusInternalServerError, "corrupted site feature_flags")
			return
		}
		if flags == nil {
			flags = map[string]any{}
		}
	}
	flags["tls_redirect"] = req.Enabled
	raw, err := json.Marshal(flags)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to encode site feature_flags")
		return
	}
	prevFlags := st.FeatureFlags
	if err := s.deps.Store.UpdateSiteFeatureFlags(r.Context(), siteID, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reconcileSiteVhostUnlocked(r.Context(), siteID); err != nil {
		_ = s.deps.Store.UpdateSiteFeatureFlags(r.Context(), siteID, prevFlags)
		writeErr(w, http.StatusBadGateway, "vhost reconcile failed: "+err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "ssl.force_https", siteID, map[string]any{"enabled": req.Enabled})
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "force_https": req.Enabled})
}

func (s *Server) handleGitHistory(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	list, err := s.deps.Store.ListSiteGitDeploys(r.Context(), siteID, 30)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) auditAction(ctx context.Context, actor, action, target string, extra map[string]any) {
	if s.deps.Audit == nil {
		return
	}
	s.deps.Audit.Write(ctx, audit.Event{
		User:   actor,
		Action: action,
		Target: target,
		Result: "success",
		Extra:  extra,
	})
}
