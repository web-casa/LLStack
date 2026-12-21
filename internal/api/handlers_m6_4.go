package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/advisor"
	"github.com/web-casa/llstack-panel/internal/alerts"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

var reDKIMSelector = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// --- 1. LLStack Advisor (0-100 Scorecard & Safe One-Click Fixes) ---

func (s *Server) handleAdvisorReport(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	svc := advisor.New(s.deps.Store, s.deps.Audit)
	if s.deps.LiteHTTPD != nil {
		svc.SetLiteHTTPD(s.deps.LiteHTTPD)
	}
	rep, err := svc.Evaluate(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleAdvisorFix(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	switch req.Action {
	case "enable_force_https":
		sites, err := s.deps.Store.ListSites(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		fixed := 0
		for _, st := range sites {
			if st.Status != "active" {
				continue
			}
			doms, _ := s.deps.Store.ListDomainsBySite(r.Context(), st.ID)
			hasSSL := false
			for _, d := range doms {
				if d.Kind == "main" && d.SSLenabled == 1 {
					hasSSL = true
				}
			}
			if !hasSSL {
				continue
			}
			flags := map[string]any{}
			if st.FeatureFlags != "" {
				_ = json.Unmarshal([]byte(st.FeatureFlags), &flags)
			}
			if cur, _ := flags["tls_redirect"].(bool); !cur {
				prevFlags := st.FeatureFlags
				flags["tls_redirect"] = true
				raw, _ := json.Marshal(flags)
				if err := s.deps.Store.UpdateSiteFeatureFlags(r.Context(), st.ID, string(raw)); err == nil {
					if rErr := s.reconcileSiteVhost(r.Context(), st.ID); rErr != nil {
						_ = s.deps.Store.UpdateSiteFeatureFlags(r.Context(), st.ID, prevFlags)
						continue
					}
					fixed++
				}
			}
		}
		s.auditAction(r.Context(), u.Username, "advisor.fix.force_https", "system", map[string]any{"fixed_sites": fixed})
		writeJSON(w, http.StatusOK, map[string]any{"status": "fixed", "fixed_sites": fixed})
	default:
		writeErr(w, http.StatusBadRequest, "unsupported advisor fix action")
	}
}

// --- 2. Service Plans & Full User Management (Hard Constraint #7) ---

func (s *Server) handlePlansList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.Store.ListServicePlans(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handlePlanCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req store.ServicePlan
	if !decodeBody(w, r, &req) {
		return
	}
	if err := validateServicePlan(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := s.deps.Store.InsertServicePlan(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "plan.create", req.Name, map[string]any{"plan_id": id})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handlePlanUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	planID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid plan id")
		return
	}
	var req store.ServicePlan
	if !decodeBody(w, r, &req) {
		return
	}
	req.ID = planID
	if err := validateServicePlan(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.deps.Store.UpdateServicePlan(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if !updated {
		writeErr(w, http.StatusNotFound, "service plan not found")
		return
	}
	s.auditAction(r.Context(), u.Username, "plan.update", req.Name, map[string]any{"plan_id": planID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handlePlanDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	planID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid plan id")
		return
	}
	assignedUsers, err := s.deps.Store.CountUsersByPlan(r.Context(), planID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if assignedUsers > 0 {
		writeErr(w, http.StatusConflict, fmt.Sprintf("cannot delete service plan still assigned to %d user(s)", assignedUsers))
		return
	}
	deleted, err := s.deps.Store.DeleteServicePlan(r.Context(), planID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "service plan not found")
		return
	}
	s.auditAction(r.Context(), u.Username, "plan.delete", strconv.FormatInt(planID, 10), nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func validateServicePlan(p *store.ServicePlan) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 64 {
		return fmt.Errorf("plan name must be 1..64 characters")
	}
	if p.DiskMB < 100 || p.DiskMB > 10*1024*1024 {
		return fmt.Errorf("disk_mb out of range (100..10485760)")
	}
	if p.MemoryMB < 128 || p.MemoryMB > 1024*1024 {
		return fmt.Errorf("memory_mb out of range (128..1048576)")
	}
	if p.CPUQuotaPct < 10 || p.CPUQuotaPct > 6400 {
		return fmt.Errorf("cpu_quota_pct out of range (10..6400)")
	}
	if p.PIDsMax < 16 || p.PIDsMax > 65536 {
		return fmt.Errorf("pids_max out of range (16..65536)")
	}
	if p.MaxSites < 1 || p.MaxSites > 10000 || p.MaxDBs < 0 || p.MaxDBs > 10000 {
		return fmt.Errorf("max_sites / max_dbs out of range")
	}
	return nil
}

// enforcePlanForSiteCreate delegates to site.EnforcePlanForSiteCreate (shared single source with MCP).
func (s *Server) enforcePlanForSiteCreate(ctx context.Context, u *store.User, req *site.CreateRequest) error {
	return site.EnforcePlanForSiteCreate(ctx, s.deps.Store, u, req)
}

// enforcePlanForDBCreate validates non-admin user's service plan database quota (fail-closed if plan missing).
func (s *Server) enforcePlanForDBCreate(ctx context.Context, u *store.User) error {
	if !u.PlanID.Valid {
		return nil
	}
	plan, err := s.deps.Store.GetServicePlan(ctx, u.PlanID.Int64)
	if err != nil {
		return err
	}
	if plan == nil {
		return fmt.Errorf("assigned service plan #%d not found; contact administrator", u.PlanID.Int64)
	}
	curDBs, err := s.deps.Store.CountDatabasesByUser(ctx, u.ID)
	if err != nil {
		return err
	}
	if curDBs >= plan.MaxDBs {
		return fmt.Errorf("service plan %q database limit reached (%d/%d)", plan.Name, curDBs, plan.MaxDBs)
	}
	return nil
}

// PUT /api/v1/users/{id} — Full admin user management (role, status, plan_id, optional password reset).
func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	uid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	target, err := s.deps.Store.GetUserByID(r.Context(), uid)
	if err != nil || target == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		Role        string `json:"role"`
		Status      string `json:"status"`
		PlanID      *int64 `json:"plan_id"`
		NewPassword string `json:"new_password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = target.Status
	}
	if status != "active" && status != "disabled" {
		writeErr(w, http.StatusBadRequest, "status must be 'active' or 'disabled'")
		return
	}
	roleID := target.RoleID
	if strings.TrimSpace(req.Role) != "" {
		rid, err := s.deps.Store.GetRoleIDByName(r.Context(), strings.TrimSpace(req.Role))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid role")
			return
		}
		roleID = rid
	}
	if target.ID == actor.ID && (status != "active" || roleID != target.RoleID) {
		writeErr(w, http.StatusBadRequest, "cannot disable or demote your own admin account")
		return
	}
	planID := target.PlanID
	if req.PlanID != nil {
		if *req.PlanID <= 0 {
			planID = sql.NullInt64{Valid: false}
		} else {
			p, err := s.deps.Store.GetServicePlan(r.Context(), *req.PlanID)
			if err != nil || p == nil {
				writeErr(w, http.StatusBadRequest, "service plan not found")
				return
			}
			planID = sql.NullInt64{Int64: *req.PlanID, Valid: true}
		}
	}
	var newPwHash string
	if req.NewPassword != "" {
		if len(req.NewPassword) < 12 || len(req.NewPassword) > 128 {
			writeErr(w, http.StatusBadRequest, "password must be 12..128 characters")
			return
		}
		var hErr error
		newPwHash, hErr = auth.HashPassword(req.NewPassword)
		if hErr != nil {
			writeErr(w, http.StatusInternalServerError, "password hash failed")
			return
		}
	}
	if err := s.deps.Store.UpdateUserAdmin(r.Context(), uid, roleID, status, planID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if newPwHash != "" {
		if err := s.deps.Store.UpdateUserPassword(r.Context(), uid, newPwHash); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// Hard Constraint #7: Disabling, resetting password, or changing role IMMEDIATELY revokes all sessions, PATs, and pending MCP proposals.
	if status == "disabled" || newPwHash != "" || roleID != target.RoleID {
		_ = s.deps.Store.RevokeAllUserAuth(r.Context(), uid)
	}
	s.auditAction(r.Context(), actor.Username, "user.update", target.Username, map[string]any{
		"status":  status,
		"role_id": roleID,
		"plan_id": planID.Int64,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- 3. Outbound Alerting (Webhook / Telegram / SMTP Relay) & Mail DNS Check ---

func (s *Server) handleAlertChannelsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.Store.ListAlertChannels(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAlertChannelCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Name    string          `json:"name"`
		Kind    string          `json:"kind"`
		Config  json.RawMessage `json:"config"`
		Events  []string        `json:"events"`
		Enabled *bool           `json:"enabled"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeErr(w, http.StatusBadRequest, "invalid channel name")
		return
	}
	switch req.Kind {
	case "webhook":
		var wc alerts.WebhookConfig
		if err := json.Unmarshal(req.Config, &wc); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid webhook config")
			return
		}
		if err := alerts.ValidateWebhookURL(wc.URL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "telegram":
		var tc alerts.TelegramConfig
		if err := json.Unmarshal(req.Config, &tc); err != nil || strings.TrimSpace(tc.BotToken) == "" || strings.TrimSpace(tc.ChatID) == "" {
			writeErr(w, http.StatusBadRequest, "telegram config requires bot_token and chat_id")
			return
		}
	case "smtp":
		var sc alerts.SMTPConfig
		if err := json.Unmarshal(req.Config, &sc); err != nil || strings.TrimSpace(sc.Host) == "" || !strings.Contains(sc.From, "@") || !strings.Contains(sc.To, "@") {
			writeErr(w, http.StatusBadRequest, "smtp config requires host, from, and to")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "kind must be webhook, telegram, or smtp")
		return
	}
	if s.deps.Cipher == nil {
		writeErr(w, http.StatusServiceUnavailable, "encryption cipher not configured")
		return
	}
	enc, err := s.deps.Cipher.Encrypt(req.Config)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt config failed")
		return
	}
	evJSON := `["*"]`
	if len(req.Events) > 0 {
		if b, err := json.Marshal(req.Events); err == nil {
			evJSON = string(b)
		}
	}
	en := true
	if req.Enabled != nil {
		en = *req.Enabled
	}
	id, err := s.deps.Store.InsertAlertChannel(r.Context(), store.AlertChannel{
		Name:       name,
		Kind:       req.Kind,
		ConfigEnc:  enc,
		EventsJSON: evJSON,
		Enabled:    en,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditAction(r.Context(), u.Username, "alert.channel.create", name, map[string]any{"kind": req.Kind, "id": id})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleAlertChannelDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid channel id")
		return
	}
	deleted, err := s.deps.Store.DeleteAlertChannel(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "alert channel not found")
		return
	}
	s.auditAction(r.Context(), u.Username, "alert.channel.delete", strconv.FormatInt(id, 10), nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAlertChannelTest(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireStrictAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid channel id")
		return
	}
	ch, err := s.deps.Store.GetAlertChannel(r.Context(), id)
	if err != nil || ch == nil {
		writeErr(w, http.StatusNotFound, "alert channel not found")
		return
	}
	if s.deps.Cipher == nil {
		writeErr(w, http.StatusServiceUnavailable, "cipher not configured")
		return
	}
	plain, err := s.deps.Cipher.Decrypt(ch.ConfigEnc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "decrypt alert config failed")
		return
	}
	payload := alerts.Payload{
		EventType: "alert.test",
		Severity:  "info",
		Title:     "LLStack v2 Test Notification",
		Message:   fmt.Sprintf("Test delivery triggered by %s for channel %q.", u.Username, ch.Name),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	var sendErr error
	switch ch.Kind {
	case "webhook":
		var wc alerts.WebhookConfig
		_ = json.Unmarshal(plain, &wc)
		sendErr = alerts.SendWebhook(r.Context(), nil, wc, payload)
	case "telegram":
		var tc alerts.TelegramConfig
		_ = json.Unmarshal(plain, &tc)
		sendErr = alerts.SendTelegram(r.Context(), nil, tc, payload)
	case "smtp":
		var sc alerts.SMTPConfig
		_ = json.Unmarshal(plain, &sc)
		sendErr = alerts.SendSMTP(r.Context(), sc, payload)
	}
	status := "sent"
	errMsg := ""
	if sendErr != nil {
		status = "failed"
		errMsg = sendErr.Error()
	}
	_, _ = s.deps.Store.InsertAlertDelivery(r.Context(), store.AlertDelivery{
		ChannelID:    ch.ID,
		EventType:    payload.EventType,
		Severity:     payload.Severity,
		Summary:      payload.Title,
		Status:       status,
		ErrorMessage: errMsg,
	})
	if sendErr != nil {
		writeErr(w, http.StatusBadGateway, "alert delivery failed: "+sendErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) handleAlertDeliveriesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.Store.ListAlertDeliveries(r.Context(), 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleMailDNSCheck(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if err := ols.ValidateDomain(dom); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	selector := strings.TrimSpace(r.URL.Query().Get("selector"))
	if selector != "" && !reDKIMSelector.MatchString(selector) {
		writeErr(w, http.StatusBadRequest, "invalid DKIM selector (allowed: alphanumeric and hyphen, 1..63 chars)")
		return
	}
	rep := alerts.CheckMailDNS(r.Context(), dom, selector)
	writeJSON(w, http.StatusOK, rep)
}
