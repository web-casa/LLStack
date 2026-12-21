// Package advisor implements LLStack Advisor: a live 0–100 security, reliability,
// and performance posture scorecard with deterministic one-click safe fixes.
package advisor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/upgrade"
)

// LiteHTTPDCapabilitiesProvider supplies optional live LiteHTTPD runtime and
// coexistence metadata to Advisor without creating hard package coupling.
type LiteHTTPDCapabilitiesProvider interface {
	GetCapabilities(ctx context.Context) (map[string]any, error)
}

// Check represents a single scored Advisor audit item.
type Check struct {
	ID          string `json:"id"`
	Category    string `json:"category"` // security | reliability | performance | hygiene
	Title       string `json:"title"`
	Status      string `json:"status"` // pass | warn | fail
	Weight      int    `json:"weight"`
	Earned      int    `json:"earned"`
	Detail      string `json:"detail"`
	FixAction   string `json:"fix_action,omitempty"` // non-empty if one-click safe fix supported
	ActionRoute string `json:"action_route,omitempty"`
}

// Report is the complete Advisor scorecard response.
type Report struct {
	Score       int     `json:"score"`
	MaxScore    int     `json:"max_score"`
	Grade       string  `json:"grade"`
	PassedCount int     `json:"passed_count"`
	WarnCount   int     `json:"warn_count"`
	FailCount   int     `json:"fail_count"`
	GeneratedAt string  `json:"generated_at"`
	Checks      []Check `json:"checks"`
}

// Service evaluates host & site posture against live SQLite/audit/upgrade state.
type Service struct {
	store     *store.Store
	audit     *audit.Service
	litehttpd LiteHTTPDCapabilitiesProvider
}

func New(st *store.Store, au *audit.Service) *Service {
	return &Service{store: st, audit: au}
}

// SetLiteHTTPD attaches an optional capabilities provider for LiteHTTPD runtime
// and coexistence posture checks.
func (s *Service) SetLiteHTTPD(p LiteHTTPDCapabilitiesProvider) {
	s.litehttpd = p
}

func (s *Service) Evaluate(ctx context.Context) (*Report, error) {
	sites, err := s.store.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	activeSites := make([]store.Site, 0, len(sites))
	for _, st := range sites {
		if st.Status == "active" {
			activeSites = append(activeSites, st)
		}
	}

	checks := make([]Check, 0, 12)

	// 1. SSL coverage (15 pts)
	sslCovered := 0
	forceHTTPSMissing := 0
	for _, st := range activeSites {
		doms, _ := s.store.ListDomainsBySite(ctx, st.ID)
		hasSSL := false
		for _, d := range doms {
			if d.Kind == "main" && d.SSLenabled == 1 {
				hasSSL = true
			}
		}
		if hasSSL {
			sslCovered++
			var flags map[string]any
			if st.FeatureFlags != "" && json.Unmarshal([]byte(st.FeatureFlags), &flags) == nil {
				if v, ok := flags["tls_redirect"].(bool); ok && !v {
					forceHTTPSMissing++
				}
			}
		}
	}
	if len(activeSites) == 0 || sslCovered == len(activeSites) {
		checks = append(checks, Check{
			ID: "ssl_coverage", Category: "security", Title: "HTTPS Certificate Coverage",
			Status: "pass", Weight: 15, Earned: 15,
			Detail: fmt.Sprintf("%d / %d active sites protected with HTTPS", sslCovered, len(activeSites)),
			ActionRoute: "/ssl",
		})
	} else {
		earned := (15 * sslCovered) / len(activeSites)
		checks = append(checks, Check{
			ID: "ssl_coverage", Category: "security", Title: "HTTPS Certificate Coverage",
			Status: "warn", Weight: 15, Earned: earned,
			Detail: fmt.Sprintf("%d of %d active sites lack an active TLS certificate", len(activeSites)-sslCovered, len(activeSites)),
			ActionRoute: "/ssl",
		})
	}

	// 2. Force HTTPS 301 redirect on SSL sites (10 pts, safe auto-fixable)
	if forceHTTPSMissing == 0 {
		checks = append(checks, Check{
			ID: "force_https", Category: "security", Title: "Force HTTP -> HTTPS Redirect",
			Status: "pass", Weight: 10, Earned: 10,
			Detail: "All HTTPS-enabled sites enforce HTTP to HTTPS redirection.",
		})
	} else {
		checks = append(checks, Check{
			ID: "force_https", Category: "security", Title: "Force HTTP -> HTTPS Redirect",
			Status: "warn", Weight: 10, Earned: 4,
			Detail: fmt.Sprintf("%d HTTPS site(s) have tls_redirect disabled.", forceHTTPSMissing),
			FixAction: "enable_force_https",
		})
	}

	// 3. Ed25519 Audit Chain Integrity (15 pts)
	auditOK := true
	auditDetail := "Audit chain verified intact."
	if s.audit != nil {
		rep, vErr := s.audit.VerifyChain(ctx)
		if vErr != nil || !rep.Valid {
			auditOK = false
			auditDetail = "Audit chain verification reported an error or tampering."
		} else {
			auditDetail = fmt.Sprintf("Ed25519 hash-chain valid across %d entries.", rep.TotalEntries)
		}
	}
	if auditOK {
		checks = append(checks, Check{
			ID: "audit_chain", Category: "security", Title: "Tamper-Evident Audit Chain",
			Status: "pass", Weight: 15, Earned: 15, Detail: auditDetail, ActionRoute: "/audit",
		})
	} else {
		checks = append(checks, Check{
			ID: "audit_chain", Category: "security", Title: "Tamper-Evident Audit Chain",
			Status: "fail", Weight: 15, Earned: 0, Detail: auditDetail, ActionRoute: "/audit",
		})
	}

	// 4. Backup Rehearsal Freshness (10 pts)
	rehearsedSites := 0
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	for _, st := range activeSites {
		rehs, _ := s.store.ListBackupRehearsals(ctx, st.ID, 5)
		for _, r := range rehs {
			if r.Status == "passed" && r.CreatedAt >= cutoff {
				rehearsedSites++
				break
			}
		}
	}
	if len(activeSites) == 0 || rehearsedSites == len(activeSites) {
		checks = append(checks, Check{
			ID: "backup_rehearsal", Category: "reliability", Title: "Verified Backup Restore Rehearsals",
			Status: "pass", Weight: 10, Earned: 10,
			Detail: fmt.Sprintf("%d / %d active sites have a verified backup rehearsal in the last 30 days.", rehearsedSites, len(activeSites)),
			ActionRoute: "/backups",
		})
	} else {
		checks = append(checks, Check{
			ID: "backup_rehearsal", Category: "reliability", Title: "Verified Backup Restore Rehearsals",
			Status: "warn", Weight: 10, Earned: (10 * rehearsedSites) / len(activeSites),
			Detail: fmt.Sprintf("%d active site(s) have no verified restore rehearsal in the last 30 days.", len(activeSites)-rehearsedSites),
			ActionRoute: "/backups",
		})
	}

	// 5. Admin TOTP MFA (10 pts)
	users, usersErr := s.store.ListUsers(ctx)
	adminRoleID, roleErr := s.store.GetRoleIDByName(ctx, "admin")
	if usersErr != nil || roleErr != nil {
		checks = append(checks, Check{
			ID: "admin_mfa", Category: "security", Title: "Administrator TOTP MFA",
			Status: "warn", Weight: 10, Earned: 0,
			Detail:      "Unable to verify administrator MFA status due to database query error.",
			ActionRoute: "/settings",
		})
	} else {
		adminCount, mfaAdmins := 0, 0
		for _, u := range users {
			if u.RoleID == adminRoleID && u.Status == "active" {
				adminCount++
				if u.TOTPEnabled {
					mfaAdmins++
				}
			}
		}
		if adminCount == 0 || mfaAdmins == adminCount {
			checks = append(checks, Check{
				ID: "admin_mfa", Category: "security", Title: "Administrator TOTP MFA",
				Status: "pass", Weight: 10, Earned: 10,
				Detail:      fmt.Sprintf("%d / %d active admin accounts have TOTP MFA enabled.", mfaAdmins, adminCount),
				ActionRoute: "/settings",
			})
		} else {
			checks = append(checks, Check{
				ID: "admin_mfa", Category: "security", Title: "Administrator TOTP MFA",
				Status: "warn", Weight: 10, Earned: (10 * mfaAdmins) / adminCount,
				Detail:      fmt.Sprintf("%d admin account(s) have not enabled TOTP two-factor authentication.", adminCount-mfaAdmins),
				ActionRoute: "/settings",
			})
		}
	}

	// 6. EOL PHP Check (10 pts)
	eolSites := 0
	for _, st := range activeSites {
		if st.PHPVersionID.Valid {
			ver, _ := s.store.GetPHPVersion(ctx, st.PHPVersionID.Int64)
			if ver == "8.0" || ver == "8.1" || ver == "8.2" {
				eolSites++
			}
		}
	}
	if eolSites == 0 {
		checks = append(checks, Check{
			ID: "php_eol", Category: "performance", Title: "Modern PHP Runtime (No EOL Versions)",
			Status: "pass", Weight: 10, Earned: 10,
			Detail: "No active site is running an EOL PHP version (8.0–8.2).",
		})
	} else {
		checks = append(checks, Check{
			ID: "php_eol", Category: "performance", Title: "Modern PHP Runtime (No EOL Versions)",
			Status: "warn", Weight: 10, Earned: 3,
			Detail: fmt.Sprintf("%d active site(s) use EOL PHP 8.0–8.2; upgrade to PHP 8.4/8.5.", eolSites),
			ActionRoute: "/sites",
		})
	}

	// 7. Configuration Drift Cleanliness (10 pts)
	driftEvents, _ := s.store.ListOpenDriftEvents(ctx)
	critDrift := 0
	for _, ev := range driftEvents {
		if ev.Severity == "critical" {
			critDrift++
		}
	}
	if critDrift == 0 {
		checks = append(checks, Check{
			ID: "drift_clean", Category: "reliability", Title: "Zero Critical Configuration Drift",
			Status: "pass", Weight: 10, Earned: 10, Detail: "Host configuration matches SQLite desired state.",
			ActionRoute: "/drift",
		})
	} else {
		checks = append(checks, Check{
			ID: "drift_clean", Category: "reliability", Title: "Zero Critical Configuration Drift",
			Status: "fail", Weight: 10, Earned: 0,
			Detail: fmt.Sprintf("%d unresolved critical drift finding(s) detected.", critDrift),
			ActionRoute: "/drift",
		})
	}

	// 8. Outbound Alert Channel Configured (5 pts)
	channels, _ := s.store.ListAlertChannels(ctx)
	enabledCh := 0
	for _, c := range channels {
		if c.Enabled {
			enabledCh++
		}
	}
	if enabledCh > 0 {
		checks = append(checks, Check{
			ID: "alert_channel", Category: "reliability", Title: "Outbound Alert Channel Active",
			Status: "pass", Weight: 5, Earned: 5,
			Detail: fmt.Sprintf("%d alert channel(s) configured for incident notification.", enabledCh),
			ActionRoute: "/alerts",
		})
	} else {
		checks = append(checks, Check{
			ID: "alert_channel", Category: "reliability", Title: "Outbound Alert Channel Active",
			Status: "warn", Weight: 5, Earned: 0,
			Detail: "No active Webhook, Telegram, or SMTP Relay alert channel configured.",
			ActionRoute: "/alerts",
		})
	}

	// 9. Panel Own HTTPS Domain Bound (10 pts)
	panelDom, _, _ := s.store.GetSetting(ctx, "panel.domain")
	panelTLS, _, _ := s.store.GetSetting(ctx, "panel.https_enabled")
	if strings.TrimSpace(panelDom) != "" && panelTLS == "1" {
		checks = append(checks, Check{
			ID: "panel_https", Category: "security", Title: "Panel Console Own HTTPS Domain",
			Status: "pass", Weight: 10, Earned: 10,
			Detail: fmt.Sprintf("Panel console bound to https://%s", panelDom),
			ActionRoute: "/settings",
		})
	} else {
		checks = append(checks, Check{
			ID: "panel_https", Category: "security", Title: "Panel Console Own HTTPS Domain",
			Status: "warn", Weight: 10, Earned: 3,
			Detail: "Bind a dedicated panel domain with automated ACME HTTPS in Settings.",
			ActionRoute: "/settings",
		})
	}

	// 10. Atomic RPM Upgrade State Clean (5 pts)
	needsRec := false
	stateFile := filepath.Join(upgrade.DefaultStateDir, "state.json")
	if _, err := os.Stat(stateFile); err == nil {
		if st, loadErr := upgrade.LoadState(stateFile, false); loadErr == nil && upgrade.NeedsRecovery(st) {
			needsRec = true
		}
	}
	if !needsRec {
		checks = append(checks, Check{
			ID: "upgrade_state", Category: "hygiene", Title: "Atomic RPM Upgrade State Clean",
			Status: "pass", Weight: 5, Earned: 5,
			Detail: "No interrupted host RPM upgrade requiring recovery.",
			ActionRoute: "/server/dashboard",
		})
	} else {
		checks = append(checks, Check{
			ID: "upgrade_state", Category: "hygiene", Title: "Atomic RPM Upgrade State Clean",
			Status: "fail", Weight: 5, Earned: 0,
			Detail: "Interrupted upgrade detected; run llstack-ctl upgrade --recover.",
			ActionRoute: "/server/dashboard",
		})
	}

	// Optional LiteHTTPD checks (only added when a provider is injected and returns capabilities).
	if s.litehttpd != nil {
		if caps, err := s.litehttpd.GetCapabilities(ctx); err == nil && caps != nil {
			checks = append(checks, evalLiteHTTPDAdminConflict(caps))
			checks = append(checks, evalLiteHTTPDRuntime(caps))
		}
	}

	score, maxScore, passed, warned, failed := 0, 0, 0, 0, 0
	for _, c := range checks {
		score += c.Earned
		maxScore += c.Weight
		switch c.Status {
		case "pass":
			passed++
		case "warn":
			warned++
		case "fail":
			failed++
		}
	}
	pct := score
	if maxScore > 0 && maxScore != 100 {
		pct = (score * 100) / maxScore
	}
	grade := "A"
	switch {
	case pct < 50:
		grade = "D"
	case pct < 70:
		grade = "C"
	case pct < 85:
		grade = "B"
	}

	return &Report{
		Score:       score,
		MaxScore:    maxScore,
		Grade:       grade,
		PassedCount: passed,
		WarnCount:   warned,
		FailCount:   failed,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Checks:      checks,
	}, nil
}

func evalLiteHTTPDAdminConflict(caps map[string]any) Check {
	active := lookupBool(caps, "litehttpd_admin_active", "admin_service_active", "admin_conflict")
	enabled := lookupBool(caps, "litehttpd_admin_enabled", "admin_service_enabled")

	if conflictStr := strings.ToLower(lookupString(caps, "litehttpd_admin_conflict")); conflictStr != "" {
		switch conflictStr {
		case "active":
			active = true
		case "enabled":
			enabled = true
		}
	}

	for _, nestedKey := range []string{"litehttpd_admin", "admin_coexistence", "coexistence"} {
		if sub, ok := caps[nestedKey].(map[string]any); ok {
			if !active {
				active = lookupBool(sub, "active", "service_active", "conflict")
			}
			if !enabled {
				enabled = lookupBool(sub, "enabled", "service_enabled")
			}
		}
	}

	if active || enabled {
		stateParts := make([]string, 0, 2)
		if active {
			stateParts = append(stateParts, "active")
		}
		if enabled {
			stateParts = append(stateParts, "enabled")
		}
		return Check{
			ID:          "litehttpd_admin_conflict",
			Category:    "reliability",
			Title:       "LiteHTTPD Dual-Manager Conflict Risk",
			Status:      "warn",
			Weight:      5,
			Earned:      0,
			Detail:      fmt.Sprintf("litehttpd-admin is %s; concurrent management risks conflicting writes to httpd_config.conf.", strings.Join(stateParts, " and ")),
			ActionRoute: "/litehttpd",
		}
	}

	return Check{
		ID:          "litehttpd_admin_conflict",
		Category:    "reliability",
		Title:       "LiteHTTPD Dual-Manager Conflict Risk",
		Status:      "pass",
		Weight:      5,
		Earned:      5,
		Detail:      "litehttpd-admin is neither active nor enabled; single-manager control confirmed.",
		ActionRoute: "/litehttpd",
	}
}

func evalLiteHTTPDRuntime(caps map[string]any) Check {
	runtimeSub, _ := caps["runtime"].(map[string]any)
	olsSub, _ := caps["ols"].(map[string]any)
	pqcSub, _ := caps["pqc"].(map[string]any)
	shmSub, _ := caps["shm"].(map[string]any)
	shmFeatSub, _ := caps["shm_features"].(map[string]any)
	workerIDSub, _ := caps["worker_identity"].(map[string]any)
	featuresSub, _ := caps["features"].(map[string]any)

	workerUser := firstNonEmptyString(
		lookupString(caps, "worker_user", "workerUser", "ols_worker_user"),
		lookupString(workerIDSub, "worker_user", "workerUser"),
		lookupString(runtimeSub, "worker_user", "workerUser"),
		lookupString(olsSub, "worker_user", "workerUser"),
	)
	workerOK := strings.EqualFold(workerUser, "lswrkr")

	shmCL9 := lookupBool(caps, "shm_cl9", "shm_v9", "cl9", "cl9_ready") ||
		lookupBool(shmFeatSub, "cl9", "has_cl9") ||
		lookupBool(featuresSub, "cl9_policy_epoch", "has_cl9_policy_epoch") ||
		lookupBool(runtimeSub, "shm_cl9", "shm_v9", "cl9_ready") ||
		lookupBool(shmSub, "cl9", "cl9_ready")
	if !shmCL9 {
		shmLayout := firstNonEmptyString(
			lookupString(caps, "shm_layout", "shm_version"),
			lookupString(runtimeSub, "shm_layout", "shm_version"),
			lookupString(shmSub, "layout", "version"),
		)
		if strings.Contains(strings.ToUpper(shmLayout), "CL9") {
			shmCL9 = true
		}
	}

	pqcReady := lookupBool(caps, "pqc_symbol_present", "pqc_mlkem768", "pqc_enabled", "pqc_ready", "x25519mlkem768") ||
		lookupBool(featuresSub, "pqc", "has_pqc") ||
		lookupBool(runtimeSub, "pqc_mlkem768", "pqc_enabled", "pqc_ready") ||
		lookupBool(pqcSub, "mlkem768", "enabled", "ready", "x25519mlkem768")

	earned := 0
	var notes []string
	if workerOK {
		earned += 2
		notes = append(notes, "workerUser=lswrkr")
	} else if workerUser != "" {
		notes = append(notes, fmt.Sprintf("workerUser=%s (lswrkr recommended)", workerUser))
	} else {
		notes = append(notes, "workerUser=unknown (lswrkr recommended)")
	}
	if shmCL9 {
		earned++
		notes = append(notes, "SHM CL9=ready")
	} else {
		notes = append(notes, "SHM CL9=not ready")
	}
	if pqcReady {
		earned += 2
		notes = append(notes, "PQC X25519MLKEM768=ready")
	} else {
		notes = append(notes, "PQC X25519MLKEM768=not detected")
	}

	status := "pass"
	if earned < 5 {
		status = "warn"
	}
	return Check{
		ID:          "litehttpd_runtime",
		Category:    "performance",
		Title:       "LiteHTTPD / OLS 1.9.6 Runtime Readiness",
		Status:      status,
		Weight:      5,
		Earned:      earned,
		Detail:      strings.Join(notes, "; "),
		ActionRoute: "/litehttpd",
	}
}

func lookupBool(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch b := v.(type) {
			case bool:
				if b {
					return true
				}
			case string:
				low := strings.ToLower(strings.TrimSpace(b))
				if low == "true" || low == "1" || low == "yes" || low == "active" || low == "enabled" || low == "ready" {
					return true
				}
			}
		}
	}
	return false
}

func lookupString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
