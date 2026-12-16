package wordpress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

// WPItem represents an installed plugin or theme discovered via sandbox scan or wp-cli.
type WPItem struct {
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status,omitempty"`
	Update  string `json:"update,omitempty"`
}

// WPScanResult is the structured summary returned by ScanSite.
type WPScanResult struct {
	SiteID                 string   `json:"site_id"`
	Detected               bool     `json:"detected"`
	WPPath                 string   `json:"wp_path"`
	WPVersion              string   `json:"wp_version"`
	SiteURL                string   `json:"site_url"`
	TablePrefix            string   `json:"table_prefix"`
	WPDebug                bool     `json:"wp_debug"`
	DisallowFileEdit       bool     `json:"disallow_file_edit"`
	WPConfigMode           string   `json:"wp_config_mode"`
	WPConfigPermsOK        bool     `json:"wp_config_perms_ok"`
	ReadmeExists           bool     `json:"readme_exists"`
	HtaccessExists         bool     `json:"htaccess_exists"`
	HtaccessProtectsConfig bool     `json:"htaccess_protects_wp_config"`
	HtaccessBlocksXMLRPC   bool     `json:"htaccess_blocks_xmlrpc"`
	HtaccessDisablesIndex  bool     `json:"htaccess_disables_indexes"`
	UploadsNoPHP           bool     `json:"uploads_no_php"`
	RedisCacheConfigured   bool     `json:"redis_cache_configured"`
	RedisSocketPath        string   `json:"redis_socket_path,omitempty"`
	WPCLIAvailable         bool     `json:"wp_cli_available"`
	Plugins                []WPItem `json:"plugins"`
	Themes                 []WPItem `json:"themes"`
}

// SecurityCheck describes one of the 10 WordPress security posture checks.
type SecurityCheck struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Passed      bool   `json:"passed"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	HardenAction string `json:"harden_action,omitempty"`
}

// MatchedVulnerability links an installed component to a Wordfence CVE record.
type MatchedVulnerability struct {
	ComponentType    string  `json:"component_type"`
	Slug             string  `json:"slug"`
	InstalledVersion string  `json:"installed_version"`
	CVE              string  `json:"cve"`
	Title            string  `json:"title"`
	CVSSScore        float64 `json:"cvss_score"`
	Severity         string  `json:"severity"`
	PatchedVersions  string  `json:"patched_versions"`
	ReferenceURL     string  `json:"reference_url"`
}

// SecurityReport combines the 10 baseline checks + matched Wordfence CVEs.
type SecurityReport struct {
	SiteID          string                 `json:"site_id"`
	WPVersion       string                 `json:"wp_version"`
	Score           int                    `json:"score"`
	PassedCount     int                    `json:"passed_count"`
	TotalChecks     int                    `json:"total_checks"`
	Checks          []SecurityCheck        `json:"checks"`
	Vulnerabilities []MatchedVulnerability `json:"vulnerabilities"`
	VulnDBCount     int                    `json:"vuln_db_count"`
	ScannedAt       string                 `json:"scanned_at"`
}

// AutoUpdatePolicy controls WordPress auto-update metadata stored per instance.
type AutoUpdatePolicy struct {
	Core    string `json:"core"`    // "none" | "minor" | "major"
	Plugins bool   `json:"plugins"`
	Themes  bool   `json:"themes"`
}

// RedisCacheResult summarizes configuring WordPress to use Per-User Valkey/Redis.
type RedisCacheResult struct {
	SiteID     string `json:"site_id"`
	SocketPath string `json:"socket_path"`
	Backend    string `json:"backend"`
	Configured bool   `json:"configured"`
}

// ListInstances returns all discovered WordPress instances across the node.
func (s *Service) ListInstances(ctx context.Context) ([]store.WPInstance, error) {
	return s.st.ListWPInstances(ctx)
}

// GetInstance returns a site's stored WordPress metadata plus live scan info if available.
func (s *Service) GetInstance(ctx context.Context, siteID string) (*store.WPInstance, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	return s.st.GetWPInstance(ctx, siteID)
}

// ScanSite scans a site's home directory via llstack-priv (os.OpenRoot) and
// persists discovered metadata into wp_instances.
func (s *Service) ScanSite(ctx context.Context, siteID string) (*WPScanResult, error) {
	st, err := s.requireSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("privileged helper is unavailable")
	}

	raw, err := s.priv.Call(ctx, "wp.scan", map[string]any{"site": siteID})
	if err != nil {
		return nil, fmt.Errorf("wp.scan: %w", err)
	}
	res := parseScanMap(siteID, raw)
	if res.SiteURL == "" && st.Name != "" {
		res.SiteURL = "https://" + st.Name
	}

	if res.Detected {
		existing, _ := s.st.GetWPInstance(ctx, siteID)
		autoUpdate := `{"core":"minor","plugins":false,"themes":false}`
		prevScore := 0
		if existing != nil {
			if existing.AutoUpdate != "" {
				autoUpdate = existing.AutoUpdate
			}
			prevScore = existing.SecurityScore
		}
		scanJSON, _ := json.Marshal(res)
		_ = s.st.UpsertWPInstance(ctx, store.WPInstance{
			SiteID:        siteID,
			WPPath:        res.WPPath,
			WPVersion:     res.WPVersion,
			SiteURL:       res.SiteURL,
			TablePrefix:   res.TablePrefix,
			AutoUpdate:    autoUpdate,
			SecurityScore: prevScore,
			LastScanJSON:  string(scanJSON),
			LastScanAt:    time.Now().UTC().Format(time.RFC3339),
		})
	}
	return res, nil
}

// SecurityScan runs the 10-point WordPress security audit + Wordfence CVE matching,
// stores the computed security_score, and writes an audit record.
func (s *Service) SecurityScan(ctx context.Context, siteID, actor string) (*SecurityReport, error) {
	scan, err := s.ScanSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if !scan.Detected {
		return nil, fmt.Errorf("WordPress installation not detected on site %s", siteID)
	}

	vulns, err := s.matchVulnerabilities(ctx, scan)
	if err != nil {
		return nil, err
	}
	vulnDBCount, _, _ := s.st.CountWPVulnerabilities(ctx)

	checks := []SecurityCheck{
		{
			ID:           "wp_config_perms",
			Title:        "wp-config.php file permissions (<= 0640)",
			Passed:       scan.WPConfigPermsOK,
			Severity:     "high",
			Detail:       fmt.Sprintf("Current mode: %s", scan.WPConfigMode),
			HardenAction: "wp_config_perms",
		},
		{
			ID:           "disallow_file_edit",
			Title:        "Disable in-dashboard PHP file editor (DISALLOW_FILE_EDIT)",
			Passed:       scan.DisallowFileEdit,
			Severity:     "medium",
			Detail:       boolDetail(scan.DisallowFileEdit, "DISALLOW_FILE_EDIT is true", "Theme/plugin file editor is enabled"),
			HardenAction: "disallow_file_edit",
		},
		{
			ID:           "wp_debug_off",
			Title:        "Production debug mode disabled (WP_DEBUG=false)",
			Passed:       !scan.WPDebug,
			Severity:     "medium",
			Detail:       boolDetail(!scan.WPDebug, "WP_DEBUG is disabled", "WP_DEBUG is enabled in production"),
			HardenAction: "disable_wp_debug",
		},
		{
			ID:       "table_prefix_custom",
			Title:    "Non-default database table prefix",
			Passed:   scan.TablePrefix != "" && scan.TablePrefix != "wp_",
			Severity: "low",
			Detail:   fmt.Sprintf("Current table_prefix: %s", scan.TablePrefix),
		},
		{
			ID:           "readme_removed",
			Title:        "Remove version-leaking files (readme.html / license.txt)",
			Passed:       !scan.ReadmeExists,
			Severity:     "low",
			Detail:       boolDetail(!scan.ReadmeExists, "Public version files removed", "readme.html / license.txt still exposed"),
			HardenAction: "remove_readme",
		},
		{
			ID:           "htaccess_wp_config_protect",
			Title:        ".htaccess denies HTTP access to wp-config.php",
			Passed:       scan.HtaccessProtectsConfig,
			Severity:     "high",
			Detail:       boolDetail(scan.HtaccessProtectsConfig, "wp-config.php deny rule active", "Missing wp-config.php protection in .htaccess"),
			HardenAction: "htaccess_hardening",
		},
		{
			ID:           "htaccess_xmlrpc_blocked",
			Title:        ".htaccess blocks xmlrpc.php brute-force/DDoS vector",
			Passed:       scan.HtaccessBlocksXMLRPC,
			Severity:     "medium",
			Detail:       boolDetail(scan.HtaccessBlocksXMLRPC, "xmlrpc.php is blocked", "xmlrpc.php is publicly reachable"),
			HardenAction: "htaccess_hardening",
		},
		{
			ID:           "htaccess_no_indexes",
			Title:        "Directory browsing disabled (Options -Indexes)",
			Passed:       scan.HtaccessDisablesIndex,
			Severity:     "medium",
			Detail:       boolDetail(scan.HtaccessDisablesIndex, "Options -Indexes active", "Directory listing is not explicitly disabled"),
			HardenAction: "htaccess_hardening",
		},
		{
			ID:           "uploads_no_php",
			Title:        "Disable PHP execution in wp-content/uploads",
			Passed:       scan.UploadsNoPHP,
			Severity:     "high",
			Detail:       boolDetail(scan.UploadsNoPHP, "uploads PHP execution blocked", "PHP execution not blocked in wp-content/uploads"),
			HardenAction: "uploads_no_php",
		},
		{
			ID:       "known_cves_clear",
			Title:    "Zero known vulnerabilities (Wordfence Intelligence v2)",
			Passed:   len(vulns) == 0,
			Severity: "critical",
			Detail:   fmt.Sprintf("%d matched vulnerability(ies) against %d indexed advisories", len(vulns), vulnDBCount),
		},
	}

	passed := 0
	for _, c := range checks {
		if c.Passed {
			passed++
		}
	}
	score := (passed * 100) / len(checks)
	// Additional penalty when critical/high CVEs are present.
	for _, v := range vulns {
		if v.Severity == "critical" {
			score -= 15
		} else if v.Severity == "high" {
			score -= 10
		}
	}
	if score < 0 {
		score = 0
	}

	now := time.Now().UTC().Format(time.RFC3339)
	report := &SecurityReport{
		SiteID:          siteID,
		WPVersion:       scan.WPVersion,
		Score:           score,
		PassedCount:     passed,
		TotalChecks:     len(checks),
		Checks:          checks,
		Vulnerabilities: vulns,
		VulnDBCount:     vulnDBCount,
		ScannedAt:       now,
	}

	repJSON, _ := json.Marshal(report)
	existing, _ := s.st.GetWPInstance(ctx, siteID)
	autoUpdate := `{"core":"minor","plugins":false,"themes":false}`
	if existing != nil && existing.AutoUpdate != "" {
		autoUpdate = existing.AutoUpdate
	}
	_ = s.st.UpsertWPInstance(ctx, store.WPInstance{
		SiteID:        siteID,
		WPPath:        scan.WPPath,
		WPVersion:     scan.WPVersion,
		SiteURL:       scan.SiteURL,
		TablePrefix:   scan.TablePrefix,
		AutoUpdate:    autoUpdate,
		SecurityScore: score,
		LastScanJSON:  string(repJSON),
		LastScanAt:    now,
	})

	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.security_scan",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"score":          score,
				"passed_checks":  passed,
				"matched_vulns":  len(vulns),
				"wp_version":     scan.WPVersion,
			},
		})
	}
	return report, nil
}

// Harden applies one or more allowlisted hardening actions inside the site root
// via llstack-priv (audited .htaccess via litehttpd-audit --strict) and returns
// a fresh SecurityReport.
func (s *Service) Harden(ctx context.Context, siteID string, actions []string, actor string) (*SecurityReport, []string, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, nil, err
	}
	if s.priv == nil {
		return nil, nil, errors.New("privileged helper is unavailable")
	}
	if len(actions) == 0 {
		actions = []string{
			"wp_config_perms",
			"disallow_file_edit",
			"disable_wp_debug",
			"remove_readme",
			"htaccess_hardening",
			"uploads_no_php",
		}
	}
	// redis_cache must go through ConfigureRedisCache so socket/password come from redisSvc.
	for _, a := range actions {
		if a == "redis_cache" {
			return nil, nil, errors.New("use the dedicated redis-cache endpoint to bind per-site Valkey/Redis")
		}
	}

	res, err := s.priv.Call(ctx, "wp.harden", map[string]any{
		"site":    siteID,
		"actions": actions,
	})
	if err != nil {
		if s.audit != nil {
			_ = s.audit.Write(ctx, audit.Event{
				User:   actor,
				Action: "wp.harden",
				Target: siteID,
				Result: "failed",
				Extra:  map[string]any{"actions": actions, "error": err.Error()},
			})
		}
		return nil, nil, err
	}
	applied := toStringSlice(res["applied"])
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.harden",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"applied": applied},
		})
	}
	rep, scanErr := s.SecurityScan(ctx, siteID, actor)
	if scanErr != nil {
		// Hardening already succeeded on disk; return applied actions without reporting total failure.
		return nil, applied, nil
	}
	return rep, applied, nil
}

// ConfigureRedisCache binds a site's WordPress wp-config.php directly to its
// isolated Per-User Valkey/Redis Unix socket (/run/llstack/redis/<site>/redis.sock).
func (s *Service) ConfigureRedisCache(ctx context.Context, siteID string, autoEnable bool, actor string) (*RedisCacheResult, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	if s.redisSvc == nil {
		return nil, errors.New("per-site Valkey/Redis service is not configured")
	}
	if s.priv == nil {
		return nil, errors.New("privileged helper is unavailable")
	}

	status, err := s.redisSvc.Get(ctx, siteID, false)
	if err != nil {
		return nil, err
	}
	var password string
	if !status.Enabled {
		if !autoEnable {
			return nil, errors.New("per-site Valkey/Redis is not enabled for this site (enable it first or pass auto_enable=true)")
		}
		enRes, err := s.redisSvc.Enable(ctx, siteID, 0, false)
		if err != nil {
			return nil, fmt.Errorf("auto-enable per-site redis: %w", err)
		}
		status = &enRes.StatusView
		password = enRes.Password
	} else {
		password, err = s.redisSvc.RevealPassword(ctx, siteID)
		if err != nil {
			return nil, fmt.Errorf("retrieve per-site redis credentials: %w", err)
		}
	}

	socketPath := status.SocketPath
	if socketPath == "" {
		socketPath = fmt.Sprintf("/run/llstack/redis/%s/redis.sock", siteID)
	}
	if _, err := s.priv.Call(ctx, "wp.harden", map[string]any{
		"site":           siteID,
		"actions":        []string{"redis_cache"},
		"redis_socket":   socketPath,
		"redis_password": password,
	}); err != nil {
		if s.audit != nil {
			_ = s.audit.Write(ctx, audit.Event{
				User:   actor,
				Action: "wp.redis_cache",
				Target: siteID,
				Result: "failed",
				Extra:  map[string]any{"socket_path": socketPath, "error": err.Error()},
			})
		}
		return nil, fmt.Errorf("write WP Redis constants: %w", err)
	}

	// Best-effort cache flush if wp-cli is present.
	_, _ = s.priv.Call(ctx, "wp.action", map[string]any{"site": siteID, "action": "cache_flush"})

	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.redis_cache",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"socket_path": socketPath, "backend": status.Backend},
		})
	}
	return &RedisCacheResult{
		SiteID:     siteID,
		SocketPath: socketPath,
		Backend:    status.Backend,
		Configured: true,
	}, nil
}

// GetAutoUpdate returns a site's stored WordPress auto-update policy.
func (s *Service) GetAutoUpdate(ctx context.Context, siteID string) (AutoUpdatePolicy, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return AutoUpdatePolicy{}, err
	}
	inst, err := s.st.GetWPInstance(ctx, siteID)
	if err != nil {
		return AutoUpdatePolicy{}, err
	}
	pol := AutoUpdatePolicy{Core: "minor", Plugins: false, Themes: false}
	if inst != nil && inst.AutoUpdate != "" {
		_ = json.Unmarshal([]byte(inst.AutoUpdate), &pol)
	}
	return pol, nil
}

// SetAutoUpdate updates a site's WordPress auto-update policy.
func (s *Service) SetAutoUpdate(ctx context.Context, siteID string, pol AutoUpdatePolicy, actor string) (AutoUpdatePolicy, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return AutoUpdatePolicy{}, err
	}
	if pol.Core != "none" && pol.Core != "minor" && pol.Core != "major" {
		return AutoUpdatePolicy{}, fmt.Errorf("invalid core auto-update mode %q (allowed: none, minor, major)", pol.Core)
	}
	raw, _ := json.Marshal(pol)
	if err := s.st.UpdateWPAutoUpdate(ctx, siteID, string(raw)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Ensure wp_instances row exists via scan first.
			if _, sErr := s.ScanSite(ctx, siteID); sErr != nil {
				return AutoUpdatePolicy{}, sErr
			}
			if uErr := s.st.UpdateWPAutoUpdate(ctx, siteID, string(raw)); uErr != nil {
				return AutoUpdatePolicy{}, uErr
			}
		} else {
			return AutoUpdatePolicy{}, err
		}
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.auto_update",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"core": pol.Core, "plugins": pol.Plugins, "themes": pol.Themes},
		})
	}
	return pol, nil
}

// --- WP-CLI backed management actions (strictly sandboxed as www-<site>) ---

func (s *Service) GetOptions(ctx context.Context, siteID string) (map[string]string, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	keys := []string{"blogname", "blogdescription", "siteurl", "home", "admin_email", "users_can_register", "blog_public"}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		res, err := s.priv.Call(ctx, "wp.action", map[string]any{"site": siteID, "action": "option_get", "key": k})
		if err != nil {
			return nil, err
		}
		out[k], _ = res["raw"].(string)
	}
	return out, nil
}

func (s *Service) UpdateOptions(ctx context.Context, siteID string, updates map[string]string, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if len(updates) == 0 {
		return errors.New("no options provided")
	}
	for k, v := range updates {
		if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
			"site":   siteID,
			"action": "option_update",
			"key":    k,
			"value":  v,
		}); err != nil {
			return err
		}
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{User: actor, Action: "wp.options_update", Target: siteID, Result: "success"})
	}
	return nil
}

func (s *Service) ListUsers(ctx context.Context, siteID string) (any, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	res, err := s.priv.Call(ctx, "wp.action", map[string]any{"site": siteID, "action": "users_list"})
	if err != nil {
		return nil, err
	}
	if res["data"] != nil {
		return res["data"], nil
	}
	return []any{}, nil
}

func (s *Service) ChangeUserPassword(ctx context.Context, siteID, userID, password, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
		"site":     siteID,
		"action":   "user_password",
		"user_id":  userID,
		"password": password,
	}); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.user_password",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"wp_user_id": userID},
		})
	}
	return nil
}

func (s *Service) ListPlugins(ctx context.Context, siteID string) ([]WPItem, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	// Try wp-cli first for live active/update status, fall back gracefully to sandbox file scan.
	if res, err := s.priv.Call(ctx, "wp.action", map[string]any{"site": siteID, "action": "plugins_list"}); err == nil && res["data"] != nil {
		return parseCLIItems(res["data"]), nil
	}
	scan, err := s.ScanSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	return scan.Plugins, nil
}

func (s *Service) InstallPlugin(ctx context.Context, siteID, slug string, activate bool, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
		"site":     siteID,
		"action":   "plugin_install",
		"slug":     slug,
		"activate": activate,
	}); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{User: actor, Action: "wp.plugin_install", Target: siteID, Result: "success", Extra: map[string]any{"slug": slug, "activate": activate}})
	}
	return nil
}

func (s *Service) MutatePlugin(ctx context.Context, siteID, slug, op, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	action := "plugin_" + op
	if op != "activate" && op != "deactivate" && op != "update" && op != "delete" {
		return fmt.Errorf("invalid plugin action %q", op)
	}
	if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
		"site":   siteID,
		"action": action,
		"slug":   slug,
	}); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{User: actor, Action: "wp." + action, Target: siteID, Result: "success", Extra: map[string]any{"slug": slug}})
	}
	return nil
}

func (s *Service) ListThemes(ctx context.Context, siteID string) ([]WPItem, error) {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	if res, err := s.priv.Call(ctx, "wp.action", map[string]any{"site": siteID, "action": "themes_list"}); err == nil && res["data"] != nil {
		return parseCLIItems(res["data"]), nil
	}
	scan, err := s.ScanSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	return scan.Themes, nil
}

func (s *Service) InstallTheme(ctx context.Context, siteID, slug string, activate bool, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
		"site":     siteID,
		"action":   "theme_install",
		"slug":     slug,
		"activate": activate,
	}); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{User: actor, Action: "wp.theme_install", Target: siteID, Result: "success", Extra: map[string]any{"slug": slug, "activate": activate}})
	}
	return nil
}

func (s *Service) MutateTheme(ctx context.Context, siteID, slug, op, actor string) error {
	if _, err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	action := "theme_" + op
	if op != "activate" && op != "update" && op != "delete" {
		return fmt.Errorf("invalid theme action %q", op)
	}
	if _, err := s.priv.Call(ctx, "wp.action", map[string]any{
		"site":   siteID,
		"action": action,
		"slug":   slug,
	}); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{User: actor, Action: "wp." + action, Target: siteID, Result: "success", Extra: map[string]any{"slug": slug}})
	}
	return nil
}

// --- Internal helpers ---

func (s *Service) requireSite(ctx context.Context, siteID string) (*store.Site, error) {
	st, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, store.ErrNotFound
	}
	return st, nil
}

func (s *Service) matchVulnerabilities(ctx context.Context, scan *WPScanResult) ([]MatchedVulnerability, error) {
	out := []MatchedVulnerability{}
	checkComponent := func(compType, slug, ver string) error {
		if slug == "" || ver == "" {
			return nil
		}
		rows, err := s.st.FindWPVulnerabilities(ctx, compType, strings.ToLower(slug))
		if err != nil {
			return err
		}
		for _, v := range rows {
			if IsVersionAffected(ver, v.AffectedFrom, v.AffectedTo) {
				out = append(out, MatchedVulnerability{
					ComponentType:    compType,
					Slug:             slug,
					InstalledVersion: ver,
					CVE:              v.CVE,
					Title:            v.Title,
					CVSSScore:        v.CVSSScore,
					Severity:         v.Severity,
					PatchedVersions:  v.PatchedVersions,
					ReferenceURL:     v.ReferenceURL,
				})
			}
		}
		return nil
	}

	if err := checkComponent("core", "wordpress", scan.WPVersion); err != nil {
		return nil, err
	}
	for _, p := range scan.Plugins {
		if err := checkComponent("plugin", p.Slug, p.Version); err != nil {
			return nil, err
		}
	}
	for _, t := range scan.Themes {
		if err := checkComponent("theme", t.Slug, t.Version); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseScanMap(siteID string, raw map[string]any) *WPScanResult {
	bVal := func(k string) bool { v, _ := raw[k].(bool); return v }
	sVal := func(k string) string { v, _ := raw[k].(string); return v }
	res := &WPScanResult{
		SiteID:                 siteID,
		Detected:               bVal("detected"),
		WPPath:                 sVal("wp_path"),
		WPVersion:              sVal("wp_version"),
		SiteURL:                sVal("site_url"),
		TablePrefix:            sVal("table_prefix"),
		WPDebug:                bVal("wp_debug"),
		DisallowFileEdit:       bVal("disallow_file_edit"),
		WPConfigMode:           sVal("wp_config_mode"),
		WPConfigPermsOK:        bVal("wp_config_perms_ok"),
		ReadmeExists:           bVal("readme_exists"),
		HtaccessExists:         bVal("htaccess_exists"),
		HtaccessProtectsConfig: bVal("htaccess_protects_wp_config"),
		HtaccessBlocksXMLRPC:   bVal("htaccess_blocks_xmlrpc"),
		HtaccessDisablesIndex:  bVal("htaccess_disables_indexes"),
		UploadsNoPHP:           bVal("uploads_no_php"),
		RedisCacheConfigured:   bVal("redis_cache_configured"),
		RedisSocketPath:        sVal("redis_socket_path"),
		WPCLIAvailable:         bVal("wp_cli_available"),
		Plugins:                parseScanItems(raw["plugins"]),
		Themes:                 parseScanItems(raw["themes"]),
	}
	return res
}

func parseScanItems(v any) []WPItem {
	out := []WPItem{}
	switch list := v.(type) {
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				slug, _ := m["slug"].(string)
				name, _ := m["name"].(string)
				ver, _ := m["version"].(string)
				status, _ := m["status"].(string)
				out = append(out, WPItem{Slug: slug, Name: name, Version: ver, Status: status})
			}
		}
	case []map[string]any:
		for _, m := range list {
			slug, _ := m["slug"].(string)
			name, _ := m["name"].(string)
			ver, _ := m["version"].(string)
			status, _ := m["status"].(string)
			out = append(out, WPItem{Slug: slug, Name: name, Version: ver, Status: status})
		}
	}
	return out
}

func parseCLIItems(v any) []WPItem {
	out := []WPItem{}
	list, ok := v.([]any)
	if !ok {
		return out
	}
	for _, elem := range list {
		m, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		title, _ := m["title"].(string)
		if title == "" {
			title = name
		}
		ver, _ := m["version"].(string)
		status, _ := m["status"].(string)
		upd, _ := m["update"].(string)
		out = append(out, WPItem{Slug: name, Name: title, Version: ver, Status: status, Update: upd})
	}
	return out
}

func toStringSlice(v any) []string {
	out := []string{}
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func boolDetail(ok bool, passMsg, failMsg string) string {
	if ok {
		return passMsg
	}
	return failMsg
}
