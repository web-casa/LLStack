package litehttpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	// SettingAdvancedSecurityEnabled is the opt-in feature flag gating M5-1 LiteHTTPD
	// Advanced Security & AI Policy Center (default: disabled / "0").
	SettingAdvancedSecurityEnabled = "feature.litehttpd_advanced.enabled"

	modsecBlockStart   = "# BEGIN LLStack ModSecBridge"
	modsecBlockEnd     = "# END LLStack ModSecBridge"
	aiPolicyBlockStart = "# BEGIN LLStack AIPolicy"
	aiPolicyBlockEnd   = "# END LLStack AIPolicy"
)

var (
	// ErrFeatureDisabled indicates an M5 high-sensitivity opt-in feature is disabled.
	ErrFeatureDisabled = errors.New("feature is disabled (enable via administrator feature flags)")
	// ErrModSecDetectionOnlyBlocked indicates SecRuleEngine DetectionOnly was rejected in .htaccess.
	ErrModSecDetectionOnlyBlocked = errors.New("SecRuleEngine DetectionOnly is forbidden in .htaccess: LiteHTTPD's modsec-bridge treats DetectionOnly as On with a warning (ModSecurity 3.0.18+ runs Phase 2/4 rules even with body access Off and enforces a 512 KiB default response body limit); configure DetectionOnly natively in OLS vhost/global mod_security instead")
	// ErrVerifiedBotsPreflight indicates /etc/litehttpd/verified-bots.conf failed fail-closed preflight checks.
	ErrVerifiedBotsPreflight = errors.New("verified-bots.conf preflight failed (blocked to prevent fail-closed HTTP 500)")

	reBotToken = regexp.MustCompile(`^[a-zA-Z0-9._/+ -]{1,128}$`)

	validFirewalldSources = map[string]bool{
		"manual":        true,
		"bot-challenge": true,
		"brute-force":   true,
		"rate-limit":    true,
		"ai-policy":     true,
		"waf":           true,
		"worker":        true,
	}
)

// ModSec3018ResponseBodyLimitNote summarizes the ModSecurity 3.0.18 response body cap caveat.
const ModSec3018ResponseBodyLimitNote = "ModSecurity 3.0.18 enforces a default 512 KiB response body limit (SecResponseBodyLimit 524288) and runs Phase 2/4 rules even with body access Off."

// IsAdvancedSecurityEnabled reports whether the M5-1 opt-in feature flag is enabled.
func (s *Service) IsAdvancedSecurityEnabled(ctx context.Context) (bool, error) {
	if s.store == nil {
		return false, nil
	}
	v, ok, err := s.store.GetSetting(ctx, SettingAdvancedSecurityEnabled)
	if err != nil {
		return false, err
	}
	return ok && (v == "1" || strings.EqualFold(v, "true")), nil
}

// SetAdvancedSecurityEnabled toggles the M5-1 opt-in feature flag and records an audit event.
func (s *Service) SetAdvancedSecurityEnabled(ctx context.Context, enabled bool, actor, ip string) error {
	if s.store == nil {
		return errors.New("store unavailable")
	}
	val := "0"
	if enabled {
		val = "1"
	}
	if err := s.store.SetSetting(ctx, SettingAdvancedSecurityEnabled, val); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "feature.litehttpd_advanced.toggle",
			Target: SettingAdvancedSecurityEnabled,
			Result: "success",
			Extra:  map[string]any{"enabled": enabled},
		})
	}
	return nil
}

func (s *Service) requireAdvancedEnabled(ctx context.Context) error {
	enabled, err := s.IsAdvancedSecurityEnabled(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrFeatureDisabled
	}
	return nil
}

// mergeDelimitedBlock replaces or removes a bounded managed block inside existing .htaccess content.
func mergeDelimitedBlock(existing, startMarker, endMarker, block string) (string, error) {
	norm := strings.ReplaceAll(existing, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	startIdx, endIdx := -1, -1
	startCount, endCount := 0, 0
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == startMarker {
			startCount++
			if startIdx == -1 {
				startIdx = i
			}
		} else if t == endMarker {
			endCount++
			endIdx = i
		}
	}
	if startCount > 1 || endCount > 1 || (startIdx >= 0 && endIdx < startIdx) || (startIdx == -1 && endIdx >= 0) {
		return "", fmt.Errorf("%w: malformed managed block markers (%s / %s) in .htaccess", ErrInvalidInput, startMarker, endMarker)
	}

	var kept []string
	if startIdx >= 0 {
		kept = append(kept, lines[:startIdx]...)
		if endIdx+1 < len(lines) {
			kept = append(kept, lines[endIdx+1:]...)
		}
	} else {
		kept = lines
	}
	body := strings.TrimSpace(strings.Join(kept, "\n"))
	switch {
	case block == "" && body == "":
		return "", nil
	case block == "":
		return body + "\n", nil
	case body == "":
		return block + "\n", nil
	default:
		return block + "\n\n" + body + "\n", nil
	}
}

// HasHtaccessDetectionOnly normalizes Apache line continuations (trailing backslash)
// and surrounding quotes so quoted/multiline `SecRuleEngine DetectionOnly` cannot bypass
// the modsec-bridge guardrail.
func HasHtaccessDetectionOnly(htaccess string) bool {
	norm := strings.ReplaceAll(htaccess, "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	var logical []string
	var cur strings.Builder
	for _, rl := range rawLines {
		trimmedRight := strings.TrimRight(rl, " \t")
		if strings.HasSuffix(trimmedRight, `\`) {
			cur.WriteString(strings.TrimSuffix(trimmedRight, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(rl)
		logical = append(logical, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		logical = append(logical, cur.String())
	}
	for _, line := range logical {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 {
			continue
		}
		directive := strings.Trim(fields[0], `"'`)
		value := strings.Trim(fields[1], `"'`)
		if strings.EqualFold(directive, "SecRuleEngine") && strings.EqualFold(value, "DetectionOnly") {
			return true
		}
	}
	return false
}

// ---------------- ModSecurity 3.0.18 Separated Bridge vs Native CRS ----------------

// ModSecBridgeConfig controls directory-level .htaccess ModSecurity bridge ONLY (On | Off | inherit).
// DetectionOnly is strictly forbidden here per modsec-bridge.md.
type ModSecBridgeConfig struct {
	Mode string `json:"mode"` // inherit | on | off
}

func modsecBridgeSettingKey(siteID string) string {
	return "litehttpd.modsec_bridge." + siteID
}

// NormalizeAndValidate strictly rejects DetectionOnly and any unsupported mode.
func (c ModSecBridgeConfig) NormalizeAndValidate() (ModSecBridgeConfig, error) {
	m := strings.ToLower(strings.TrimSpace(c.Mode))
	if m == "" {
		m = "inherit"
	}
	if m == "detectiononly" || m == "detection_only" || m == "detection-only" {
		return c, ErrModSecDetectionOnlyBlocked
	}
	if m != "inherit" && m != "on" && m != "off" {
		return c, fmt.Errorf("%w: invalid modsec bridge mode %q (allowed: inherit, on, off)", ErrInvalidInput, c.Mode)
	}
	c.Mode = m
	return c, nil
}

// RenderModSecBridgeBlock renders the top-level .htaccess bridge block (empty when inherit).
func RenderModSecBridgeBlock(c ModSecBridgeConfig) (string, error) {
	norm, err := c.NormalizeAndValidate()
	if err != nil {
		return "", err
	}
	switch norm.Mode {
	case "inherit":
		return "", nil
	case "on":
		return modsecBlockStart + "\nSecRuleEngine On\n" + modsecBlockEnd, nil
	case "off":
		return modsecBlockStart + "\nSecRuleEngine Off\n" + modsecBlockEnd, nil
	default:
		return "", fmt.Errorf("%w: unexpected mode %q", ErrInvalidInput, norm.Mode)
	}
}

// GetModSecBridge returns the persisted directory-level .htaccess bridge state and native OLS CRS status.
func (s *Service) GetModSecBridge(ctx context.Context, siteID string) (ModSecBridgeConfig, map[string]any, error) {
	if err := validateSiteID(siteID); err != nil {
		return ModSecBridgeConfig{Mode: "inherit"}, nil, err
	}
	cfg := ModSecBridgeConfig{Mode: "inherit"}
	if s.store != nil {
		if raw, ok, err := s.store.GetSetting(ctx, modsecBridgeSettingKey(siteID)); err == nil && ok && raw != "" {
			var parsed ModSecBridgeConfig
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				if norm, err := parsed.NormalizeAndValidate(); err == nil {
					cfg = norm
				}
			}
		}
	}
	var native map[string]any
	if s.priv != nil {
		if res, err := s.priv.Call(ctx, "litehttpd.modsec_native_status", map[string]any{}); err == nil {
			native = res
			if native != nil {
				if _, ok := native["response_body_limit_note"]; !ok {
					native["response_body_limit_note"] = ModSec3018ResponseBodyLimitNote
				}
			}
		}
	}
	return cfg, native, nil
}

// SaveModSecBridge updates the directory-level .htaccess SecRuleEngine On/Off bridge (strictly rejecting DetectionOnly).
func (s *Service) SaveModSecBridge(ctx context.Context, siteID string, cfg ModSecBridgeConfig, actor, ip string) (ModSecBridgeConfig, map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return cfg, nil, err
	}
	if s.priv == nil {
		return cfg, nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return cfg, nil, err
	}
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return cfg, nil, err
	}
	block, err := RenderModSecBridgeBlock(norm)
	if err != nil {
		return norm, nil, err
	}

	unlock := s.lockSite(siteID)
	defer unlock()

	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return norm, nil, fmt.Errorf("read existing .htaccess: %w", err)
	}
	if HasHtaccessDetectionOnly(existing) {
		return norm, nil, ErrModSecDetectionOnlyBlocked
	}
	key := modsecBridgeSettingKey(siteID)
	var prevRaw string
	var prevExisted bool
	if s.store != nil {
		prevRaw, prevExisted, err = s.store.GetSetting(ctx, key)
		if err != nil {
			return norm, nil, fmt.Errorf("load modsec bridge setting: %w", err)
		}
	}
	merged, err := mergeDelimitedBlock(existing, modsecBlockStart, modsecBlockEnd, block)
	if err != nil {
		return norm, nil, err
	}
	if len(merged) > htaccessMaxBytes {
		return norm, nil, fmt.Errorf("%w: merged .htaccess exceeds %d bytes", ErrInvalidInput, htaccessMaxBytes)
	}

	res, err := s.priv.Call(ctx, "litehttpd.htaccess_update", map[string]any{
		"site":            siteID,
		"content":         merged,
		"strict":          true,
		"expected_sha256": htaccessExpectedSHA(existing, exists),
	})
	if err != nil {
		return norm, nil, wrapPrivMutationErr("apply modsec bridge .htaccess", err)
	}
	if s.store != nil {
		b, err := json.Marshal(norm)
		if err != nil {
			_ = s.rollbackHtaccess(ctx, siteID, existing, exists, merged, res)
			return norm, nil, fmt.Errorf("marshal modsec bridge setting: %w", err)
		}
		if err := s.persistSettingCASOrRollback(ctx, siteID, key, "modsec bridge", prevRaw, prevExisted, string(b), existing, exists, merged, res); err != nil {
			return norm, nil, err
		}
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		return norm, res, fmt.Errorf("modsec bridge saved, but automatic policy re-sign failed: %w", resignErr)
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.modsec_bridge.update",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"mode": norm.Mode},
		})
	}
	return norm, res, nil
}

// GetModSecNativeStatus probes OLS native mod_security.so + OWASP CRS status (marked experimental).
func (s *Service) GetModSecNativeStatus(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	res, err := s.priv.Call(ctx, "litehttpd.modsec_native_status", map[string]any{})
	if err != nil {
		return nil, err
	}
	if res != nil {
		if _, ok := res["response_body_limit_note"]; !ok {
			res["response_body_limit_note"] = ModSec3018ResponseBodyLimitNote
		}
	}
	return res, nil
}

// ---------------- AIPolicy + VerifiedBot + AIPolicyVerify ----------------

// AIPolicyCustomBot maps a custom User-Agent substring to an AIPolicy category.
type AIPolicyCustomBot struct {
	Category string `json:"category"` // none | search | ai-train | ai-input
	UA       string `json:"ua"`
}

// AIPolicyConfig models top-level AIPolicy + VerifiedBot + AIPolicyVerify directives.
type AIPolicyConfig struct {
	Enabled         bool                `json:"enabled"`
	SearchAction    string              `json:"search_action"`     // "" | allow | deny | payment | challenge
	AITrainAction   string              `json:"ai_train_action"`   // "" | allow | deny | payment | challenge
	AIInputAction   string              `json:"ai_input_action"`   // "" | allow | deny | payment | challenge
	SignalHeader    bool                `json:"signal_header"`     // AIPolicySignal On|Off
	LicenseURL      string              `json:"license_url"`       // "" | /path | https://...
	ExemptPatterns  []string            `json:"exempt_patterns"`   // AIPolicyExempt <pcre2>
	CustomBots      []AIPolicyCustomBot `json:"custom_bots"`       // AIPolicyBot <cat> <ua>
	VerifiedBot     bool                `json:"verified_bot"`      // VerifiedBot On|Off
	NonceReplay     bool                `json:"nonce_replay"`      // VerifiedBotNonceReplay On|Off
	MaxWindow       int                 `json:"max_window"`        // 1..3600 (default 300)
	SigPolicy       string              `json:"sig_policy"`        // strict | compat
	VerifyMode      string              `json:"verify_mode"`       // off | spoof-deny | spoof-challenge | require-verified
}

// DefaultAIPolicy returns safe defaults (disabled).
func DefaultAIPolicy() AIPolicyConfig {
	return AIPolicyConfig{
		Enabled:      false,
		SearchAction: "allow",
		AITrainAction: "deny",
		AIInputAction: "allow",
		SignalHeader: true,
		MaxWindow:    300,
		SigPolicy:    "strict",
		VerifyMode:   "off",
	}
}

func aiPolicySettingKey(siteID string) string {
	return "litehttpd.ai_policy." + siteID
}

func validAIAction(act string) bool {
	switch act {
	case "", "allow", "deny", "payment", "challenge":
		return true
	default:
		return false
	}
}

func validAICategory(cat string) bool {
	switch cat {
	case "none", "search", "ai-train", "ai-input":
		return true
	default:
		return false
	}
}

// NormalizeAndValidate strictly validates AIPolicyConfig against .htaccess directive injection.
func (c AIPolicyConfig) NormalizeAndValidate() (AIPolicyConfig, error) {
	c.SearchAction = strings.ToLower(strings.TrimSpace(c.SearchAction))
	c.AITrainAction = strings.ToLower(strings.TrimSpace(c.AITrainAction))
	c.AIInputAction = strings.ToLower(strings.TrimSpace(c.AIInputAction))
	if !validAIAction(c.SearchAction) || !validAIAction(c.AITrainAction) || !validAIAction(c.AIInputAction) {
		return c, fmt.Errorf("%w: ai policy action must be allow|deny|payment|challenge", ErrInvalidInput)
	}
	if c.Enabled && c.SearchAction == "" && c.AITrainAction == "" && c.AIInputAction == "" {
		return c, fmt.Errorf("%w: at least one AIPolicy category action is required when enabled", ErrInvalidInput)
	}

	c.LicenseURL = strings.TrimSpace(c.LicenseURL)
	if c.LicenseURL != "" {
		if len(c.LicenseURL) > 512 || hasControlRune(c.LicenseURL) || strings.ContainsAny(c.LicenseURL, " \t\r\n\"'\\#") {
			return c, fmt.Errorf("%w: invalid license_url", ErrInvalidInput)
		}
		if !strings.HasPrefix(c.LicenseURL, "/") {
			u, err := url.Parse(c.LicenseURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return c, fmt.Errorf("%w: license_url must be a root-relative /path or http(s):// URL", ErrInvalidInput)
			}
		}
	}

	if len(c.ExemptPatterns) > 16 {
		return c, fmt.Errorf("%w: at most 16 exempt_patterns allowed", ErrInvalidInput)
	}
	cleanedExempt := make([]string, 0, len(c.ExemptPatterns))
	for _, pat := range c.ExemptPatterns {
		p := strings.TrimSpace(pat)
		if p == "" {
			continue
		}
		if len(p) > 256 || hasControlRune(p) || strings.ContainsAny(p, "\r\n\"'#") || strings.HasSuffix(p, `\`) {
			return c, fmt.Errorf("%w: invalid exempt pattern %q", ErrInvalidInput, p)
		}
		cleanedExempt = append(cleanedExempt, p)
	}
	c.ExemptPatterns = cleanedExempt

	if len(c.CustomBots) > 32 {
		return c, fmt.Errorf("%w: at most 32 custom_bots allowed", ErrInvalidInput)
	}
	cleanedBots := make([]AIPolicyCustomBot, 0, len(c.CustomBots))
	for _, b := range c.CustomBots {
		cat := strings.ToLower(strings.TrimSpace(b.Category))
		ua := strings.TrimSpace(b.UA)
		if cat == "" && ua == "" {
			continue
		}
		if !validAICategory(cat) {
			return c, fmt.Errorf("%w: invalid custom bot category %q", ErrInvalidInput, b.Category)
		}
		if !reBotToken.MatchString(ua) || strings.ContainsAny(ua, "\r\n\"'") {
			return c, fmt.Errorf("%w: invalid custom bot UA token %q", ErrInvalidInput, b.UA)
		}
		cleanedBots = append(cleanedBots, AIPolicyCustomBot{Category: cat, UA: ua})
	}
	c.CustomBots = cleanedBots

	if c.MaxWindow == 0 {
		c.MaxWindow = 300
	}
	if c.MaxWindow < 1 || c.MaxWindow > 3600 {
		return c, fmt.Errorf("%w: max_window must be 1..3600 seconds", ErrInvalidInput)
	}
	c.SigPolicy = strings.ToLower(strings.TrimSpace(c.SigPolicy))
	if c.SigPolicy == "" {
		c.SigPolicy = "strict"
	}
	if c.SigPolicy != "strict" && c.SigPolicy != "compat" {
		return c, fmt.Errorf("%w: sig_policy must be strict or compat", ErrInvalidInput)
	}
	c.VerifyMode = strings.ToLower(strings.TrimSpace(c.VerifyMode))
	if c.VerifyMode == "" {
		c.VerifyMode = "off"
	}
	switch c.VerifyMode {
	case "off", "spoof-deny", "spoof-challenge", "require-verified":
	default:
		return c, fmt.Errorf("%w: verify_mode must be off|spoof-deny|spoof-challenge|require-verified", ErrInvalidInput)
	}
	// Enabling AIPolicyVerify implicitly activates VerifiedBot.
	if c.VerifyMode != "off" {
		c.VerifiedBot = true
	}
	return c, nil
}

// RequiresVerifiedBotsBundle reports whether enabling this config requires a valid
// /etc/litehttpd/verified-bots.conf trust bundle to avoid fail-closed HTTP 500.
func (c AIPolicyConfig) RequiresVerifiedBotsBundle() bool {
	return c.Enabled && (c.VerifiedBot || c.VerifyMode != "off")
}

// CacheImpactWarning returns an explicit cache-header warning whenever VerifiedBot or non-allow AIPolicy is active.
func (c AIPolicyConfig) CacheImpactWarning() string {
	if !c.Enabled {
		return ""
	}
	if c.VerifiedBot || c.VerifyMode != "off" {
		return "Active VerifiedBot / AIPolicyVerify enforces Cache-Control: private, no-store, X-LiteSpeed-Cache-Control: no-cache, and Vary: User-Agent, Signature, Signature-Input on every request to prevent LSCache/CDN cache poisoning."
	}
	if c.SearchAction != "allow" || c.AITrainAction != "allow" || c.AIInputAction != "allow" {
		return "Non-allow AIPolicy actions inject Vary: User-Agent and force Cache-Control: private, no-store + X-LiteSpeed-Cache-Control: no-cache on 402/403/challenge responses."
	}
	return ""
}

// RenderAIPolicyBlock renders top-level AIPolicy + VerifiedBot .htaccess directives.
func RenderAIPolicyBlock(c AIPolicyConfig) (string, error) {
	norm, err := c.NormalizeAndValidate()
	if err != nil {
		return "", err
	}
	if !norm.Enabled {
		return "", nil
	}
	var lines []string
	lines = append(lines, aiPolicyBlockStart)
	if norm.VerifiedBot {
		lines = append(lines, "VerifiedBot On")
		if norm.NonceReplay {
			lines = append(lines, "VerifiedBotNonceReplay On")
		} else {
			lines = append(lines, "VerifiedBotNonceReplay Off")
		}
		lines = append(lines, fmt.Sprintf("VerifiedBotMaxWindow %d", norm.MaxWindow))
		lines = append(lines, fmt.Sprintf("VerifiedBotSigPolicy %s", norm.SigPolicy))
	}

	var pairs []string
	if norm.SearchAction != "" {
		pairs = append(pairs, "search="+norm.SearchAction)
	}
	if norm.AITrainAction != "" {
		pairs = append(pairs, "ai-train="+norm.AITrainAction)
	}
	if norm.AIInputAction != "" {
		pairs = append(pairs, "ai-input="+norm.AIInputAction)
	}
	lines = append(lines, "AIPolicy "+strings.Join(pairs, " "))
	if norm.SignalHeader {
		lines = append(lines, "AIPolicySignal On")
	} else {
		lines = append(lines, "AIPolicySignal Off")
	}
	if norm.LicenseURL != "" {
		lines = append(lines, "AIPolicyLicense "+norm.LicenseURL)
	}
	for _, pat := range norm.ExemptPatterns {
		if strings.Contains(pat, " ") {
			lines = append(lines, fmt.Sprintf(`AIPolicyExempt "%s"`, pat))
		} else {
			lines = append(lines, "AIPolicyExempt "+pat)
		}
	}
	for _, b := range norm.CustomBots {
		if strings.Contains(b.UA, " ") {
			lines = append(lines, fmt.Sprintf(`AIPolicyBot %s "%s"`, b.Category, b.UA))
		} else {
			lines = append(lines, fmt.Sprintf("AIPolicyBot %s %s", b.Category, b.UA))
		}
	}
	if norm.VerifyMode != "off" {
		lines = append(lines, "AIPolicyVerify "+norm.VerifyMode)
	}
	lines = append(lines, aiPolicyBlockEnd)
	return strings.Join(lines, "\n"), nil
}

// CheckVerifiedBotsBundle runs fail-closed preflight checks on /etc/litehttpd/verified-bots.conf.
func (s *Service) CheckVerifiedBotsBundle(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.verified_bots_check", map[string]any{})
}

// UpdateVerifiedBotsBundle triggers `litehttpd-update-verified-bots` with automatic last-good rollback.
func (s *Service) UpdateVerifiedBotsBundle(ctx context.Context, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	res, err := s.priv.Call(ctx, "litehttpd.verified_bots_update", map[string]any{})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.verified_bots.update",
			Target: "/etc/litehttpd/verified-bots.conf",
			Result: result,
		})
	}
	return res, err
}

// GetAIPolicy returns the site's persisted AIPolicy + VerifiedBot configuration and rendered block.
func (s *Service) GetAIPolicy(ctx context.Context, siteID string) (AIPolicyConfig, string, error) {
	if err := validateSiteID(siteID); err != nil {
		return DefaultAIPolicy(), "", err
	}
	cfg := DefaultAIPolicy()
	if s.store != nil {
		if raw, ok, err := s.store.GetSetting(ctx, aiPolicySettingKey(siteID)); err == nil && ok && raw != "" {
			var parsed AIPolicyConfig
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				if norm, err := parsed.NormalizeAndValidate(); err == nil {
					cfg = norm
				}
			}
		}
	}
	block, err := RenderAIPolicyBlock(cfg)
	if err != nil {
		return DefaultAIPolicy(), "", err
	}
	return cfg, block, nil
}

// SaveAIPolicy validates, enforces verified-bots.conf preflight when VerifiedBot/AIPolicyVerify
// is active (preventing fail-closed HTTP 500), merges top-level .htaccess block, validates via
// litehttpd-audit --strict, persists state via CAS, and audits.
func (s *Service) SaveAIPolicy(ctx context.Context, siteID string, cfg AIPolicyConfig, actor, ip string) (AIPolicyConfig, map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return cfg, nil, err
	}
	if s.priv == nil {
		return cfg, nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return cfg, nil, err
	}
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return cfg, nil, err
	}

	if norm.RequiresVerifiedBotsBundle() {
		check, err := s.CheckVerifiedBotsBundle(ctx)
		if err != nil {
			return norm, nil, fmt.Errorf("%w: %v", ErrVerifiedBotsPreflight, err)
		}
		valid, _ := check["valid"].(bool)
		if !valid {
			reason, _ := check["reason"].(string)
			return norm, check, fmt.Errorf("%w: %s", ErrVerifiedBotsPreflight, reason)
		}
	}

	block, err := RenderAIPolicyBlock(norm)
	if err != nil {
		return norm, nil, err
	}

	unlock := s.lockSite(siteID)
	defer unlock()

	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return norm, nil, fmt.Errorf("read existing .htaccess before AIPolicy merge: %w", err)
	}
	if HasHtaccessDetectionOnly(existing) {
		return norm, nil, ErrModSecDetectionOnlyBlocked
	}
	key := aiPolicySettingKey(siteID)
	var prevRaw string
	var prevExisted bool
	if s.store != nil {
		prevRaw, prevExisted, err = s.store.GetSetting(ctx, key)
		if err != nil {
			return norm, nil, fmt.Errorf("load ai_policy setting: %w", err)
		}
	}
	merged, err := mergeDelimitedBlock(existing, aiPolicyBlockStart, aiPolicyBlockEnd, block)
	if err != nil {
		return norm, nil, err
	}
	if len(merged) > htaccessMaxBytes {
		return norm, nil, fmt.Errorf("%w: merged .htaccess exceeds %d bytes", ErrInvalidInput, htaccessMaxBytes)
	}

	res, err := s.priv.Call(ctx, "litehttpd.htaccess_update", map[string]any{
		"site":            siteID,
		"content":         merged,
		"strict":          true,
		"expected_sha256": htaccessExpectedSHA(existing, exists),
	})
	if err != nil {
		return norm, nil, wrapPrivMutationErr("apply AIPolicy .htaccess", err)
	}
	if s.store != nil {
		b, err := json.Marshal(norm)
		if err != nil {
			_ = s.rollbackHtaccess(ctx, siteID, existing, exists, merged, res)
			return norm, nil, fmt.Errorf("marshal ai_policy setting: %w", err)
		}
		if err := s.persistSettingCASOrRollback(ctx, siteID, key, "ai_policy", prevRaw, prevExisted, string(b), existing, exists, merged, res); err != nil {
			return norm, nil, err
		}
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		return norm, res, fmt.Errorf("ai_policy saved, but automatic policy re-sign failed: %w", resignErr)
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.ai_policy.update",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"enabled":      norm.Enabled,
				"verified_bot": norm.VerifiedBot,
				"verify_mode":  norm.VerifyMode,
				"search":       norm.SearchAction,
				"ai_train":     norm.AITrainAction,
				"ai_input":     norm.AIInputAction,
			},
		})
	}
	return norm, res, nil
}

// ---------------- Ed25519 .htaccess Policy Integrity ----------------

// GetPolicyStatus returns Ed25519 keyring status plus persisted per-site signing metadata.
func (s *Service) GetPolicyStatus(ctx context.Context, siteID string) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	args := map[string]any{}
	if siteID != "" {
		if err := validateSiteID(siteID); err != nil {
			return nil, err
		}
		args["site"] = siteID
	}
	res, err := s.priv.Call(ctx, "litehttpd.policy_status", args)
	if err != nil {
		return nil, err
	}
	if siteID != "" && s.store != nil {
		if rec, err := s.store.GetSitePolicyIntegrity(ctx, siteID); err == nil {
			res["site_policy"] = rec
		}
	}
	res["lkg_note"] = "Last-Known-Good (LKG) protects against mid-run tampering or syntax errors after OLS startup; cold restarts still require valid Ed25519 signatures and manifest."
	return res, nil
}

// GeneratePolicyKey generates or rotates the root-only Ed25519 policy signing key.
func (s *Service) GeneratePolicyKey(ctx context.Context, kid string, rotate bool, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	res, err := s.priv.Call(ctx, "litehttpd.policy_keygen", map[string]any{
		"kid":    kid,
		"rotate": rotate,
	})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.policy.keygen",
			Target: kid,
			Result: result,
			Extra:  map[string]any{"rotate": rotate},
		})
	}
	return res, err
}

// RevokePolicyKey removes an obsolete public key ID from /etc/litehttpd/policy-pubkeys.txt.
func (s *Service) RevokePolicyKey(ctx context.Context, kid, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	res, err := s.priv.Call(ctx, "litehttpd.policy_revoke_key", map[string]any{"kid": kid})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.policy.revoke_key",
			Target: kid,
			Result: result,
		})
	}
	return res, err
}

// SignSitePolicyRequest defines parameters for signing a site's .htaccess with a monotonic version.
type SignSitePolicyRequest struct {
	Mode             string `json:"mode"`                        // verify | enforce-root
	OnError          string `json:"on_error"`                    // last-known-good | fail-closed
	Expires          string `json:"expires"`                     // e.g. +30d, +72h
	GenerateManifest *bool  `json:"generate_manifest,omitempty"` // default true (anti-deletion / anti-rollback)
}

func normalizeSignPolicyRequest(req SignSitePolicyRequest) (mode, onErr, exp string, genManifest bool, err error) {
	mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "verify"
	}
	if mode != "verify" && mode != "enforce-root" {
		return "", "", "", false, fmt.Errorf("%w: mode must be verify or enforce-root", ErrInvalidInput)
	}
	onErr = strings.ToLower(strings.TrimSpace(req.OnError))
	if onErr == "" {
		onErr = "last-known-good"
	}
	if onErr != "last-known-good" && onErr != "fail-closed" {
		return "", "", "", false, fmt.Errorf("%w: on_error must be last-known-good or fail-closed", ErrInvalidInput)
	}
	exp = strings.TrimSpace(req.Expires)
	if exp == "" {
		exp = "+30d"
	}
	genManifest = true
	if req.GenerateManifest != nil {
		genManifest = *req.GenerateManifest
	}
	return mode, onErr, exp, genManifest, nil
}

// SignSitePolicy validates inputs, acquires the per-site lock, atomically allocates
// the next monotonic policy version, signs .htaccess with expected_sha256 CAS via
// litehttpd-policy, generates the anti-rollback manifest by default, and persists metadata.
func (s *Service) SignSitePolicy(ctx context.Context, siteID string, req SignSitePolicyRequest, actor, ip string) (store.SitePolicyIntegrity, map[string]any, error) {
	var rec store.SitePolicyIntegrity
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return rec, nil, err
	}
	if s.priv == nil {
		return rec, nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return rec, nil, err
	}
	if _, _, _, _, err := normalizeSignPolicyRequest(req); err != nil {
		return rec, nil, err
	}
	unlock := s.lockSite(siteID)
	defer unlock()
	return s.signSitePolicyLocked(ctx, siteID, req, actor, ip)
}

func (s *Service) signSitePolicyLocked(ctx context.Context, siteID string, req SignSitePolicyRequest, actor, ip string) (store.SitePolicyIntegrity, map[string]any, error) {
	var rec store.SitePolicyIntegrity
	mode, onErr, exp, genManifest, err := normalizeSignPolicyRequest(req)
	if err != nil {
		return rec, nil, err
	}

	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return rec, nil, fmt.Errorf("read existing .htaccess before policy sign: %w", err)
	}
	if !exists {
		return rec, nil, fmt.Errorf("%w: .htaccess does not exist for site %s", ErrNotFound, siteID)
	}
	expectedSHA := htaccessExpectedSHA(existing, exists)

	nextVer := int64(1)
	if s.store != nil {
		v, err := s.store.AllocateNextPolicyVersion(ctx, siteID)
		if err != nil {
			return rec, nil, fmt.Errorf("allocate monotonic policy version: %w", err)
		}
		nextVer = v
	}

	res, err := s.priv.Call(ctx, "litehttpd.policy_sign", map[string]any{
		"site":              siteID,
		"version":           nextVer,
		"expires":           exp,
		"generate_manifest": genManifest,
		"expected_sha256":   expectedSHA,
	})
	if err != nil {
		return rec, nil, wrapPrivMutationErr("litehttpd.policy_sign", err)
	}

	manifestPath, _ := res["manifest_path"].(string)
	keyID, _ := res["kid"].(string)
	htSHA256, _ := res["htaccess_sha256"].(string)
	now := time.Now().UTC().Format(time.RFC3339)
	rec = store.SitePolicyIntegrity{
		SiteID:         siteID,
		Mode:           mode,
		OnError:        onErr,
		KeyID:          keyID,
		PolicyVersion:  nextVer,
		LastSignedAt:   now,
		ExpiresAt:      exp,
		HtaccessSHA256: htSHA256,
		ManifestPath:   manifestPath,
	}
	if s.store != nil {
		if err := s.store.UpsertSitePolicyIntegrity(ctx, rec); err != nil {
			return rec, res, fmt.Errorf("persist policy integrity state: %w", err)
		}
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.policy.sign",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"version":           nextVer,
				"kid":               keyID,
				"htaccess_sha256":   htSHA256,
				"mode":              mode,
				"on_error":          onErr,
				"expires":           exp,
				"generate_manifest": genManifest,
			},
		})
	}
	return rec, res, nil
}

// autoResignIfActive automatically re-signs a site's .htaccess and refreshes its manifest
// whenever panel-managed rules change while Ed25519 signing is active for the site.
// Callers MUST already hold s.lockSite(siteID).
func (s *Service) autoResignIfActive(ctx context.Context, siteID, actor, ip string) error {
	if s.store == nil || s.priv == nil {
		return nil
	}
	prev, err := s.store.GetSitePolicyIntegrity(ctx, siteID)
	if err != nil || prev.Mode == "" || prev.Mode == "off" {
		return nil
	}
	enabled, err := s.IsAdvancedSecurityEnabled(ctx)
	if err != nil || !enabled {
		return nil
	}
	exp := prev.ExpiresAt
	if exp == "" {
		exp = "+30d"
	}
	gen := true
	_, _, err = s.signSitePolicyLocked(ctx, siteID, SignSitePolicyRequest{
		Mode:             prev.Mode,
		OnError:          prev.OnError,
		Expires:          exp,
		GenerateManifest: &gen,
	}, actor, ip)
	return err
}

// VerifySitePolicy runs offline Ed25519 verification against the site's .htaccess and manifest.
func (s *Service) VerifySitePolicy(ctx context.Context, siteID string) (map[string]any, error) {
	if err := validateSiteID(siteID); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.policy_verify", map[string]any{"site": siteID})
}

// UnlockSitePolicy performs an emergency unlock removing signature/manifest enforcement for a site.
// Available even if the feature flag is toggled off so admins can always recover from lockout.
func (s *Service) UnlockSitePolicy(ctx context.Context, siteID, confirm, actor, ip string) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return nil, err
	}
	unlock := s.lockSite(siteID)
	defer unlock()
	res, err := s.priv.Call(ctx, "litehttpd.policy_unlock", map[string]any{
		"site":    siteID,
		"confirm": confirm,
	})
	if err != nil {
		return nil, err
	}
	if s.store != nil {
		prev, _ := s.store.GetSitePolicyIntegrity(ctx, siteID)
		prev.SiteID = siteID
		prev.Mode = "off"
		prev.ManifestPath = ""
		_ = s.store.UpsertSitePolicyIntegrity(ctx, prev)
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.policy.emergency_unlock",
			Target: siteID,
			Result: "success",
		})
	}
	return res, nil
}

// ---------------- litehttpd-firewalld & Restricted Read-Only SHM Metrics ----------------

// GetFirewalldStatus returns active bans and backend status via llstack-priv (never touching UDS directly from panel).
func (s *Service) GetFirewalldStatus(ctx context.Context, source string) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	args := map[string]any{}
	if source != "" {
		args["source"] = source
	}
	return s.priv.Call(ctx, "litehttpd.firewalld_status", args)
}

// GetFirewalldMetrics reads aggregate OLS SHM & firewalld counters strictly via llstack-priv
// (panel user is NEVER added to OLS worker group and never accesses /run/litehttpd/metrics.shm directly).
func (s *Service) GetFirewalldMetrics(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.firewalld_metrics", map[string]any{})
}

// BanFirewalldTarget blocks an IP or canonical CIDR via litehttpd-firewalld.
func (s *Service) BanFirewalldTarget(ctx context.Context, target string, ttl int64, source, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "manual"
	}
	if !validFirewalldSources[source] {
		return nil, fmt.Errorf("%w: invalid firewalld source %q (valid: manual, bot-challenge, brute-force, rate-limit, ai-policy, waf, worker)", ErrInvalidInput, source)
	}
	res, err := s.priv.Call(ctx, "litehttpd.firewalld_ban", map[string]any{
		"target": target,
		"ttl":    ttl,
		"source": source,
	})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.firewalld.ban",
			Target: target,
			Result: result,
			Extra:  map[string]any{"ttl": ttl, "source": source},
		})
	}
	return res, err
}

// GetFirewalldWhitelist returns dynamic allowlist entries via litehttpd-firewalld.
func (s *Service) GetFirewalldWhitelist(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.firewalld_whitelist", map[string]any{})
}

// AllowFirewalldTarget adds an IP or canonical CIDR to the dynamic firewalld whitelist.
func (s *Service) AllowFirewalldTarget(ctx context.Context, target, note string, force bool, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if hasControlRune(target) || len(target) > 64 {
		return nil, fmt.Errorf("%w: invalid firewalld whitelist target", ErrInvalidInput)
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("%w: firewalld whitelist target is required", ErrInvalidInput)
	}
	if hasControlRune(note) || len(note) > 128 {
		return nil, fmt.Errorf("%w: whitelist note must be <= 128 bytes with no control characters", ErrInvalidInput)
	}
	if strings.ContainsRune(note, ',') {
		return nil, fmt.Errorf("%w: whitelist note must not contain ','", ErrInvalidInput)
	}
	note = strings.TrimSpace(note)
	args := map[string]any{
		"target": target,
	}
	if note != "" {
		args["note"] = note
	}
	if force {
		args["force"] = true
	}
	res, err := s.priv.Call(ctx, "litehttpd.firewalld_allow", args)
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.firewalld.allow",
			Target: target,
			Result: result,
			Extra:  map[string]any{"note": note, "force": force},
		})
	}
	return res, err
}

// UnallowFirewalldTarget removes an IP or canonical CIDR from the dynamic firewalld whitelist.
func (s *Service) UnallowFirewalldTarget(ctx context.Context, target, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if hasControlRune(target) || len(target) > 64 {
		return nil, fmt.Errorf("%w: invalid firewalld whitelist target", ErrInvalidInput)
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("%w: firewalld whitelist target is required", ErrInvalidInput)
	}
	res, err := s.priv.Call(ctx, "litehttpd.firewalld_unallow", map[string]any{"target": target})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.firewalld.unallow",
			Target: target,
			Result: result,
		})
	}
	return res, err
}

// UnbanFirewalldTarget removes a ban for an IP or CIDR via litehttpd-firewalld.
func (s *Service) UnbanFirewalldTarget(ctx context.Context, target, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	res, err := s.priv.Call(ctx, "litehttpd.firewalld_unban", map[string]any{"target": target})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.firewalld.unban",
			Target: target,
			Result: result,
		})
	}
	return res, err
}

// FlushFirewalld flushes bans by source or all bans (with explicit FLUSH-ALL-BANS confirmation).
func (s *Service) FlushFirewalld(ctx context.Context, source string, all bool, confirm, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	source = strings.TrimSpace(source)
	confirm = strings.TrimSpace(confirm)
	if all {
		if confirm != "FLUSH-ALL-BANS" {
			return nil, fmt.Errorf("%w: flushing all bans requires confirm=\"FLUSH-ALL-BANS\"", ErrInvalidInput)
		}
		if source != "" {
			return nil, fmt.Errorf("%w: specify either all=true or source, not both", ErrInvalidInput)
		}
	} else {
		if !validFirewalldSources[source] {
			return nil, fmt.Errorf("%w: source is required when all=false (valid: manual, bot-challenge, brute-force, rate-limit, ai-policy, waf, worker)", ErrInvalidInput)
		}
	}
	args := map[string]any{"all": all}
	if source != "" {
		args["source"] = source
	}
	if confirm != "" {
		args["confirm"] = confirm
	}
	res, err := s.priv.Call(ctx, "litehttpd.firewalld_flush", args)
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.firewalld.flush",
			Target: source,
			Result: result,
			Extra:  map[string]any{"all": all},
		})
	}
	return res, err
}
