package priv

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultGlobalConfLockPath = "/run/llstack/ols-global-conf.lock"
	maxGlobalModParamLen      = 1024
	maxGlobalConfBytes        = 4 << 20 // 4 MiB safety limit for httpd_config.conf
)

// GlobalModConfig captures all 25 keys supported by OLS native module
// `litehttpd_htaccess` (mirroring ols-extra/src/htaccess_mod_config.c).
type GlobalModConfig struct {
	Enabled                   string            `json:"enabled,omitempty"`
	StatCacheTTLMS            string            `json:"stat_cache_ttl_ms,omitempty"`
	BotChallenge              string            `json:"bot_challenge,omitempty"`
	BotChallengeMode          string            `json:"bot_challenge_mode,omitempty"`
	BotChallengeProvider      string            `json:"bot_challenge_provider,omitempty"`
	BotChallengeDifficulty    string            `json:"bot_challenge_difficulty,omitempty"`
	BotChallengeTTL           string            `json:"bot_challenge_ttl,omitempty"`
	BotChallengeAction        string            `json:"bot_challenge_action,omitempty"`
	BotChallengeEscalate      string            `json:"bot_challenge_escalate,omitempty"`
	BotChallengePreset        string            `json:"bot_challenge_preset,omitempty"`
	ALTCHA                    string            `json:"altcha,omitempty"`
	ALTCHAMaxNumber           string            `json:"altcha_max_number,omitempty"`
	ALTCHAInvisible           string            `json:"altcha_invisible,omitempty"`
	RateLimit                 string            `json:"rate_limit,omitempty"`
	BruteForceProtection      string            `json:"brute_force_protection,omitempty"`
	BruteForceAllowedAttempts string            `json:"brute_force_allowed_attempts,omitempty"`
	BruteForceWindow          string            `json:"brute_force_window,omitempty"`
	BruteForceAction          string            `json:"brute_force_action,omitempty"`
	AIPolicy                  string            `json:"ai_policy,omitempty"`
	AIPolicySignal            string            `json:"ai_policy_signal,omitempty"`
	AIPolicyVerify            string            `json:"ai_policy_verify,omitempty"`
	VerifiedBot               string            `json:"verified_bot,omitempty"`
	VerifiedBotSigPolicy      string            `json:"verified_bot_sig_policy,omitempty"`
	PolicySignMode            string            `json:"policy_sign_mode,omitempty"`
	ClearKeys                 []string          `json:"clear_keys,omitempty"`
	ExtraParams               map[string]string `json:"extra_params,omitempty"`
}

// knownGlobalModKeysLower enumerates all 25 exact keys from lht_mod_config_keys[]
// in ols-extra/src/htaccess_mod_config.c (lowercase for case-insensitive lookup).
var knownGlobalModKeysLower = map[string]bool{
	"altcha":                     true,
	"aipolicy":                   true,
	"ratelimit":                  true,
	"verifiedbot":                true,
	"botchallenge":               true,
	"aipolicysignal":             true,
	"aipolicyverify":             true,
	"policysignmode":             true,
	"altchamaxnumber":            true,
	"altchainvisible":            true,
	"botchallengettl":            true,
	"botchallengemode":           true,
	"bruteforcewindow":           true,
	"bruteforceaction":           true,
	"botchallengeaction":         true,
	"botchallengepreset":         true,
	"botchallengeprovider":       true,
	"botchallengeescalate":       true,
	"htaccessstatcachettl":       true,
	"bruteforceprotection":       true,
	"verifiedbotsigpolicy":       true,
	"botchallengedifficulty":     true,
	"litehttpd_policy_signing":   true,
	"bruteforceallowedattempts":  true,
	"htaccess_stat_cache_ttl_ms": true,
}

func rejectGlobalConfUnsafeToken(label, s string) error {
	if len(s) > maxGlobalModParamLen {
		return fmt.Errorf("%s exceeds %d bytes", label, maxGlobalModParamLen)
	}
	if hasControlChar(s) {
		return fmt.Errorf("%s must not contain control characters", label)
	}
	if strings.Contains(s, "<<<") {
		return fmt.Errorf("%s must not contain heredoc delimiter '<<<'", label)
	}
	if strings.EqualFold(strings.TrimSpace(s), "END_param") || containsENDParamLine(s) {
		return fmt.Errorf("%s must not contain heredoc terminator 'END_param'", label)
	}
	return nil
}

func containsENDParamLine(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(strings.TrimSuffix(line, "\r")) == "END_param" {
			return true
		}
	}
	return false
}

func validateIntRange(label, raw string, minV, maxV int64) error {
	if raw == "" {
		return nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return fmt.Errorf("invalid %s value %q", label, raw)
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < minV || v > maxV {
		return fmt.Errorf("invalid %s value %q (expected %d..%d)", label, raw, minV, maxV)
	}
	return nil
}

func validateEnum(label, raw string, allowed ...string) error {
	if raw == "" {
		return nil
	}
	for _, a := range allowed {
		if strings.EqualFold(raw, a) {
			return nil
		}
	}
	return fmt.Errorf("invalid %s value %q (expected %s)", label, raw, strings.Join(allowed, "|"))
}

func validatePolicySignModeVal(raw string) error {
	if raw == "" {
		return nil
	}
	switch strings.ToLower(raw) {
	case "off", "0", "verify", "on", "1", "warn", "enforce", "enforce-root":
		return nil
	default:
		return fmt.Errorf("invalid PolicySignMode value %q (expected off|verify|warn|enforce|enforce-root)", raw)
	}
}

func validateRateLimitVal(raw string) error {
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return errors.New("invalid RateLimit value")
	}
	var countTok, winTok string
	var idx int
	if slash := strings.IndexByte(fields[0], '/'); slash >= 0 {
		countTok = fields[0][:slash]
		winTok = fields[0][slash+1:]
		idx = 1
	} else {
		if len(fields) < 2 {
			return fmt.Errorf("invalid RateLimit value %q (expected N/W[s|m|h])", raw)
		}
		countTok = fields[0]
		winTok = fields[1]
		idx = 2
	}
	if err := validateIntRange("RateLimit count", countTok, 1, 1000000); err != nil {
		return err
	}
	if winTok == "" {
		return fmt.Errorf("invalid RateLimit window in %q", raw)
	}
	mult := int64(1)
	digits := winTok
	last := winTok[len(winTok)-1]
	switch last {
	case 's', 'S':
		mult = 1
		digits = winTok[:len(winTok)-1]
	case 'm', 'M':
		mult = 60
		digits = winTok[:len(winTok)-1]
	case 'h', 'H':
		mult = 3600
		digits = winTok[:len(winTok)-1]
	}
	if digits == "" {
		return fmt.Errorf("invalid RateLimit window %q", winTok)
	}
	if err := validateIntRange("RateLimit window", digits, 1, 86400/mult); err != nil {
		return err
	}
	for ; idx < len(fields); idx++ {
		opt := fields[idx]
		switch {
		case strings.HasPrefix(opt, "burst="):
			if err := validateIntRange("RateLimit burst", strings.TrimPrefix(opt, "burst="), 1, 1000000); err != nil {
				return err
			}
		case strings.HasPrefix(opt, "action="):
			if err := validateEnum("RateLimit action", strings.TrimPrefix(opt, "action="), "deny", "throttle", "log", "challenge", "ban"); err != nil {
				return err
			}
		default:
			return fmt.Errorf("invalid RateLimit option %q", opt)
		}
	}
	return nil
}

func validateAIPolicyVal(raw string) error {
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return errors.New("invalid AIPolicy value")
	}
	if len(fields) == 1 && strings.EqualFold(fields[0], "off") {
		return nil
	}
	seen := make(map[string]bool, 3)
	for _, tok := range fields {
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 || eq == len(tok)-1 {
			return fmt.Errorf("invalid AIPolicy token %q", tok)
		}
		k := strings.ToLower(tok[:eq])
		v := strings.ToLower(tok[eq+1:])
		if k != "search" && k != "ai-train" && k != "ai-input" {
			return fmt.Errorf("invalid AIPolicy key %q (expected search|ai-train|ai-input)", k)
		}
		if seen[k] {
			return fmt.Errorf("duplicate AIPolicy key %q", k)
		}
		seen[k] = true
		if err := validateEnum("AIPolicy action", v, "allow", "deny", "payment", "challenge"); err != nil {
			return err
		}
	}
	return nil
}

// ValidateGlobalModConfig strictly validates all 25 keys of `module litehttpd_htaccess`
// and rejects control characters, single-line heredoc markers ("<<<"), and "END_param".
func ValidateGlobalModConfig(cfg GlobalModConfig) error {
	if cfg.Enabled != "" && cfg.Enabled != "0" && cfg.Enabled != "1" {
		return fmt.Errorf("invalid enabled value %q (expected 0|1)", cfg.Enabled)
	}
	stringFields := []struct{ k, v string }{
		{"HTAccessStatCacheTTL", cfg.StatCacheTTLMS},
		{"BotChallenge", cfg.BotChallenge},
		{"BotChallengeMode", cfg.BotChallengeMode},
		{"BotChallengeProvider", cfg.BotChallengeProvider},
		{"BotChallengeDifficulty", cfg.BotChallengeDifficulty},
		{"BotChallengeTTL", cfg.BotChallengeTTL},
		{"BotChallengeAction", cfg.BotChallengeAction},
		{"BotChallengeEscalate", cfg.BotChallengeEscalate},
		{"BotChallengePreset", cfg.BotChallengePreset},
		{"ALTCHA", cfg.ALTCHA},
		{"ALTCHAMaxNumber", cfg.ALTCHAMaxNumber},
		{"ALTCHAInvisible", cfg.ALTCHAInvisible},
		{"RateLimit", cfg.RateLimit},
		{"BruteForceProtection", cfg.BruteForceProtection},
		{"BruteForceAllowedAttempts", cfg.BruteForceAllowedAttempts},
		{"BruteForceWindow", cfg.BruteForceWindow},
		{"BruteForceAction", cfg.BruteForceAction},
		{"AIPolicy", cfg.AIPolicy},
		{"AIPolicySignal", cfg.AIPolicySignal},
		{"AIPolicyVerify", cfg.AIPolicyVerify},
		{"VerifiedBot", cfg.VerifiedBot},
		{"VerifiedBotSigPolicy", cfg.VerifiedBotSigPolicy},
		{"PolicySignMode", cfg.PolicySignMode},
	}
	for _, f := range stringFields {
		if f.v == "" {
			continue
		}
		if err := rejectGlobalConfUnsafeToken(f.k, f.v); err != nil {
			return err
		}
	}
	checks := []error{
		validateIntRange("HTAccessStatCacheTTL", cfg.StatCacheTTLMS, 0, 5000),
		validateEnum("BotChallenge", cfg.BotChallenge, "on", "off", "on-demand", "always"),
		validateEnum("BotChallengeMode", cfg.BotChallengeMode, "always", "on-demand"),
		validateEnum("BotChallengeProvider", cfg.BotChallengeProvider, "builtin", "altcha"),
		validateIntRange("BotChallengeDifficulty", cfg.BotChallengeDifficulty, 8, 24),
		validateIntRange("BotChallengeTTL", cfg.BotChallengeTTL, 0, 2592000),
		validateEnum("BotChallengeAction", cfg.BotChallengeAction, "challenge", "deny"),
		validateEnum("BotChallengeEscalate", cfg.BotChallengeEscalate, "none", "firewall"),
		validateEnum("BotChallengePreset", cfg.BotChallengePreset, "wp-login", "ai-bots", "wp-dynamic"),
		validateEnum("ALTCHA", cfg.ALTCHA, "on", "off", "altcha", "builtin"),
		validateIntRange("ALTCHAMaxNumber", cfg.ALTCHAMaxNumber, 1000, 10000000),
		validateEnum("ALTCHAInvisible", cfg.ALTCHAInvisible, "on", "off"),
		validateRateLimitVal(cfg.RateLimit),
		validateEnum("BruteForceProtection", cfg.BruteForceProtection, "on", "off"),
		validateIntRange("BruteForceAllowedAttempts", cfg.BruteForceAllowedAttempts, 1, math.MaxInt32),
		validateIntRange("BruteForceWindow", cfg.BruteForceWindow, 1, math.MaxInt32),
		validateEnum("BruteForceAction", cfg.BruteForceAction, "block", "throttle", "log", "challenge", "challenge-drop"),
		validateAIPolicyVal(cfg.AIPolicy),
		validateEnum("AIPolicySignal", cfg.AIPolicySignal, "on", "off"),
		validateEnum("AIPolicyVerify", cfg.AIPolicyVerify, "off", "spoof-deny", "spoof-challenge", "require-verified"),
		validateEnum("VerifiedBot", cfg.VerifiedBot, "on", "off"),
		validateEnum("VerifiedBotSigPolicy", cfg.VerifiedBotSigPolicy, "strict", "compat"),
		validatePolicySignModeVal(cfg.PolicySignMode),
	}
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	for _, ck := range cfg.ClearKeys {
		k := strings.TrimSpace(ck)
		if k == "" {
			continue
		}
		if err := rejectGlobalConfUnsafeToken("clear_keys", k); err != nil {
			return err
		}
		if strings.ContainsAny(k, " \t") {
			return fmt.Errorf("clear_keys entry %q must not contain whitespace", k)
		}
	}
	for k, v := range cfg.ExtraParams {
		if err := rejectGlobalConfUnsafeToken("extra_params key", k); err != nil {
			return err
		}
		if k == "" || strings.ContainsAny(k, " \t") {
			return fmt.Errorf("invalid extra_params key %q", k)
		}
		if knownGlobalModKeysLower[strings.ToLower(k)] {
			return fmt.Errorf("extra_params key %q is a managed module key; use its typed field", k)
		}
		if err := rejectGlobalConfUnsafeToken("extra_params["+k+"]", v); err != nil {
			return err
		}
	}
	return nil
}

type confParamEntry struct {
	key string
	val string
}

type modBlockSpan struct {
	found      bool
	startLine  int
	endLine    int // inclusive line index of closing "}"
	openIndent string
	openHeader string
	closeLine  string
}

func splitConfLinesKeepEOL(raw string) (lines []string, eols []string) {
	if raw == "" {
		return nil, nil
	}
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' {
			if i > start && raw[i-1] == '\r' {
				lines = append(lines, raw[start:i-1])
				eols = append(eols, "\r\n")
			} else {
				lines = append(lines, raw[start:i])
				eols = append(eols, "\n")
			}
			start = i + 1
		}
	}
	if start < len(raw) {
		lines = append(lines, raw[start:])
		eols = append(eols, "")
	}
	return lines, eols
}

func parseHeredocStart(val string) (marker string, singleLineErr bool, ok bool) {
	idx := strings.Index(val, "<<<")
	if idx < 0 {
		return "", false, false
	}
	// If "<<<" is not at the start of the param value or contains trailing payload
	// after the marker on the same line, treat it as an unsafe/malformed single-line heredoc.
	if idx != 0 {
		return "", true, false
	}
	m := strings.TrimSpace(val[3:])
	if m == "" || strings.ContainsAny(m, " \t") {
		return "", true, false
	}
	return m, false, true
}

func splitConfKV(s string) (k, v string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

func findLitehttpdModuleBlock(lines []string) (modBlockSpan, error) {
	depth := 0
	inHeredoc := ""
	var span modBlockSpan

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if inHeredoc != "" {
			if trimmed == inHeredoc {
				inHeredoc = ""
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Strip inline comments before detecting heredoc open so comments containing "<<<"
		// cannot swallow subsequent directives or module blocks.
		noComment := strings.TrimSpace(stripInlineComment(line))
		if idx := strings.Index(noComment, "<<<"); idx >= 0 {
			m := strings.TrimSpace(noComment[idx+3:])
			if m != "" && !strings.ContainsAny(m, " \t{}") {
				inHeredoc = m
				continue
			}
		}

		if depth == 0 && !span.found {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "module") && (fields[1] == "litehttpd_htaccess" || fields[1] == "litehttpd_htaccess{") {
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, fields[0]))
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "litehttpd_htaccess"))
				if rest == "{" || strings.HasSuffix(trimmed, "{") && strings.TrimSpace(strings.TrimSuffix(rest, "{")) == "" {
					span.found = true
					span.startLine = i
					span.openIndent = line[:len(line)-len(strings.TrimLeft(line, " \t"))]
					span.openHeader = line
					depth = 1
					continue
				}
			}
		}

		for j := 0; j < len(line); j++ {
			ch := line[j]
			if ch == '#' && (j == 0 || line[j-1] == ' ' || line[j-1] == '\t') {
				break
			}
			if ch == '{' {
				depth++
			} else if ch == '}' {
				depth--
				if depth < 0 {
					return modBlockSpan{}, fmt.Errorf("unbalanced '}' at line %d", i+1)
				}
				if span.found && span.endLine == 0 && depth == 0 {
					span.endLine = i
					span.closeLine = line
					return span, nil
				}
			}
		}
	}
	if inHeredoc != "" {
		return modBlockSpan{}, fmt.Errorf("unterminated heredoc %s", inHeredoc)
	}
	if span.found && span.endLine == 0 {
		return modBlockSpan{}, errors.New("unterminated module litehttpd_htaccess block")
	}
	return span, nil
}

func assignGlobalModParam(cfg *GlobalModConfig, k, v string) {
	switch strings.ToLower(k) {
	case "htaccessstatcachettl", "htaccess_stat_cache_ttl_ms":
		cfg.StatCacheTTLMS = v
	case "botchallenge":
		cfg.BotChallenge = v
	case "botchallengemode":
		cfg.BotChallengeMode = v
	case "botchallengeprovider":
		cfg.BotChallengeProvider = v
	case "botchallengedifficulty":
		cfg.BotChallengeDifficulty = v
	case "botchallengettl":
		cfg.BotChallengeTTL = v
	case "botchallengeaction":
		cfg.BotChallengeAction = v
	case "botchallengeescalate":
		cfg.BotChallengeEscalate = v
	case "botchallengepreset":
		cfg.BotChallengePreset = v
	case "altcha":
		cfg.ALTCHA = v
	case "altchamaxnumber":
		cfg.ALTCHAMaxNumber = v
	case "altchainvisible":
		cfg.ALTCHAInvisible = v
	case "ratelimit":
		cfg.RateLimit = v
	case "bruteforceprotection":
		cfg.BruteForceProtection = v
	case "bruteforceallowedattempts":
		cfg.BruteForceAllowedAttempts = v
	case "bruteforcewindow":
		cfg.BruteForceWindow = v
	case "bruteforceaction":
		cfg.BruteForceAction = v
	case "aipolicy":
		cfg.AIPolicy = v
	case "aipolicysignal":
		cfg.AIPolicySignal = v
	case "aipolicyverify":
		cfg.AIPolicyVerify = v
	case "verifiedbot":
		cfg.VerifiedBot = v
	case "verifiedbotsigpolicy":
		cfg.VerifiedBotSigPolicy = v
	case "policysignmode", "litehttpd_policy_signing":
		cfg.PolicySignMode = v
	default:
		if cfg.ExtraParams == nil {
			cfg.ExtraParams = map[string]string{}
		}
		cfg.ExtraParams[k] = v
	}
}

func parseModuleBlockContents(bodyLines []string) (enabled string, params []confParamEntry, preserved []string, err error) {
	for i := 0; i < len(bodyLines); i++ {
		rawLine := bodyLines[i]
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			preserved = append(preserved, rawLine)
			continue
		}
		k, v := splitConfKV(trimmed)
		if strings.EqualFold(k, "ls_enabled") {
			enabled = v
			preserved = append(preserved, rawLine)
			continue
		}
		if !strings.EqualFold(k, "param") {
			preserved = append(preserved, rawLine)
			continue
		}
		marker, singleErr, isHeredoc := parseHeredocStart(v)
		if singleErr {
			return "", nil, nil, fmt.Errorf("malformed single-line heredoc in module param: %q", trimmed)
		}
		if isHeredoc {
			closed := false
			for i++; i < len(bodyLines); i++ {
				innerTrim := strings.TrimSpace(bodyLines[i])
				if innerTrim == marker {
					closed = true
					break
				}
				if innerTrim == "" || strings.HasPrefix(innerTrim, "#") {
					continue
				}
				pk, pv := splitConfKV(innerTrim)
				if strings.Contains(pk, "<<<") || strings.Contains(pv, "<<<") {
					return "", nil, nil, fmt.Errorf("malformed nested '<<<' inside heredoc param: %q", innerTrim)
				}
				if pk != "" {
					params = append(params, confParamEntry{key: pk, val: pv})
				}
			}
			if !closed {
				return "", nil, nil, fmt.Errorf("unterminated param heredoc %s", marker)
			}
			continue
		}
		if strings.Contains(v, "<<<") {
			return "", nil, nil, fmt.Errorf("malformed single-line heredoc in module param: %q", trimmed)
		}
		pk, pv := splitConfKV(v)
		if pk != "" {
			params = append(params, confParamEntry{key: pk, val: pv})
		}
	}
	return enabled, params, preserved, nil
}

// ParseGlobalModConfig extracts `module litehttpd_htaccess` settings from httpd_config.conf.
func ParseGlobalModConfig(raw string) GlobalModConfig {
	cfg := GlobalModConfig{Enabled: "0", ExtraParams: map[string]string{}}
	lines, _ := splitConfLinesKeepEOL(raw)
	span, err := findLitehttpdModuleBlock(lines)
	if err != nil || !span.found {
		return cfg
	}
	enabled, params, _, perr := parseModuleBlockContents(lines[span.startLine+1 : span.endLine])
	if perr != nil {
		return cfg
	}
	if enabled != "" {
		cfg.Enabled = enabled
	}
	for _, p := range params {
		assignGlobalModParam(&cfg, p.key, p.val)
	}
	return cfg
}

// UpdateGlobalModConfig updates or creates `module litehttpd_htaccess` in raw
// httpd_config.conf while preserving all other blocks, comments, indentation,
// and unknown directives/params. All module params are emitted in canonical
// multiline `param <<<END_param ... END_param` format.
func UpdateGlobalModConfig(raw string, cfg GlobalModConfig) (string, error) {
	if err := ValidateGlobalModConfig(cfg); err != nil {
		return "", err
	}
	lines, eols := splitConfLinesKeepEOL(raw)
	span, err := findLitehttpdModuleBlock(lines)
	if err != nil {
		return "", err
	}

	var existingEnabled string
	var existingParams []confParamEntry
	var preserved []string
	indent := "  "
	openHeader := "module litehttpd_htaccess {"
	closeLine := "}"

	if span.found {
		existingEnabled, existingParams, preserved, err = parseModuleBlockContents(lines[span.startLine+1 : span.endLine])
		if err != nil {
			return "", err
		}
		openHeader = span.openHeader
		closeLine = span.closeLine
		indent = span.openIndent + "  "
	} else if existingEnabled == "" {
		existingEnabled = "0"
	}

	cleared := make(map[string]bool, len(cfg.ClearKeys))
	for _, ck := range cfg.ClearKeys {
		if k := strings.TrimSpace(ck); k != "" {
			cleared[strings.ToLower(k)] = true
		}
	}

	// Build ordered merged params, dropping cleared keys.
	merged := make([]confParamEntry, 0, len(existingParams)+24)
	hasKey := make(map[string]int)
	for _, p := range existingParams {
		lk := strings.ToLower(p.key)
		if cleared[lk] {
			continue
		}
		if idx, exists := hasKey[lk]; exists {
			merged[idx].val = p.val
			continue
		}
		hasKey[lk] = len(merged)
		merged = append(merged, p)
	}

	setParam := func(k, v string) {
		lk := strings.ToLower(k)
		if v == "" || cleared[lk] {
			return
		}
		if idx, exists := hasKey[lk]; exists {
			merged[idx].val = v
			return
		}
		hasKey[lk] = len(merged)
		merged = append(merged, confParamEntry{key: k, val: v})
	}

	// Alias-aware updates for StatCacheTTLMS & PolicySignMode.
	if cfg.StatCacheTTLMS != "" && !cleared["htaccessstatcachettl"] && !cleared["htaccess_stat_cache_ttl_ms"] {
		_, hasCanon := hasKey["htaccessstatcachettl"]
		_, hasEnv := hasKey["htaccess_stat_cache_ttl_ms"]
		if hasEnv && !hasCanon {
			setParam("HTACCESS_STAT_CACHE_TTL_MS", cfg.StatCacheTTLMS)
		} else {
			setParam("HTAccessStatCacheTTL", cfg.StatCacheTTLMS)
			if hasEnv {
				setParam("HTACCESS_STAT_CACHE_TTL_MS", cfg.StatCacheTTLMS)
			}
		}
	}
	if cfg.PolicySignMode != "" && !cleared["policysignmode"] && !cleared["litehttpd_policy_signing"] {
		_, hasCanon := hasKey["policysignmode"]
		_, hasEnv := hasKey["litehttpd_policy_signing"]
		if hasEnv && !hasCanon {
			setParam("LITEHTTPD_POLICY_SIGNING", cfg.PolicySignMode)
		} else {
			setParam("PolicySignMode", cfg.PolicySignMode)
			if hasEnv {
				setParam("LITEHTTPD_POLICY_SIGNING", cfg.PolicySignMode)
			}
		}
	}

	updates := []confParamEntry{
		{"BotChallenge", cfg.BotChallenge},
		{"BotChallengeMode", cfg.BotChallengeMode},
		{"BotChallengeProvider", cfg.BotChallengeProvider},
		{"BotChallengeDifficulty", cfg.BotChallengeDifficulty},
		{"BotChallengeTTL", cfg.BotChallengeTTL},
		{"BotChallengeAction", cfg.BotChallengeAction},
		{"BotChallengeEscalate", cfg.BotChallengeEscalate},
		{"BotChallengePreset", cfg.BotChallengePreset},
		{"ALTCHA", cfg.ALTCHA},
		{"ALTCHAMaxNumber", cfg.ALTCHAMaxNumber},
		{"ALTCHAInvisible", cfg.ALTCHAInvisible},
		{"RateLimit", cfg.RateLimit},
		{"BruteForceProtection", cfg.BruteForceProtection},
		{"BruteForceAllowedAttempts", cfg.BruteForceAllowedAttempts},
		{"BruteForceWindow", cfg.BruteForceWindow},
		{"BruteForceAction", cfg.BruteForceAction},
		{"AIPolicy", cfg.AIPolicy},
		{"AIPolicySignal", cfg.AIPolicySignal},
		{"AIPolicyVerify", cfg.AIPolicyVerify},
		{"VerifiedBot", cfg.VerifiedBot},
		{"VerifiedBotSigPolicy", cfg.VerifiedBotSigPolicy},
	}
	for _, u := range updates {
		setParam(u.key, u.val)
	}
	if len(cfg.ExtraParams) > 0 {
		ek := make([]string, 0, len(cfg.ExtraParams))
		for k := range cfg.ExtraParams {
			ek = append(ek, k)
		}
		sort.Strings(ek)
		for _, k := range ek {
			setParam(k, cfg.ExtraParams[k])
		}
	}

	targetEnabled := cfg.Enabled
	if targetEnabled == "" {
		targetEnabled = existingEnabled
	}

	// Render updated module body.
	var body []string
	enabledWritten := false
	for _, line := range preserved {
		trimmed := strings.TrimSpace(line)
		k, _ := splitConfKV(trimmed)
		if strings.EqualFold(k, "ls_enabled") {
			if targetEnabled != "" {
				lead := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
				body = append(body, lead+"ls_enabled              "+targetEnabled)
				enabledWritten = true
				continue
			}
		}
		body = append(body, line)
	}
	if !enabledWritten && targetEnabled != "" {
		body = append([]string{indent + "ls_enabled              " + targetEnabled}, body...)
	}
	if len(merged) > 0 {
		for _, p := range merged {
			if err := rejectGlobalConfUnsafeToken("param key", p.key); err != nil {
				return "", err
			}
			if p.key == "" || strings.ContainsAny(p.key, " \t") || strings.EqualFold(strings.TrimSpace(p.key), "END_param") {
				return "", fmt.Errorf("invalid module param key %q", p.key)
			}
			if err := rejectGlobalConfUnsafeToken("param["+p.key+"]", p.val); err != nil {
				return "", err
			}
		}
		body = append(body, indent+"param <<<END_param")
		for _, p := range merged {
			body = append(body, indent+p.key+" "+p.val)
		}
		body = append(body, indent+"END_param")
	}

	if span.found {
		var out strings.Builder
		for i := 0; i < span.startLine; i++ {
			out.WriteString(lines[i])
			out.WriteString(eols[i])
		}
		eol := "\n"
		if eols[span.startLine] != "" {
			eol = eols[span.startLine]
		}
		out.WriteString(openHeader)
		out.WriteString(eol)
		for _, bl := range body {
			out.WriteString(bl)
			out.WriteString(eol)
		}
		out.WriteString(closeLine)
		out.WriteString(eols[span.endLine])
		for i := span.endLine + 1; i < len(lines); i++ {
			out.WriteString(lines[i])
			out.WriteString(eols[i])
		}
		return out.String(), nil
	}

	var out strings.Builder
	out.WriteString(raw)
	if len(raw) > 0 && !strings.HasSuffix(raw, "\n") {
		out.WriteByte('\n')
	}
	if len(raw) > 0 && !strings.HasSuffix(raw, "\n\n") {
		out.WriteByte('\n')
	}
	out.WriteString(openHeader)
	out.WriteByte('\n')
	for _, bl := range body {
		out.WriteString(bl)
		out.WriteByte('\n')
	}
	out.WriteString(closeLine)
	out.WriteByte('\n')
	return out.String(), nil
}
