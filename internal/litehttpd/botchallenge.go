// Package litehttpd integrates LLStack Panel v2 with LiteHTTPD's native
// .htaccess engine (litehttpd-audit, litehttpd-explain, 5D BotChallenge & ALTCHA v1).
package litehttpd

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	blockStart       = "# BEGIN LLStack BotChallenge"
	blockEnd         = "# END LLStack BotChallenge"
	htaccessMaxBytes = 256 << 10
)

var (
	// ErrInvalidInput indicates client-supplied LiteHTTPD parameters failed validation.
	ErrInvalidInput = errors.New("invalid litehttpd input")
	// ErrAuditRejected indicates litehttpd-audit --strict rejected the proposed .htaccess.
	ErrAuditRejected = errors.New("litehttpd-audit rejected .htaccess")
	// ErrConflict indicates a concurrent modification conflict (CAS mismatch).
	ErrConflict = errors.New("litehttpd: concurrent modification conflict")
	// ErrNotFound indicates a requested LiteHTTPD resource does not exist.
	ErrNotFound = errors.New("litehttpd: resource not found")
)

// BotChallengeConfig models LiteHTTPD's 5-dimensional BotChallenge & ALTCHA v1 directives.
type BotChallengeConfig struct {
	Enabled     bool   `json:"enabled"`
	Mode        string `json:"mode"`         // always | on-demand
	Provider    string `json:"provider"`     // builtin | altcha
	Difficulty  int    `json:"difficulty"`   // 8..24 bits (default 16)
	TTL         int    `json:"ttl"`          // >= 60 seconds (default 3600)
	Preset      string `json:"preset"`       // "" | wp-login | ai-bots | wp-dynamic
	FailLimit   int    `json:"fail_limit"`   // 0 = off, else HTTP 401/403/404 burst threshold
	FailWindow  int    `json:"fail_window"`  // 10..3600 seconds (default 300)
	ConnLimit   int    `json:"conn_limit"`   // 0 = off, docroot inflight limit
	MaxTries    int    `json:"max_tries"`    // 1..50 (default 5)
	BlockTTL    int    `json:"block_ttl"`    // 10..86400 seconds (default 600)
	Action      string `json:"action"`       // challenge | deny
	Escalate    string `json:"escalate"`     // none | firewall
	DebugHeader bool   `json:"debug_header"` // emits X-LiteHTTPD-Challenge
	ExemptUA    string `json:"exempt_ua"`    // optional regex exempting User-Agents
}

// DefaultBotChallenge returns safe defaults (disabled until explicitly enabled).
func DefaultBotChallenge() BotChallengeConfig {
	return BotChallengeConfig{
		Enabled:    false,
		Mode:       "on-demand",
		Provider:   "altcha",
		Difficulty: 16,
		TTL:        3600,
		FailWindow: 300,
		MaxTries:   5,
		BlockTTL:   600,
		Action:     "challenge",
		Escalate:   "none",
	}
}

// NormalizeAndValidate fills safe defaults and strictly validates all fields
// to prevent .htaccess directive injection.
func (c BotChallengeConfig) NormalizeAndValidate() (BotChallengeConfig, error) {
	if c.Mode == "" {
		c.Mode = "on-demand"
	}
	if c.Mode != "always" && c.Mode != "on-demand" {
		return c, fmt.Errorf("invalid bot_challenge mode %q (want always|on-demand)", c.Mode)
	}
	if c.Provider == "" {
		c.Provider = "altcha"
	}
	if c.Provider != "builtin" && c.Provider != "altcha" {
		return c, fmt.Errorf("invalid bot_challenge provider %q (want builtin|altcha)", c.Provider)
	}
	if c.Difficulty == 0 {
		c.Difficulty = 16
	}
	if c.Difficulty < 8 || c.Difficulty > 24 {
		return c, fmt.Errorf("bot_challenge difficulty must be 8..24 (got %d)", c.Difficulty)
	}
	if c.TTL == 0 {
		c.TTL = 3600
	}
	if c.TTL < 60 || c.TTL > 86400*7 {
		return c, fmt.Errorf("bot_challenge ttl must be 60..604800 (got %d)", c.TTL)
	}
	if c.Preset != "" && c.Preset != "wp-login" && c.Preset != "ai-bots" && c.Preset != "wp-dynamic" {
		return c, fmt.Errorf("invalid bot_challenge preset %q (want ''|wp-login|ai-bots|wp-dynamic)", c.Preset)
	}
	if c.FailLimit < 0 || c.FailLimit > 10000 {
		return c, fmt.Errorf("bot_challenge fail_limit out of bounds (0..10000)")
	}
	if c.FailWindow == 0 {
		c.FailWindow = 300
	}
	if c.FailWindow < 10 || c.FailWindow > 3600 {
		return c, fmt.Errorf("bot_challenge fail_window must be 10..3600")
	}
	if c.ConnLimit < 0 || c.ConnLimit > 10000 {
		return c, fmt.Errorf("bot_challenge conn_limit out of bounds (0..10000)")
	}
	if c.MaxTries == 0 {
		c.MaxTries = 5
	}
	if c.MaxTries < 1 || c.MaxTries > 50 {
		return c, fmt.Errorf("bot_challenge max_tries must be 1..50")
	}
	if c.BlockTTL == 0 {
		c.BlockTTL = 600
	}
	if c.BlockTTL < 10 || c.BlockTTL > 86400 {
		return c, fmt.Errorf("bot_challenge block_ttl must be 10..86400")
	}
	if c.Action == "" {
		c.Action = "challenge"
	}
	if c.Action != "challenge" && c.Action != "deny" {
		return c, fmt.Errorf("invalid bot_challenge action %q (want challenge|deny)", c.Action)
	}
	if c.Escalate == "" {
		c.Escalate = "none"
	}
	if c.Escalate != "none" && c.Escalate != "firewall" {
		return c, fmt.Errorf("invalid bot_challenge escalate %q (want none|firewall)", c.Escalate)
	}
	c.ExemptUA = strings.TrimSpace(c.ExemptUA)
	if c.ExemptUA != "" {
		if len(c.ExemptUA) > 200 || strings.ContainsAny(c.ExemptUA, "\"\\\r\n\x00") || hasControlRune(c.ExemptUA) {
			return c, fmt.Errorf("%w: bot_challenge exempt_ua contains disallowed characters or exceeds 200 bytes", ErrInvalidInput)
		}
		if _, err := regexp.Compile(c.ExemptUA); err != nil {
			return c, fmt.Errorf("%w: bot_challenge exempt_ua is not a valid regex: %v", ErrInvalidInput, err)
		}
	}
	return c, nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// RenderBotChallengeBlock renders the managed .htaccess block for BotChallenge.
// Returns empty string when disabled so the managed block is cleanly removed.
func RenderBotChallengeBlock(cfg BotChallengeConfig) (string, error) {
	c, err := cfg.NormalizeAndValidate()
	if err != nil {
		return "", err
	}
	if !c.Enabled {
		return "", nil
	}
	var sb strings.Builder
	sb.WriteString(blockStart + "\n")
	sb.WriteString("BotChallenge On\n")
	fmt.Fprintf(&sb, "BotChallengeMode %s\n", c.Mode)
	fmt.Fprintf(&sb, "BotChallengeProvider %s\n", c.Provider)
	fmt.Fprintf(&sb, "BotChallengeDifficulty %d\n", c.Difficulty)
	fmt.Fprintf(&sb, "BotChallengeTTL %d\n", c.TTL)
	if c.Preset != "" {
		fmt.Fprintf(&sb, "BotChallengePreset %s\n", c.Preset)
	}
	if c.FailLimit > 0 {
		fmt.Fprintf(&sb, "BotChallengeFailLimit %d\n", c.FailLimit)
		fmt.Fprintf(&sb, "BotChallengeFailWindow %d\n", c.FailWindow)
	}
	if c.ConnLimit > 0 {
		fmt.Fprintf(&sb, "BotChallengeConnLimit %d\n", c.ConnLimit)
	}
	fmt.Fprintf(&sb, "BotChallengeMaxTries %d\n", c.MaxTries)
	fmt.Fprintf(&sb, "BotChallengeBlockTTL %d\n", c.BlockTTL)
	fmt.Fprintf(&sb, "BotChallengeAction %s\n", c.Action)
	fmt.Fprintf(&sb, "BotChallengeEscalate %s\n", c.Escalate)
	if c.DebugHeader {
		sb.WriteString("BotChallengeDebugHeader On\n")
	}
	if c.ExemptUA != "" {
		fmt.Fprintf(&sb, "BotChallengeExempt \"%s\"\n", c.ExemptUA)
	}
	sb.WriteString(blockEnd + "\n")
	return sb.String(), nil
}

// MergeManagedBlock replaces or removes the managed BotChallenge block inside
// existing .htaccess content while preserving all user-authored rules untouched.
// Returns an error if an unclosed or malformed managed marker is detected so user
// rules are never silently truncated.
func MergeManagedBlock(existing, renderedBlock string) (string, error) {
	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	var kept []string
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == blockStart {
			if inBlock {
				return "", fmt.Errorf("%w: nested %q marker in .htaccess", ErrInvalidInput, blockStart)
			}
			inBlock = true
			continue
		}
		if trimmed == blockEnd {
			if !inBlock {
				return "", fmt.Errorf("%w: unexpected %q marker without matching start in .htaccess", ErrInvalidInput, blockEnd)
			}
			inBlock = false
			continue
		}
		if inBlock {
			continue
		}
		kept = append(kept, line)
	}
	if inBlock {
		return "", fmt.Errorf("%w: unclosed %q marker in .htaccess; refusing to truncate user rules", ErrInvalidInput, blockStart)
	}
	body := strings.TrimSpace(strings.Join(kept, "\n"))
	block := strings.TrimSpace(renderedBlock)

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

// ParseBotChallengeBlock parses an existing managed BotChallenge block (best-effort)
// and normalizes/validates the parsed result before returning.
func ParseBotChallengeBlock(content string) BotChallengeConfig {
	cfg := DefaultBotChallenge()
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	inBlock := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == blockStart {
			inBlock = true
			continue
		}
		if !inBlock {
			continue
		}
		if t == blockEnd {
			break
		}
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		parts := strings.SplitN(t, " ", 2)
		if len(parts) != 2 {
			continue
		}
		k, v := parts[0], strings.TrimSpace(parts[1])
		switch k {
		case "BotChallenge":
			cfg.Enabled = strings.EqualFold(v, "On")
		case "BotChallengeMode":
			cfg.Mode = v
		case "BotChallengeProvider":
			cfg.Provider = v
		case "BotChallengeDifficulty":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.Difficulty = n
			}
		case "BotChallengeTTL":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.TTL = n
			}
		case "BotChallengePreset":
			cfg.Preset = v
		case "BotChallengeFailLimit":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.FailLimit = n
			}
		case "BotChallengeFailWindow":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.FailWindow = n
			}
		case "BotChallengeConnLimit":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.ConnLimit = n
			}
		case "BotChallengeMaxTries":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.MaxTries = n
			}
		case "BotChallengeBlockTTL":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.BlockTTL = n
			}
		case "BotChallengeAction":
			cfg.Action = v
		case "BotChallengeEscalate":
			cfg.Escalate = v
		case "BotChallengeDebugHeader":
			cfg.DebugHeader = strings.EqualFold(v, "On")
		case "BotChallengeExempt":
			cfg.ExemptUA = strings.Trim(v, `"`)
		}
	}
	if norm, err := cfg.NormalizeAndValidate(); err == nil {
		return norm
	}
	return DefaultBotChallenge()
}
