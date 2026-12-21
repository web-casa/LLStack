package litehttpd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
)

const (
	edgeAuthBlockStart  = "# BEGIN LLStack EdgeAuth"
	edgeAuthBlockEnd    = "# END LLStack EdgeAuth"
	edgeAuthMaxAPIKeys  = 64
	edgeAuthMaxJWTRules = 8
	edgeJWTSecretDir    = "/etc/litehttpd/edge-jwt"
	edgeJWTSecretMinLen = 32
	edgeJWTSecretMaxLen = 4096
)

var (
	// ErrWorkerVaultHS256Unsupported indicates hs256_file EdgeJwtVerify cannot be enabled
	// while the LiteHTTPD runtime runs with worker_vault isolation.
	ErrWorkerVaultHS256Unsupported = errors.New("hs256_file EdgeJwtVerify is not supported when worker_vault is enabled; use eddsa:pub:<43-b64url> instead")

	reEdgeSiteID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reEdgeSecretID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	reEdgeSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reEdgeKeyID    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// EdgeAPIKeyEntry stores metadata and the SHA-256 digest of a native EdgeApiKey.
// Plaintext API keys are never persisted in SQLite, .htaccess, or audit logs.
type EdgeAPIKeyEntry struct {
	ID         string `json:"id"`
	Label      string `json:"label,omitempty"`
	SHA256     string `json:"sha256"`
	RateCount  int    `json:"rate_count,omitempty"`
	RateWindow int    `json:"rate_window,omitempty"` // seconds
	CreatedAt  string `json:"created_at,omitempty"`
}

// EdgeJWTRule configures a single native EdgeJwtVerify directive.
type EdgeJWTRule struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"` // "eddsa" | "hs256_file"
	EdDSAPubKey   string `json:"eddsa_pub_key,omitempty"`
	HS256SecretID string `json:"hs256_secret_id,omitempty"`
	HS256FilePath string `json:"hs256_file_path,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Audience      string `json:"audience,omitempty"`
	Leeway        int    `json:"leeway,omitempty"`
	Header        string `json:"header,omitempty"`
}

// EdgeAuthConfig models LiteHTTPD v3.4.0/v3.4.1 native Edge Auth directives.
type EdgeAuthConfig struct {
	Enabled      bool              `json:"enabled"`
	APIKeyHeader string            `json:"api_key_header,omitempty"` // "" | "default" | RFC 9110 token (1..64)
	APIKeys      []EdgeAPIKeyEntry `json:"api_keys,omitempty"`
	JWTRules     []EdgeJWTRule     `json:"jwt_rules,omitempty"`
}

func edgeAuthSettingKey(siteID string) string {
	return "litehttpd.edge_auth." + siteID
}

// isValidHTTPHeaderToken mirrors upstream edge_is_valid_header_name
// (RFC 9110 §5.6.2 tchar token, 1..64 bytes).
func isValidHTTPHeaderToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlnum := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if isAlnum {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

func isValidEdgePrintableNoSpace(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
		switch b {
		case '"', '\'', '\\', '#':
			return false
		}
	}
	return true
}

func isValidEdgeLabel(s string) bool {
	return isValidEdgePrintableNoSpace(s, 32)
}

func edgeB64URLCharVal(b byte) (byte, bool) {
	switch {
	case b >= 'A' && b <= 'Z':
		return b - 'A', true
	case b >= 'a' && b <= 'z':
		return b - 'a' + 26, true
	case b >= '0' && b <= '9':
		return b - '0' + 52, true
	case b == '-':
		return 62, true
	case b == '_':
		return 63, true
	default:
		return 0, false
	}
}

func isValidCanonicalEd25519PubKey(pk string) bool {
	if len(pk) != 43 {
		return false
	}
	for i := 0; i < 43; i++ {
		v, ok := edgeB64URLCharVal(pk[i])
		if !ok {
			return false
		}
		if i == 42 && (v&0x03) != 0 {
			return false
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pk)
	return err == nil && len(raw) == 32
}

func canonicalEdgeJWTSecretPath(siteID, secretID string) (string, error) {
	if !reEdgeSiteID.MatchString(siteID) {
		return "", fmt.Errorf("%w: invalid site id %q", ErrInvalidInput, siteID)
	}
	if !reEdgeSecretID.MatchString(secretID) {
		return "", fmt.Errorf("%w: invalid hs256_secret_id %q (expected ^[a-z0-9][a-z0-9_-]{0,31}$)", ErrInvalidInput, secretID)
	}
	return fmt.Sprintf("%s/%s-%s.key", edgeJWTSecretDir, siteID, secretID), nil
}

// NormalizeAndValidate strictly validates EdgeAuthConfig against upstream
// litehttpd-audit rules and isolates hs256:file paths to the owning site.
func (c EdgeAuthConfig) NormalizeAndValidate(siteID string) (EdgeAuthConfig, error) {
	if !reEdgeSiteID.MatchString(siteID) {
		return c, fmt.Errorf("%w: invalid site id %q", ErrInvalidInput, siteID)
	}
	if len(c.APIKeys) > edgeAuthMaxAPIKeys {
		return c, fmt.Errorf("%w: at most %d edge api keys allowed (got %d)", ErrInvalidInput, edgeAuthMaxAPIKeys, len(c.APIKeys))
	}
	if len(c.JWTRules) > edgeAuthMaxJWTRules {
		return c, fmt.Errorf("%w: at most %d edge jwt rules allowed (got %d)", ErrInvalidInput, edgeAuthMaxJWTRules, len(c.JWTRules))
	}

	if hasControlRune(c.APIKeyHeader) {
		return c, fmt.Errorf("%w: api_key_header contains control characters", ErrInvalidInput)
	}
	hdr := strings.TrimSpace(c.APIKeyHeader)
	if hdr != "" {
		if strings.EqualFold(hdr, "default") {
			hdr = "default"
		} else if !isValidHTTPHeaderToken(hdr) {
			return c, fmt.Errorf("%w: invalid api_key_header %q (expected '', 'default', or RFC 9110 token 1..64 bytes)", ErrInvalidInput, hdr)
		}
	}

	out := EdgeAuthConfig{
		Enabled:      c.Enabled,
		APIKeyHeader: hdr,
	}

	if len(c.APIKeys) > 0 {
		out.APIKeys = make([]EdgeAPIKeyEntry, 0, len(c.APIKeys))
		seenIDs := make(map[string]bool, len(c.APIKeys))
		for i, k := range c.APIKeys {
			if hasControlRune(k.ID) || hasControlRune(k.Label) || hasControlRune(k.SHA256) || hasControlRune(k.CreatedAt) {
				return out, fmt.Errorf("%w: api_keys[%d] contains control characters", ErrInvalidInput, i)
			}
			entry := k
			entry.ID = strings.TrimSpace(entry.ID)
			if entry.ID != "" {
				if !reEdgeKeyID.MatchString(entry.ID) {
					return out, fmt.Errorf("%w: api_keys[%d] has invalid id %q", ErrInvalidInput, i, entry.ID)
				}
				if seenIDs[entry.ID] {
					return out, fmt.Errorf("%w: duplicate api_keys id %q", ErrInvalidInput, entry.ID)
				}
				seenIDs[entry.ID] = true
			}
			if !reEdgeSHA256.MatchString(entry.SHA256) {
				return out, fmt.Errorf("%w: api_keys[%d] sha256 must be 64 lowercase hex characters", ErrInvalidInput, i)
			}
			if entry.Label != "" && !isValidEdgeLabel(entry.Label) {
				return out, fmt.Errorf("%w: api_keys[%d] label must be 1..32 printable non-space ASCII without quotes, backslash, or '#'", ErrInvalidInput, i)
			}
			if entry.RateCount < 0 || entry.RateCount > 1_000_000 {
				return out, fmt.Errorf("%w: api_keys[%d] rate_count must be 0 or 1..1000000", ErrInvalidInput, i)
			}
			if entry.RateCount > 0 {
				if entry.RateWindow < 1 || entry.RateWindow > 86_400 {
					return out, fmt.Errorf("%w: api_keys[%d] rate_window must be 1..86400 seconds when rate_count > 0", ErrInvalidInput, i)
				}
			} else {
				if entry.RateWindow < 0 || entry.RateWindow > 86_400 {
					return out, fmt.Errorf("%w: api_keys[%d] rate_window out of bounds (0..86400)", ErrInvalidInput, i)
				}
				entry.RateWindow = 0
			}
			if len(entry.CreatedAt) > 64 {
				return out, fmt.Errorf("%w: api_keys[%d] created_at exceeds 64 bytes", ErrInvalidInput, i)
			}
			out.APIKeys = append(out.APIKeys, entry)
		}
	}

	if len(c.JWTRules) > 0 {
		out.JWTRules = make([]EdgeJWTRule, 0, len(c.JWTRules))
		seenIDs := make(map[string]bool, len(c.JWTRules))
		for i, r := range c.JWTRules {
			if hasControlRune(r.ID) || hasControlRune(r.Mode) || hasControlRune(r.EdDSAPubKey) ||
				hasControlRune(r.HS256SecretID) || hasControlRune(r.HS256FilePath) ||
				hasControlRune(r.Issuer) || hasControlRune(r.Audience) || hasControlRune(r.Header) {
				return out, fmt.Errorf("%w: jwt_rules[%d] contains control characters", ErrInvalidInput, i)
			}
			rule := r
			rule.ID = strings.TrimSpace(rule.ID)
			if rule.ID != "" {
				if !reEdgeKeyID.MatchString(rule.ID) {
					return out, fmt.Errorf("%w: jwt_rules[%d] has invalid id %q", ErrInvalidInput, i, rule.ID)
				}
				if seenIDs[rule.ID] {
					return out, fmt.Errorf("%w: duplicate jwt_rules id %q", ErrInvalidInput, rule.ID)
				}
				seenIDs[rule.ID] = true
			}
			rule.Mode = strings.ToLower(strings.TrimSpace(rule.Mode))
			switch rule.Mode {
			case "eddsa":
				if rule.HS256SecretID != "" || rule.HS256FilePath != "" {
					return out, fmt.Errorf("%w: jwt_rules[%d] eddsa mode must not specify hs256_secret_id or hs256_file_path", ErrInvalidInput, i)
				}
				if !isValidCanonicalEd25519PubKey(rule.EdDSAPubKey) {
					return out, fmt.Errorf("%w: jwt_rules[%d] eddsa_pub_key must be a 43-char unpadded canonical base64url Ed25519 public key", ErrInvalidInput, i)
				}
			case "hs256_file":
				if rule.EdDSAPubKey != "" {
					return out, fmt.Errorf("%w: jwt_rules[%d] hs256_file mode must not specify eddsa_pub_key", ErrInvalidInput, i)
				}
				expectedPath, err := canonicalEdgeJWTSecretPath(siteID, rule.HS256SecretID)
				if err != nil {
					return out, fmt.Errorf("jwt_rules[%d]: %w", i, err)
				}
				if rule.HS256FilePath != "" && rule.HS256FilePath != expectedPath {
					return out, fmt.Errorf("%w: jwt_rules[%d] hs256_file_path must match %q (arbitrary paths and cross-site secrets are forbidden)", ErrInvalidInput, i, expectedPath)
				}
				rule.HS256FilePath = expectedPath
			default:
				return out, fmt.Errorf("%w: jwt_rules[%d] mode must be 'eddsa' or 'hs256_file'", ErrInvalidInput, i)
			}
			if rule.Issuer != "" && !isValidEdgePrintableNoSpace(rule.Issuer, 256) {
				return out, fmt.Errorf("%w: jwt_rules[%d] issuer must be 1..256 printable non-space ASCII without quotes, backslash, or '#'", ErrInvalidInput, i)
			}
			if rule.Audience != "" && !isValidEdgePrintableNoSpace(rule.Audience, 256) {
				return out, fmt.Errorf("%w: jwt_rules[%d] audience must be 1..256 printable non-space ASCII without quotes, backslash, or '#'", ErrInvalidInput, i)
			}
			if rule.Leeway < 0 || rule.Leeway > 300 {
				return out, fmt.Errorf("%w: jwt_rules[%d] leeway must be 0..300 seconds", ErrInvalidInput, i)
			}
			if rule.Header != "" && !isValidHTTPHeaderToken(rule.Header) {
				return out, fmt.Errorf("%w: jwt_rules[%d] header must be an RFC 9110 token (1..64 bytes)", ErrInvalidInput, i)
			}
			out.JWTRules = append(out.JWTRules, rule)
		}
	}

	return out, nil
}

// RenderEdgeAuthBlock renders the managed .htaccess EdgeAuth block for a site.
// Returns an empty string when disabled so the managed block is removed cleanly.
func RenderEdgeAuthBlock(siteID string, cfg EdgeAuthConfig) (string, error) {
	norm, err := cfg.NormalizeAndValidate(siteID)
	if err != nil {
		return "", err
	}
	if !norm.Enabled {
		return "", nil
	}
	if norm.APIKeyHeader == "" && len(norm.APIKeys) == 0 && len(norm.JWTRules) == 0 {
		return "", nil
	}
	var lines []string
	lines = append(lines, edgeAuthBlockStart)
	if norm.APIKeyHeader != "" {
		lines = append(lines, "EdgeApiKeyHeader "+norm.APIKeyHeader)
	}
	for _, k := range norm.APIKeys {
		line := "EdgeApiKey sha256:" + k.SHA256
		if k.Label != "" {
			line += " label=" + k.Label
		}
		if k.RateCount > 0 {
			line += fmt.Sprintf(" rate=%d/%ds", k.RateCount, k.RateWindow)
		}
		lines = append(lines, line)
	}
	for _, r := range norm.JWTRules {
		var line string
		if r.Mode == "eddsa" {
			line = "EdgeJwtVerify eddsa:pub:" + r.EdDSAPubKey
		} else {
			line = "EdgeJwtVerify hs256:file:" + r.HS256FilePath
		}
		if r.Issuer != "" {
			line += " iss=" + r.Issuer
		}
		if r.Audience != "" {
			line += " aud=" + r.Audience
		}
		if r.Leeway > 0 {
			line += fmt.Sprintf(" leeway=%d", r.Leeway)
		}
		if r.Header != "" {
			line += " header=" + r.Header
		}
		lines = append(lines, line)
	}
	lines = append(lines, edgeAuthBlockEnd)
	return strings.Join(lines, "\n"), nil
}

func hasHS256JWTRule(cfg EdgeAuthConfig) bool {
	for _, r := range cfg.JWTRules {
		if r.Mode == "hs256_file" {
			return true
		}
	}
	return false
}

func normalizeEdgeAuthForVersion(cfg EdgeAuthConfig) EdgeAuthConfig {
	out := EdgeAuthConfig{
		Enabled:      cfg.Enabled,
		APIKeyHeader: strings.TrimSpace(cfg.APIKeyHeader),
	}
	if strings.EqualFold(out.APIKeyHeader, "default") {
		out.APIKeyHeader = "default"
	}
	if len(cfg.APIKeys) > 0 {
		out.APIKeys = make([]EdgeAPIKeyEntry, len(cfg.APIKeys))
		for i, k := range cfg.APIKeys {
			k.ID = strings.TrimSpace(k.ID)
			if k.RateCount == 0 {
				k.RateWindow = 0
			}
			out.APIKeys[i] = k
		}
	}
	if len(cfg.JWTRules) > 0 {
		out.JWTRules = make([]EdgeJWTRule, len(cfg.JWTRules))
		for i, r := range cfg.JWTRules {
			r.ID = strings.TrimSpace(r.ID)
			r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
			out.JWTRules[i] = r
		}
	}
	return out
}

// EdgeAuthVersion returns the hex SHA-256 of the normalized EdgeAuthConfig JSON
// for optimistic concurrency checks across GET/PUT requests.
func EdgeAuthVersion(cfg EdgeAuthConfig) string {
	b, err := json.Marshal(normalizeEdgeAuthForVersion(cfg))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isWorkerVaultEnabled(caps map[string]any) bool {
	if caps == nil {
		return true
	}
	if unk, ok := caps["worker_vault_unknown"].(bool); ok && unk {
		return true
	}
	subKeys := []string{"features", "capabilities", "runtime", "security", "worker_identity"}
	for _, key := range subKeys {
		switch sub := caps[key].(type) {
		case map[string]any:
			if unk, ok := sub["worker_vault_unknown"].(bool); ok && unk {
				return true
			}
		case map[string]bool:
			if sub["worker_vault_unknown"] {
				return true
			}
		}
	}
	foundField := false
	if v, ok := caps["worker_vault"].(bool); ok {
		if v {
			return true
		}
		foundField = true
	}
	for _, key := range subKeys {
		switch sub := caps[key].(type) {
		case map[string]any:
			if v, ok := sub["worker_vault"].(bool); ok {
				if v {
					return true
				}
				foundField = true
			}
		case map[string]bool:
			if v, ok := sub["worker_vault"]; ok {
				if v {
					return true
				}
				foundField = true
			}
		}
	}
	return !foundField
}

// GetEdgeAuth returns the persisted EdgeAuthConfig (hash-only) and rendered .htaccess block.
func (s *Service) GetEdgeAuth(ctx context.Context, siteID string) (EdgeAuthConfig, string, error) {
	if err := validateSiteID(siteID); err != nil {
		return EdgeAuthConfig{}, "", err
	}
	cfg := EdgeAuthConfig{}
	if s.store != nil {
		raw, ok, err := s.store.GetSetting(ctx, edgeAuthSettingKey(siteID))
		if err != nil {
			return cfg, "", fmt.Errorf("load edge_auth setting: %w", err)
		}
		if ok && raw != "" {
			var parsed EdgeAuthConfig
			if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
				return cfg, "", fmt.Errorf("corrupt edge_auth setting for site %s: %w", siteID, err)
			}
			norm, err := parsed.NormalizeAndValidate(siteID)
			if err != nil {
				return cfg, "", fmt.Errorf("invalid persisted edge_auth setting for site %s: %w", siteID, err)
			}
			cfg = norm
		}
	}
	block, err := RenderEdgeAuthBlock(siteID, cfg)
	if err != nil {
		return EdgeAuthConfig{}, "", err
	}
	return cfg, block, nil
}

// SaveEdgeAuth validates, checks worker_vault compatibility for hs256_file rules,
// atomically updates the managed .htaccess block via litehttpd-audit --strict,
// persists hash-only metadata to SQLite, re-signs if policy integrity is active, and audits.
func (s *Service) SaveEdgeAuth(ctx context.Context, siteID string, cfg EdgeAuthConfig, actor, ip string) (EdgeAuthConfig, map[string]any, error) {
	return s.SaveEdgeAuthCAS(ctx, siteID, cfg, "", actor, ip)
}

// SaveEdgeAuthCAS behaves like SaveEdgeAuth and additionally verifies expectedVersion
// against the persisted EdgeAuthVersion while holding the per-site lock.
func (s *Service) SaveEdgeAuthCAS(ctx context.Context, siteID string, cfg EdgeAuthConfig, expectedVersion, actor, ip string) (EdgeAuthConfig, map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return cfg, nil, err
	}
	if s.priv == nil {
		return cfg, nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return cfg, nil, err
	}
	unlock := s.lockSite(siteID)
	defer unlock()
	return s.saveEdgeAuthLocked(ctx, siteID, cfg, expectedVersion, actor, ip)
}

type edgeAuthWriteResult struct {
	saved       EdgeAuthConfig
	res         map[string]any
	merged      string
	existing    string
	exists      bool
	prevRaw     string
	prevExisted bool
	savedRaw    string
}

func (s *Service) saveEdgeAuthCore(ctx context.Context, siteID string, cfg EdgeAuthConfig, expectedVersion string) (edgeAuthWriteResult, error) {
	var wr edgeAuthWriteResult
	norm, err := cfg.NormalizeAndValidate(siteID)
	if err != nil {
		return wr, err
	}
	key := edgeAuthSettingKey(siteID)
	prevCfg := EdgeAuthConfig{}
	if s.store != nil {
		prevRaw, prevExisted, err := s.store.GetSetting(ctx, key)
		if err != nil {
			return wr, fmt.Errorf("load edge_auth setting: %w", err)
		}
		wr.prevRaw = prevRaw
		wr.prevExisted = prevExisted
		if prevExisted {
			if prevRaw == "" {
				return wr, fmt.Errorf("corrupt edge_auth setting for site %s: empty value", siteID)
			}
			var parsed EdgeAuthConfig
			if err := json.Unmarshal([]byte(prevRaw), &parsed); err != nil {
				return wr, fmt.Errorf("corrupt edge_auth setting for site %s: %w", siteID, err)
			}
			validated, err := parsed.NormalizeAndValidate(siteID)
			if err != nil {
				return wr, fmt.Errorf("invalid persisted edge_auth setting for site %s: %w", siteID, err)
			}
			prevCfg = validated
		}
	}
	if expectedVersion != "" {
		curVer := EdgeAuthVersion(prevCfg)
		if expectedVersion != curVer {
			return wr, fmt.Errorf("%w: edge_auth version mismatch (expected %s, current %s)", ErrConflict, expectedVersion, curVer)
		}
	}

	if norm.Enabled && hasHS256JWTRule(norm) {
		caps, err := s.priv.Call(ctx, "litehttpd.capabilities", map[string]any{})
		if err != nil {
			return wr, fmt.Errorf("check capabilities for hs256_file EdgeJwtVerify: %w", err)
		}
		if isWorkerVaultEnabled(caps) {
			return wr, ErrWorkerVaultHS256Unsupported
		}
	}

	block, err := RenderEdgeAuthBlock(siteID, norm)
	if err != nil {
		return wr, err
	}
	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return wr, fmt.Errorf("read existing .htaccess before EdgeAuth merge: %w", err)
	}
	if HasHtaccessDetectionOnly(existing) {
		return wr, ErrModSecDetectionOnlyBlocked
	}
	merged, err := mergeDelimitedBlock(existing, edgeAuthBlockStart, edgeAuthBlockEnd, block)
	if err != nil {
		return wr, err
	}
	if len(merged) > htaccessMaxBytes {
		return wr, fmt.Errorf("%w: merged .htaccess exceeds %d bytes", ErrInvalidInput, htaccessMaxBytes)
	}

	res, err := s.priv.Call(ctx, "litehttpd.htaccess_update", map[string]any{
		"site":            siteID,
		"content":         merged,
		"strict":          true,
		"expected_sha256": htaccessExpectedSHA(existing, exists),
	})
	if err != nil {
		return wr, wrapPrivMutationErr("apply EdgeAuth .htaccess", err)
	}
	b, err := json.Marshal(norm)
	if err != nil {
		_ = s.rollbackHtaccess(ctx, siteID, existing, exists, merged, res)
		return wr, fmt.Errorf("marshal edge_auth setting: %w", err)
	}
	savedRaw := string(b)
	if err := s.persistSettingCASOrRollback(ctx, siteID, key, "edge_auth", wr.prevRaw, wr.prevExisted, savedRaw, existing, exists, merged, res); err != nil {
		return wr, err
	}
	wr.saved = norm
	wr.res = res
	wr.merged = merged
	wr.existing = existing
	wr.exists = exists
	wr.savedRaw = savedRaw
	return wr, nil
}

func (s *Service) saveEdgeAuthLocked(ctx context.Context, siteID string, cfg EdgeAuthConfig, expectedVersion, actor, ip string) (EdgeAuthConfig, map[string]any, error) {
	wr, err := s.saveEdgeAuthCore(ctx, siteID, cfg, expectedVersion)
	if err != nil {
		return cfg, nil, err
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		return wr.saved, wr.res, fmt.Errorf("edge_auth saved, but automatic policy re-sign failed: %w", resignErr)
	}
	if s.audit != nil {
		sha, _ := wr.res["sha256"].(string)
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.update",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"enabled":        wr.saved.Enabled,
				"api_key_count":  len(wr.saved.APIKeys),
				"jwt_rule_count": len(wr.saved.JWTRules),
				"sha256":         sha,
			},
		})
	}
	return wr.saved, wr.res, nil
}

// CreateEdgeAPIKey generates a random lhtk_<64hex> API key, stores only its SHA-256 hash
// in EdgeAuthConfig, re-signs active policy integrity (rolling back both .htaccess and SQLite
// on re-sign failure so no orphan key is left behind), and returns the plaintext key exactly once.
func (s *Service) CreateEdgeAPIKey(ctx context.Context, siteID, label string, rateCount, rateWindow int, actor, ip string) (EdgeAPIKeyEntry, string, map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return EdgeAPIKeyEntry{}, "", nil, err
	}
	if s.priv == nil {
		return EdgeAPIKeyEntry{}, "", nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return EdgeAPIKeyEntry{}, "", nil, err
	}
	unlock := s.lockSite(siteID)
	defer unlock()

	cfg, _, err := s.GetEdgeAuth(ctx, siteID)
	if err != nil {
		return EdgeAPIKeyEntry{}, "", nil, err
	}
	if len(cfg.APIKeys) >= edgeAuthMaxAPIKeys {
		return EdgeAPIKeyEntry{}, "", nil, fmt.Errorf("%w: maximum of %d edge api keys reached", ErrInvalidInput, edgeAuthMaxAPIKeys)
	}

	var keyRand [32]byte
	if _, err := rand.Read(keyRand[:]); err != nil {
		return EdgeAPIKeyEntry{}, "", nil, fmt.Errorf("generate api key randomness: %w", err)
	}
	var idRand [8]byte
	if _, err := rand.Read(idRand[:]); err != nil {
		return EdgeAPIKeyEntry{}, "", nil, fmt.Errorf("generate api key id randomness: %w", err)
	}
	plaintext := "lhtk_" + hex.EncodeToString(keyRand[:])
	sum := sha256.Sum256([]byte(plaintext))
	entry := EdgeAPIKeyEntry{
		ID:         "k_" + hex.EncodeToString(idRand[:]),
		Label:      label,
		SHA256:     hex.EncodeToString(sum[:]),
		RateCount:  rateCount,
		RateWindow: rateWindow,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	cfg.APIKeys = append(cfg.APIKeys, entry)
	wr, err := s.saveEdgeAuthCore(ctx, siteID, cfg, "")
	if err != nil {
		return EdgeAPIKeyEntry{}, "", nil, err
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		var rbErrs []string
		if htErr := s.rollbackHtaccess(ctx, siteID, wr.existing, wr.exists, wr.merged, wr.res); htErr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("htaccess rollback: %v", htErr))
		}
		if s.store != nil {
			restoreRaw := wr.prevRaw
			if !wr.prevExisted {
				emptyB, _ := json.Marshal(EdgeAuthConfig{})
				restoreRaw = string(emptyB)
			}
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			ok, dbErr := s.store.SetSettingCAS(rbCtx, edgeAuthSettingKey(siteID), wr.savedRaw, true, restoreRaw)
			cancel()
			if dbErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("db rollback: %v", dbErr))
			} else if !ok {
				rbErrs = append(rbErrs, "db rollback conflict")
			}
		}
		if len(rbErrs) > 0 {
			return EdgeAPIKeyEntry{}, "", nil, fmt.Errorf("create edge api key: automatic policy re-sign failed (%w); rollback errors: %s", resignErr, strings.Join(rbErrs, "; "))
		}
		return EdgeAPIKeyEntry{}, "", nil, fmt.Errorf("create edge api key: automatic policy re-sign failed (rolled back): %w", resignErr)
	}
	// Return the normalized entry stored in config (e.g. RateWindow zeroed when RateCount == 0).
	for _, k := range wr.saved.APIKeys {
		if k.ID == entry.ID {
			entry = k
			break
		}
	}
	if s.audit != nil {
		sha, _ := wr.res["sha256"].(string)
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.update",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"enabled":        wr.saved.Enabled,
				"api_key_count":  len(wr.saved.APIKeys),
				"jwt_rule_count": len(wr.saved.JWTRules),
				"sha256":         sha,
			},
		})
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.api_key_create",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"key_id":        entry.ID,
				"label":         entry.Label,
				"sha256_prefix": entry.SHA256[:12],
			},
		})
	}
	return entry, plaintext, wr.res, nil
}

// DeleteEdgeAPIKey removes an API key entry by ID and updates the managed .htaccess block.
func (s *Service) DeleteEdgeAPIKey(ctx context.Context, siteID, keyID, actor, ip string) (EdgeAuthConfig, map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return EdgeAuthConfig{}, nil, err
	}
	if s.priv == nil {
		return EdgeAuthConfig{}, nil, errors.New("priv helper not connected")
	}
	if err := validateSiteID(siteID); err != nil {
		return EdgeAuthConfig{}, nil, err
	}
	keyID = strings.TrimSpace(keyID)
	if !reEdgeKeyID.MatchString(keyID) {
		return EdgeAuthConfig{}, nil, fmt.Errorf("%w: invalid api key id %q", ErrInvalidInput, keyID)
	}
	unlock := s.lockSite(siteID)
	defer unlock()

	cfg, _, err := s.GetEdgeAuth(ctx, siteID)
	if err != nil {
		return EdgeAuthConfig{}, nil, err
	}
	idx := -1
	for i, k := range cfg.APIKeys {
		if k.ID == keyID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return EdgeAuthConfig{}, nil, fmt.Errorf("%w: edge api key %q not found", ErrNotFound, keyID)
	}
	cfg.APIKeys = append(cfg.APIKeys[:idx], cfg.APIKeys[idx+1:]...)
	saved, res, err := s.saveEdgeAuthLocked(ctx, siteID, cfg, "", actor, ip)
	if err != nil {
		return EdgeAuthConfig{}, nil, err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.api_key_delete",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"key_id": keyID},
		})
	}
	return saved, res, nil
}

// SyncEdgeJWTSecret installs a site-scoped HS256 secret file via llstack-priv
// without recording plaintext in SQLite or audit logs.
func (s *Service) SyncEdgeJWTSecret(ctx context.Context, siteID, secretID, secretPlaintext, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if _, err := canonicalEdgeJWTSecretPath(siteID, secretID); err != nil {
		return nil, err
	}
	if hasControlRune(secretPlaintext) || len(secretPlaintext) < edgeJWTSecretMinLen || len(secretPlaintext) > edgeJWTSecretMaxLen {
		return nil, fmt.Errorf("%w: jwt hs256 secret must be %d..%d bytes with no control characters", ErrInvalidInput, edgeJWTSecretMinLen, edgeJWTSecretMaxLen)
	}
	res, err := s.priv.Call(ctx, "litehttpd.edge_jwt_secret_sync", map[string]any{
		"site":      siteID,
		"secret_id": secretID,
		"secret":    secretPlaintext,
	})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.jwt_secret_sync",
			Target: siteID,
			Result: result,
			Extra:  map[string]any{"secret_id": secretID},
		})
	}
	return res, err
}

// DeleteEdgeJWTSecret removes a site-scoped HS256 secret file via llstack-priv.
func (s *Service) DeleteEdgeJWTSecret(ctx context.Context, siteID, secretID, actor, ip string) (map[string]any, error) {
	if err := s.requireAdvancedEnabled(ctx); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if _, err := canonicalEdgeJWTSecretPath(siteID, secretID); err != nil {
		return nil, err
	}
	res, err := s.priv.Call(ctx, "litehttpd.edge_jwt_secret_delete", map[string]any{
		"site":      siteID,
		"secret_id": secretID,
	})
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.edge_auth.jwt_secret_delete",
			Target: siteID,
			Result: result,
			Extra:  map[string]any{"secret_id": secretID},
		})
	}
	return res, err
}
