package litehttpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
)

const (
	esiBlockStart            = "# BEGIN LLStack ESISecurity"
	esiBlockEnd              = "# END LLStack ESISecurity"
	esiIncludePrefixMaxBytes = 256
)

// ESISecurityConfig models LiteHTTPD v3.4.1 ESI security hardening directives.
// EsiEnable is strictly explicit and is never turned on automatically when only
// response-header or include-prefix hardening directives are configured.
type ESISecurityConfig struct {
	Enabled               bool   `json:"enabled"`                 // managed block switch
	EsiEnable             bool   `json:"esi_enable"`              // explicit EsiEnable On|Off
	RequireResponseHeader bool   `json:"require_response_header"` // EsiRequireResponseHeader On|Off
	IncludeAllowPrefix    string `json:"include_allow_prefix"`    // "" -> Off, or /path prefix (<= 256 bytes)
}

// DefaultESISecurity returns safe defaults (managed block disabled, EsiEnable Off).
func DefaultESISecurity() ESISecurityConfig {
	return ESISecurityConfig{
		Enabled:               false,
		EsiEnable:             false,
		RequireResponseHeader: true,
		IncludeAllowPrefix:    "",
	}
}

func esiSecuritySettingKey(siteID string) string {
	return "litehttpd.esi_security." + siteID
}

// NormalizeAndValidate strictly validates ESISecurityConfig against .htaccess injection
// and path-traversal values matching upstream parse_esi_include_allow_prefix.
func (c ESISecurityConfig) NormalizeAndValidate() (ESISecurityConfig, error) {
	if hasControlRune(c.IncludeAllowPrefix) {
		return c, fmt.Errorf("%w: include_allow_prefix contains control characters", ErrInvalidInput)
	}
	p := strings.TrimSpace(c.IncludeAllowPrefix)
	if p == "" || strings.EqualFold(p, "off") || strings.EqualFold(p, "none") {
		c.IncludeAllowPrefix = ""
		return c, nil
	}
	if len(p) > esiIncludePrefixMaxBytes {
		return c, fmt.Errorf("%w: include_allow_prefix exceeds %d bytes", ErrInvalidInput, esiIncludePrefixMaxBytes)
	}
	if !strings.HasPrefix(p, "/") {
		return c, fmt.Errorf("%w: include_allow_prefix must start with '/'", ErrInvalidInput)
	}
	if strings.Contains(p, "..") {
		return c, fmt.Errorf("%w: include_allow_prefix must not contain '..'", ErrInvalidInput)
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b <= 0x20 || b >= 0x7f || b == '"' || b == '\'' || b == '\\' || b == '#' {
			return c, fmt.Errorf("%w: include_allow_prefix contains disallowed character", ErrInvalidInput)
		}
	}
	c.IncludeAllowPrefix = p
	return c, nil
}

// RenderESISecurityBlock renders the managed .htaccess ESISecurity block.
// Returns empty string when disabled so the managed block is cleanly removed.
// Always emits explicit EsiEnable On|Off so ESI is never turned on implicitly.
func RenderESISecurityBlock(cfg ESISecurityConfig) (string, error) {
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return "", err
	}
	if !norm.Enabled {
		return "", nil
	}
	esiVal := "Off"
	if norm.EsiEnable {
		esiVal = "On"
	}
	reqHdrVal := "Off"
	if norm.RequireResponseHeader {
		reqHdrVal = "On"
	}
	prefixVal := "Off"
	if norm.IncludeAllowPrefix != "" {
		prefixVal = norm.IncludeAllowPrefix
	}
	lines := []string{
		esiBlockStart,
		"EsiEnable " + esiVal,
		"EsiRequireResponseHeader " + reqHdrVal,
		"EsiIncludeAllowPrefix " + prefixVal,
		esiBlockEnd,
	}
	return strings.Join(lines, "\n"), nil
}

// GetESISecurity returns the site's persisted ESISecurityConfig and rendered block.
func (s *Service) GetESISecurity(ctx context.Context, siteID string) (ESISecurityConfig, string, error) {
	if err := validateSiteID(siteID); err != nil {
		return DefaultESISecurity(), "", err
	}
	cfg := DefaultESISecurity()
	if s.store != nil {
		raw, ok, err := s.store.GetSetting(ctx, esiSecuritySettingKey(siteID))
		if err != nil {
			return cfg, "", fmt.Errorf("load esi_security setting: %w", err)
		}
		if ok && raw != "" {
			var parsed ESISecurityConfig
			if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
				if norm, err := parsed.NormalizeAndValidate(); err == nil {
					cfg = norm
				}
			}
		}
	}
	block, err := RenderESISecurityBlock(cfg)
	if err != nil {
		return DefaultESISecurity(), "", err
	}
	return cfg, block, nil
}

// SaveESISecurity validates ESISecurityConfig, atomically merges the managed .htaccess block
// via litehttpd-audit --strict, persists state via CAS, re-signs if policy integrity is active, and audits.
func (s *Service) SaveESISecurity(ctx context.Context, siteID string, cfg ESISecurityConfig, actor, ip string) (ESISecurityConfig, map[string]any, error) {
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
	block, err := RenderESISecurityBlock(norm)
	if err != nil {
		return norm, nil, err
	}

	unlock := s.lockSite(siteID)
	defer unlock()

	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return norm, nil, fmt.Errorf("read existing .htaccess before ESISecurity merge: %w", err)
	}
	if HasHtaccessDetectionOnly(existing) {
		return norm, nil, ErrModSecDetectionOnlyBlocked
	}
	key := esiSecuritySettingKey(siteID)
	var prevRaw string
	var prevExisted bool
	if s.store != nil {
		prevRaw, prevExisted, err = s.store.GetSetting(ctx, key)
		if err != nil {
			return norm, nil, fmt.Errorf("load esi_security setting: %w", err)
		}
	}
	merged, err := mergeDelimitedBlock(existing, esiBlockStart, esiBlockEnd, block)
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
		return norm, nil, wrapPrivMutationErr("apply ESISecurity .htaccess", err)
	}
	if s.store != nil {
		b, err := json.Marshal(norm)
		if err != nil {
			_ = s.rollbackHtaccess(ctx, siteID, existing, exists, merged, res)
			return norm, nil, fmt.Errorf("marshal esi_security setting: %w", err)
		}
		if err := s.persistSettingCASOrRollback(ctx, siteID, key, "esi_security", prevRaw, prevExisted, string(b), existing, exists, merged, res); err != nil {
			return norm, nil, err
		}
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		return norm, res, fmt.Errorf("esi_security saved, but automatic policy re-sign failed: %w", resignErr)
	}
	if s.audit != nil {
		sha, _ := res["sha256"].(string)
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.esi_security.update",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"enabled":                 norm.Enabled,
				"esi_enable":              norm.EsiEnable,
				"require_response_header": norm.RequireResponseHeader,
				"include_allow_prefix":    norm.IncludeAllowPrefix,
				"sha256":                  sha,
			},
		})
	}
	return norm, res, nil
}
