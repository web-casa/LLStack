// Package security manages per-site PHP security profiles and WAF state.
// Minimal / Balanced / Hardened profiles render site php.ini via llstack-priv,
// and WAF toggles persist feature_flags and immediately re-apply the site's LiteHTTPD vhost.
package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

// Profile constants.
const (
	ProfileMinimal  = "minimal"
	ProfileBalanced = "balanced"
	ProfileHardened = "hardened"
)

// ErrInvalidProfile indicates an unsupported security profile identifier.
var ErrInvalidProfile = errors.New("invalid security profile (allowed: minimal|balanced|hardened)")

// PrivCaller abstracts llstack-priv RPC execution for unit testability.
type PrivCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

// ProfileInfo describes a selectable PHP security profile returned by the API.
type ProfileInfo struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Settings    []string `json:"settings"`
}

// Profiles lists the supported PHP security profiles.
var Profiles = []ProfileInfo{
	{
		ID:          ProfileMinimal,
		Label:       "Minimal",
		Description: "Basic isolation suitable for development or trusted applications.",
		Settings:    []string{"expose_php=Off", "display_errors=Off"},
	},
	{
		ID:          ProfileBalanced,
		Label:       "Balanced",
		Description: "Balanced hardening recommended as the default for production sites.",
		Settings:    []string{"expose_php=Off", "display_errors=Off", "open_basedir", "disable_functions (partial)"},
	},
	{
		ID:          ProfileHardened,
		Label:       "Hardened",
		Description: "Maximum PHP hardening; strict restrictions may require tuning for some apps.",
		Settings:    []string{"expose_php=Off", "display_errors=Off", "open_basedir", "disable_functions (strict)", "session hardening", "allow_url_fopen=Off"},
	},
}

// Service manages site security profiles and WAF toggles.
type Service struct {
	st        *store.Store
	priv      PrivCaller
	sitesRoot string
	audit     *audit.Service
	vhostSync func(ctx context.Context, siteID string) error
}

// NewService constructs a security Service.
func NewService(st *store.Store, priv PrivCaller, sitesRoot string) *Service {
	return &Service{st: st, priv: priv, sitesRoot: sitesRoot}
}

// SetVhostSync wires the callback that re-renders and reloads the site's LiteHTTPD vhost.
func (s *Service) SetVhostSync(fn func(ctx context.Context, siteID string) error) {
	s.vhostSync = fn
}

// SetAudit attaches the tamper-evident audit logger.
func (s *Service) SetAudit(au *audit.Service) {
	s.audit = au
}

// GetWAF returns the WAF enabled flag for a site.
func (s *Service) GetWAF(ctx context.Context, siteID string) (bool, error) {
	st, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return false, err
	}
	if st == nil {
		return false, store.ErrNotFound
	}
	var flags map[string]any
	if err := json.Unmarshal([]byte(st.FeatureFlags), &flags); err != nil {
		return false, nil
	}
	val, _ := flags["waf_enabled"].(bool)
	return val, nil
}

// SetWAF enables or disables WAF for a site, immediately re-applying its LiteHTTPD vhost.
// If vhost apply/reload fails, the SQLite feature_flags column is rolled back atomically.
func (s *Service) SetWAF(ctx context.Context, siteID string, enabled bool) error {
	st, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return store.ErrNotFound
	}
	prevFlags := st.FeatureFlags
	var flags map[string]any
	if err := json.Unmarshal([]byte(prevFlags), &flags); err != nil || flags == nil {
		flags = make(map[string]any)
	}
	flags["waf_enabled"] = enabled

	b, err := json.Marshal(flags)
	if err != nil {
		return err
	}
	if err := s.st.UpdateSiteFeatureFlags(ctx, siteID, string(b)); err != nil {
		return err
	}
	if s.vhostSync != nil {
		if err := s.vhostSync(ctx, siteID); err != nil {
			_ = s.st.UpdateSiteFeatureFlags(ctx, siteID, prevFlags)
			if s.audit != nil {
				s.audit.Write(ctx, audit.Event{
					Action: "security.waf", Target: siteID, Result: "failed",
					Extra: map[string]any{"enabled": enabled, "error": err.Error()},
				})
			}
			return fmt.Errorf("apply LiteHTTPD WAF vhost: %w", err)
		}
	}
	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "security.waf", Target: siteID, Result: "success",
			Extra: map[string]any{"enabled": enabled},
		})
	}
	return nil
}

// GetProfile returns the site's configured security profile.
func (s *Service) GetProfile(ctx context.Context, siteID string) (string, error) {
	st, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return "", err
	}
	if st == nil {
		return "", store.ErrNotFound
	}
	return s.st.GetSecurityProfile(ctx, siteID)
}

// SetProfile updates the site's PHP security profile and installs its php.ini via llstack-priv.
// If php.ini installation fails, the previous profile in SQLite is restored.
func (s *Service) SetProfile(ctx context.Context, siteID, profile string) error {
	if !validProfile(profile) {
		return fmt.Errorf("%w: %q", ErrInvalidProfile, profile)
	}
	st, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return store.ErrNotFound
	}
	prevProfile, _ := s.st.GetSecurityProfile(ctx, siteID)
	if prevProfile == "" {
		prevProfile = ProfileBalanced
	}

	if err := s.st.SetSecurityProfile(ctx, siteID, profile); err != nil {
		return err
	}

	iniContent := buildIni(siteID, profile, s.sitesRoot)
	if s.priv != nil {
		if _, err := s.priv.Call(ctx, "php.install_ini", map[string]any{
			"site":    siteID,
			"content": iniContent,
		}); err != nil {
			_ = s.st.SetSecurityProfile(ctx, siteID, prevProfile)
			if s.audit != nil {
				s.audit.Write(ctx, audit.Event{
					Action: "security.profile", Target: siteID, Result: "failed",
					Extra: map[string]any{"profile": profile, "error": err.Error()},
				})
			}
			return fmt.Errorf("install security php.ini: %w", err)
		}
	}
	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "security.profile", Target: siteID, Result: "success",
			Extra: map[string]any{"profile": profile},
		})
	}
	return nil
}

func validProfile(p string) bool {
	return p == ProfileMinimal || p == ProfileBalanced || p == ProfileHardened
}

// buildIni renders the managed PHP security ini for a site.
func buildIni(siteID, profile, sitesRoot string) string {
	base := `; LLStack security profile: ` + profile + `
; Managed by LLStack Panel — do not edit manually.
expose_php = Off
display_errors = Off
log_errors = On
error_log = ` + sitesRoot + `/` + siteID + `/logs/php-errors.log
`

	switch profile {
	case ProfileBalanced:
		base += `
open_basedir = ` + sitesRoot + `/` + siteID + `/home:` + sitesRoot + `/` + siteID + `/tmp:/tmp
disable_functions = exec,passthru,shell_exec,system,proc_open,popen
`
	case ProfileHardened:
		base += `
open_basedir = ` + sitesRoot + `/` + siteID + `/home:` + sitesRoot + `/` + siteID + `/tmp
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,phpinfo
session.cookie_httponly = On
session.cookie_secure = On
session.use_strict_mode = On
session.cookie_samesite = Strict
allow_url_fopen = Off
allow_url_include = Off
`
	}
	return base
}
