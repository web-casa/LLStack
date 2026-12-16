package php

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
)

// securityProtectedIniKeys are injected by LiteHTTPD security profiles and MUST NEVER
// be overwritten or removed by user-editable MultiPHP INI form updates.
var securityProtectedIniKeys = map[string]bool{
	"open_basedir":            true,
	"disable_functions":       true,
	"expose_php":              true,
	"error_log":               true,
	"upload_tmp_dir":          true,
	"session.save_path":       true,
	"allow_url_include":       true,
	"allow_url_fopen":         true,
	"display_errors":          true,
	"session.cookie_httponly": true,
	"session.cookie_secure":   true,
	"session.use_strict_mode": true,
	"session.cookie_samesite": true,
}

// DefaultEditableIni returns sensible baseline values for the structured MultiPHP INI form.
func DefaultEditableIni() map[string]string {
	return map[string]string{
		"memory_limit":           "256M",
		"upload_max_filesize":    "64M",
		"post_max_size":          "64M",
		"max_execution_time":     "120",
		"max_input_vars":         "3000",
		"session.gc_maxlifetime": "1440",
		"date.timezone":          "UTC",
		"log_errors":             "On",
	}
}

// ParseIniEditable parses raw php.ini text into editable settings (strictly excluding security-protected keys).
func ParseIniEditable(raw string) map[string]string {
	out := DefaultEditableIni()
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if securityProtectedIniKeys[k] {
			continue
		}
		if _, allowed := out[k]; allowed {
			out[k] = v
		}
	}
	return out
}

// MergeIniPreservingSecurity merges validated editable INI updates onto an existing php.ini
// while guaranteeing every security-profile directive (open_basedir, disable_functions,
// expose_php = Off, etc.) is preserved verbatim.
func MergeIniPreservingSecurity(existing string, updates map[string]string) (string, error) {
	// Never allow callers to alter security-protected directives (e.g. expose_php).
	for k := range updates {
		if securityProtectedIniKeys[k] {
			return "", fmt.Errorf("directive %q is managed by security profile and cannot be edited here", k)
		}
	}
	valid, err := ValidateSettings(updates)
	if err != nil {
		return "", err
	}

	preserved := map[string]string{}
	editable := map[string]string{}
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if securityProtectedIniKeys[k] {
			preserved[k] = v
		} else {
			editable[k] = v
		}
	}
	for k, v := range valid {
		editable[k] = v
	}

	var b strings.Builder
	b.WriteString("# LLStack managed php.ini — do not edit manually.\n")
	if len(preserved) > 0 {
		b.WriteString("# Security profile directives (preserved)\n")
		pKeys := make([]string, 0, len(preserved))
		for k := range preserved {
			pKeys = append(pKeys, k)
		}
		sort.Strings(pKeys)
		for _, k := range pKeys {
			fmt.Fprintf(&b, "%s = %s\n", k, preserved[k])
		}
	}
	eKeys := make([]string, 0, len(editable))
	for k := range editable {
		eKeys = append(eKeys, k)
	}
	sort.Strings(eKeys)
	for _, k := range eKeys {
		fmt.Fprintf(&b, "%s = %s\n", k, editable[k])
	}
	return b.String(), nil
}

// GetSiteIni returns the editable MultiPHP INI directives for a site plus raw security-managed keys.
func (s *Service) GetSiteIni(ctx context.Context, siteID string) (map[string]string, error) {
	raw, err := s.priv.ReadIni(ctx, siteID)
	if err != nil {
		// Site may not have a custom php.ini yet; return safe defaults.
		return DefaultEditableIni(), nil
	}
	return ParseIniEditable(raw), nil
}

// UpdateSiteIni safely updates editable MultiPHP INI directives while preserving security-profile
// directives, running php.verify_ini after write, and automatically rolling back on failure.
func (s *Service) UpdateSiteIni(ctx context.Context, siteID string, updates map[string]string) (map[string]string, error) {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil || st == nil {
		return nil, fmt.Errorf("site not found: %s", siteID)
	}
	ver := "8.5"
	if st.PHPVersionID.Valid {
		if v, err := s.store.GetPHPVersion(ctx, st.PHPVersionID.Int64); err == nil && v != "" {
			ver = v
		}
	}

	// Fail-closed: if reading the existing php.ini fails, refuse to overwrite so security profile
	// directives (open_basedir, disable_functions) can NEVER be silently wiped on transient I/O errors.
	prev, readErr := s.priv.ReadIni(ctx, siteID)
	if readErr != nil {
		return nil, fmt.Errorf("read existing php.ini failed (refusing to overwrite security directives): %w", readErr)
	}
	merged, err := MergeIniPreservingSecurity(prev, updates)
	if err != nil {
		return nil, err
	}
	if err := s.priv.InstallIni(ctx, siteID, merged); err != nil {
		return nil, fmt.Errorf("install php.ini: %w", err)
	}
	// Verify INI syntax & security directives; roll back to previous php.ini on failure.
	if verifyRes, verifyErr := s.priv.VerifyIni(ctx, siteID, ver); verifyErr != nil {
		if prev != "" {
			_ = s.priv.InstallIni(ctx, siteID, prev)
		}
		return nil, fmt.Errorf("php.ini verification failed (rolled back): %w", verifyErr)
	} else if okVal, hasOK := verifyRes["ok"].(bool); hasOK && !okVal {
		if prev != "" {
			_ = s.priv.InstallIni(ctx, siteID, prev)
		}
		return nil, fmt.Errorf("php.ini verification reported errors (rolled back)")
	}

	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "php.ini_update",
			Target: siteID,
			Result: "success",
		})
	}
	return ParseIniEditable(merged), nil
}
