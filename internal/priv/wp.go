package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	reWPSlug      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	reWPUserID    = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	reWPRedisPass = regexp.MustCompile(`^[a-zA-Z0-9._-]{8,128}$`)
)

var allowedWPOptionKeys = map[string]bool{
	"blogname":            true,
	"blogdescription":     true,
	"siteurl":             true,
	"home":                true,
	"admin_email":         true,
	"users_can_register":  true,
	"default_role":        true,
	"permalink_structure": true,
	"blog_public":         true,
	"timezone_string":     true,
}

var allowedWPHardenActions = map[string]bool{
	"wp_config_perms":    true,
	"disallow_file_edit": true,
	"disable_wp_debug":   true,
	"remove_readme":      true,
	"htaccess_hardening": true,
	"uploads_no_php":     true,
	"redis_cache":        true,
}

type wpScanArgs struct {
	Site string `json:"site"`
}

type wpActionArgs struct {
	Site     string `json:"site"`
	Action   string `json:"action"`
	Key      string `json:"key,omitempty"`
	Value    string `json:"value,omitempty"`
	Slug     string `json:"slug,omitempty"`
	UserID   string `json:"user_id,omitempty"`
	Password string `json:"password,omitempty"`
	Activate bool   `json:"activate,omitempty"`
}

type wpHardenArgs struct {
	Site          string   `json:"site"`
	Actions       []string `json:"actions"`
	RedisSocket   string   `json:"redis_socket,omitempty"`
	RedisPassword string   `json:"redis_password,omitempty"`
}

func validateWPScan(cfg *runtimeCfg, raw json.RawMessage) (wpScanArgs, error) {
	var a wpScanArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("wp.scan: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("wp.scan: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("wp.scan: %w", err)
	}
	return a, nil
}

func validateWPAction(cfg *runtimeCfg, raw json.RawMessage) (wpActionArgs, []string, error) {
	var a wpActionArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, nil, fmt.Errorf("wp.action: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, nil, errors.New("wp.action: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, nil, fmt.Errorf("wp.action: %w", err)
	}

	var argv []string
	switch a.Action {
	case "option_get":
		if !allowedWPOptionKeys[a.Key] {
			return a, nil, fmt.Errorf("wp.action: option key %q is not allowlisted", a.Key)
		}
		argv = []string{"option", "get", a.Key}
	case "option_update":
		if !allowedWPOptionKeys[a.Key] {
			return a, nil, fmt.Errorf("wp.action: option key %q is not allowlisted", a.Key)
		}
		if len(a.Value) > 512 || strings.ContainsAny(a.Value, "\x00\r\n") || strings.HasPrefix(a.Value, "-") {
			return a, nil, errors.New("wp.action: invalid option value (cannot start with '-' or contain control chars)")
		}
		argv = []string{"option", "update", a.Key, a.Value}
	case "users_list":
		argv = []string{"user", "list", "--format=json", "--fields=ID,user_login,user_email,display_name,roles"}
	case "user_password":
		if !reWPUserID.MatchString(a.UserID) {
			return a, nil, errors.New("wp.action: invalid user_id")
		}
		if len(a.Password) < 12 || len(a.Password) > 128 || strings.ContainsAny(a.Password, "\x00\r\n") {
			return a, nil, errors.New("wp.action: password must be 12..128 printable characters")
		}
		// Never place passwords in argv (/proc/<pid>/cmdline); pass strictly via stdin.
		argv = []string{"eval", "wp_set_password(stream_get_contents(STDIN), (int)$args[0]);", "--", a.UserID}
	case "plugins_list":
		argv = []string{"plugin", "list", "--format=json"}
	case "plugin_install":
		if !reWPSlug.MatchString(a.Slug) {
			return a, nil, errors.New("wp.action: invalid plugin slug")
		}
		argv = []string{"plugin", "install", a.Slug}
		if a.Activate {
			argv = append(argv, "--activate")
		}
	case "plugin_activate", "plugin_deactivate", "plugin_update", "plugin_delete":
		if !reWPSlug.MatchString(a.Slug) {
			return a, nil, errors.New("wp.action: invalid plugin slug")
		}
		sub := strings.TrimPrefix(a.Action, "plugin_")
		argv = []string{"plugin", sub, a.Slug}
	case "themes_list":
		argv = []string{"theme", "list", "--format=json"}
	case "theme_install":
		if !reWPSlug.MatchString(a.Slug) {
			return a, nil, errors.New("wp.action: invalid theme slug")
		}
		argv = []string{"theme", "install", a.Slug}
		if a.Activate {
			argv = append(argv, "--activate")
		}
	case "theme_activate", "theme_update", "theme_delete":
		if !reWPSlug.MatchString(a.Slug) {
			return a, nil, errors.New("wp.action: invalid theme slug")
		}
		sub := strings.TrimPrefix(a.Action, "theme_")
		argv = []string{"theme", sub, a.Slug}
	case "maintenance_on":
		argv = []string{"maintenance-mode", "activate"}
	case "maintenance_off":
		argv = []string{"maintenance-mode", "deactivate"}
	case "cache_flush":
		argv = []string{"cache", "flush"}
	default:
		return a, nil, fmt.Errorf("wp.action: unsupported action %q", a.Action)
	}
	return a, argv, nil
}

func validateWPHarden(cfg *runtimeCfg, raw json.RawMessage) (wpHardenArgs, error) {
	var a wpHardenArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("wp.harden: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("wp.harden: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("wp.harden: %w", err)
	}
	if len(a.Actions) == 0 || len(a.Actions) > 10 {
		return a, errors.New("wp.harden: actions must contain 1..10 items")
	}
	wantRedis := false
	for _, act := range a.Actions {
		if !allowedWPHardenActions[act] {
			return a, fmt.Errorf("wp.harden: unknown action %q", act)
		}
		if act == "redis_cache" {
			wantRedis = true
		}
	}
	if wantRedis {
		expectedSock := fmt.Sprintf("/run/llstack/redis/%s/redis.sock", a.Site)
		if a.RedisSocket != expectedSock {
			return a, fmt.Errorf("wp.harden: redis_socket must be %s", expectedSock)
		}
		if !reWPRedisPass.MatchString(a.RedisPassword) {
			return a, errors.New("wp.harden: invalid redis_password format")
		}
	}
	return a, nil
}
