package priv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWPValidatorsRejectInjection(t *testing.T) {
	cfg := testCfg()

	// Bad option key rejected
	raw, _ := json.Marshal(map[string]any{"site": "site001", "action": "option_update", "key": "active_plugins", "value": "x"})
	if _, _, err := validateWPAction(cfg, raw); err == nil {
		t.Fatal("expected non-allowlisted option key to be rejected")
	}

	// Bad slug with traversal/flags rejected
	raw, _ = json.Marshal(map[string]any{"site": "site001", "action": "plugin_install", "slug": "--exec=id"})
	if _, _, err := validateWPAction(cfg, raw); err == nil {
		t.Fatal("expected flag injection in plugin slug to be rejected")
	}

	// Unsupported arbitrary action rejected
	raw, _ = json.Marshal(map[string]any{"site": "site001", "action": "eval"})
	if _, _, err := validateWPAction(cfg, raw); err == nil {
		t.Fatal("expected eval action to be rejected")
	}

	// Valid plugin_install produces strict argv without --allow-root
	raw, _ = json.Marshal(map[string]any{"site": "site001", "action": "plugin_install", "slug": "redis-cache", "activate": true})
	_, argv, err := validateWPAction(cfg, raw)
	if err != nil {
		t.Fatalf("valid plugin_install failed: %v", err)
	}
	if strings.Join(argv, " ") != "plugin install redis-cache --activate" {
		t.Fatalf("unexpected argv: %v", argv)
	}

	// Redis harden with cross-site socket MUST be rejected!
	raw, _ = json.Marshal(map[string]any{
		"site":           "site001",
		"actions":        []string{"redis_cache"},
		"redis_socket":   "/run/llstack/redis/site002/redis.sock",
		"redis_password": "ValidPassword1234",
	})
	if _, err := validateWPHarden(cfg, raw); err == nil {
		t.Fatal("expected cross-site redis_socket to be rejected")
	}
}

func TestWPScanAndConfigMutationHelpers(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "site001", "home")
	if err := os.MkdirAll(filepath.Join(home, "wp-includes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "wp-content/plugins/contact-form-7"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "wp-content/themes/twentytwentyfive"), 0o755); err != nil {
		t.Fatal(err)
	}

	wpCfg := `<?php
define('DB_NAME', 'site001_wp');
$table_prefix = 'wp_';
define('WP_DEBUG', true);
require_once ABSPATH . 'wp-settings.php';
`
	if err := os.WriteFile(filepath.Join(home, "wp-config.php"), []byte(wpCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "wp-includes/version.php"), []byte("<?php\n$wp_version = '6.7.1';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "readme.html"), []byte("WordPress"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "wp-content/plugins/contact-form-7/wp-contact-form-7.php"),
		[]byte("<?php\n/*\nPlugin Name: Contact Form 7\nVersion: 5.9.8\n*/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "wp-content/themes/twentytwentyfive/style.css"),
		[]byte("/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.0\n*/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := testCfg()
	cfg.sitesRoot = sitesRoot
	raw, _ := json.Marshal(map[string]any{"site": "site001"})
	res, err := runWPScan(context.Background(), cfg, raw)
	if err != nil {
		t.Fatalf("runWPScan: %v", err)
	}
	if res["detected"] != true || res["wp_version"] != "6.7.1" || res["table_prefix"] != "wp_" {
		t.Fatalf("unexpected scan summary: %+v", res)
	}
	if res["wp_debug"] != true || res["disallow_file_edit"] != false || res["readme_exists"] != true || res["wp_config_perms_ok"] != false {
		t.Fatalf("unexpected security posture: %+v", res)
	}
	plugins := res["plugins"].([]map[string]any)
	if len(plugins) != 1 || plugins[0]["slug"] != "contact-form-7" || plugins[0]["version"] != "5.9.8" {
		t.Fatalf("unexpected plugins: %+v", plugins)
	}
	themes := res["themes"].([]map[string]any)
	if len(themes) != 1 || themes[0]["slug"] != "twentytwentyfive" || themes[0]["version"] != "1.0" {
		t.Fatalf("unexpected themes: %+v", themes)
	}

	// Verify idempotent config mutations
	mut := upsertWPDefine(wpCfg, "WP_DEBUG", "false")
	mut = upsertWPDefine(mut, "DISALLOW_FILE_EDIT", "true")
	if !strings.Contains(mut, "define('WP_DEBUG', false);") || !strings.Contains(mut, "define('DISALLOW_FILE_EDIT', true);") {
		t.Fatalf("unexpected mutated wp-config: %s", mut)
	}
	// Must appear before require_once ABSPATH . 'wp-settings.php'
	if strings.Index(mut, "DISALLOW_FILE_EDIT") > strings.Index(mut, "wp-settings.php") {
		t.Fatalf("DISALLOW_FILE_EDIT inserted after wp-settings.php: %s", mut)
	}
}
