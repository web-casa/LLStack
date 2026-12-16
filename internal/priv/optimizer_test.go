package priv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptimizerValidationAndPlan(t *testing.T) {
	tmpRoot := t.TempDir()
	// Create remi php85 dir so auto-detection selects 85.
	if err := os.MkdirAll(filepath.Join(tmpRoot, "etc/opt/remi/php85/php.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &runtimeCfg{optimizerRoot: tmpRoot}

	// 1. Valid PHP drop-in produces safe plan
	args, _ := json.Marshal(map[string]any{
		"service": "php",
		"content": "; LLStack optimizer\nmemory_limit = 256M\nopcache.enable = 1\n",
		"reload":  false,
	})
	p, data, err := opOptimizerApply(cfg, args)
	if err != nil {
		t.Fatalf("opOptimizerApply php: %v", err)
	}
	m := data.(map[string]any)
	target := m["target_path"].(string)
	if !strings.HasSuffix(target, "/etc/opt/remi/php85/php.d/99-llstack-optimizer.ini") {
		t.Fatalf("unexpected target path: %q", target)
	}
	if len(p.actions) != 2 || p.actions[1].kind != actWrite {
		t.Fatalf("unexpected plan actions: %+v", p.actions)
	}

	// 2. Dangerous PHP directives (extension=, auto_prepend_file=) MUST be rejected
	badArgs, _ := json.Marshal(map[string]any{
		"service": "php",
		"content": "auto_prepend_file = /tmp/evil.php\n",
	})
	if _, _, err := opOptimizerApply(cfg, badArgs); err == nil {
		t.Fatal("expected rejection for auto_prepend_file")
	}

	// 3. Dangerous PostgreSQL directive (archive_command) MUST be rejected
	badPG, _ := json.Marshal(map[string]any{
		"service": "postgresql",
		"content": "archive_command = 'cp %p /tmp/x'\n",
	})
	if _, _, err := opOptimizerApply(cfg, badPG); err == nil {
		t.Fatal("expected rejection for postgresql archive_command")
	}

	// 4. Dangerous MariaDB directive (!includedir / plugin_load) MUST be rejected
	badDB, _ := json.Marshal(map[string]any{
		"service": "mariadb",
		"content": "[mysqld]\nplugin_load = ha_evil.so\n",
	})
	if _, _, err := opOptimizerApply(cfg, badDB); err == nil {
		t.Fatal("expected rejection for mariadb plugin_load")
	}

	// 5. Shell metacharacter in value MUST be rejected
	badVal, _ := json.Marshal(map[string]any{
		"service": "redis",
		"content": "maxmemory $(id)\n",
	})
	if _, _, err := opOptimizerApply(cfg, badVal); err == nil {
		t.Fatal("expected rejection for shell metacharacter")
	}

	// 6. Empty content plans removal (rollback to baseline)
	rmArgs, _ := json.Marshal(map[string]any{
		"service": "php",
		"content": "",
	})
	pRm, dataRm, err := opOptimizerApply(cfg, rmArgs)
	if err != nil {
		t.Fatalf("empty rollback plan failed: %v", err)
	}
	if !dataRm.(map[string]any)["removed"].(bool) || len(pRm.actions) != 1 || pRm.actions[0].kind != actRemove {
		t.Fatalf("expected remove plan, got %+v %+v", pRm, dataRm)
	}

	// 7. Read non-existent target returns exists=false
	rdArgs, _ := json.Marshal(map[string]any{"service": "litehttpd"})
	_, rdData, err := opOptimizerRead(cfg, rdArgs)
	if err != nil {
		t.Fatalf("opOptimizerRead: %v", err)
	}
	if rdData.(map[string]any)["exists"].(bool) {
		t.Fatalf("expected exists=false, got %+v", rdData)
	}
}
