package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const maxOptimizerContentBytes = 16 << 10

var (
	reOptPHPVer   = regexp.MustCompile(`^8[0-9]$`)
	reOptSafeVal  = regexp.MustCompile(`^[a-zA-Z0-9._/:+-]+$`)
	reOptKVEquals = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)\s*=\s*(.+)$`)
	reOptKVSpace  = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)\s+(.+)$`)
)

// Strict per-service allowlisted directives that llstack-priv will ever write.
// Any unknown key (e.g. extension=, auto_prepend_file=, shared_preload_libraries=,
// archive_command=, loadmodule, !include, etc.) is unconditionally rejected.
var allowedOptimizerKeys = map[string]map[string]bool{
	"php": {
		"memory_limit":                      true,
		"max_execution_time":                true,
		"max_input_time":                    true,
		"max_input_vars":                    true,
		"upload_max_filesize":               true,
		"post_max_size":                     true,
		"realpath_cache_size":               true,
		"realpath_cache_ttl":                true,
		"opcache.enable":                    true,
		"opcache.memory_consumption":        true,
		"opcache.interned_strings_buffer":   true,
		"opcache.max_accelerated_files":     true,
		"opcache.validate_timestamps":       true,
		"opcache.revalidate_freq":           true,
		"opcache.jit":                       true,
		"opcache.jit_buffer_size":           true,
	},
	"mariadb": {
		"innodb_buffer_pool_size":        true,
		"innodb_buffer_pool_instances":   true,
		"innodb_log_file_size":           true,
		"innodb_log_buffer_size":         true,
		"innodb_flush_log_at_trx_commit": true,
		"innodb_flush_method":            true,
		"innodb_io_capacity":             true,
		"innodb_io_capacity_max":         true,
		"max_connections":                true,
		"table_open_cache":               true,
		"table_definition_cache":         true,
		"tmp_table_size":                 true,
		"max_heap_table_size":            true,
		"thread_cache_size":              true,
		"join_buffer_size":               true,
		"sort_buffer_size":               true,
		"slow_query_log":                 true,
		"long_query_time":                true,
	},
	"postgresql": {
		"shared_buffers":               true,
		"effective_cache_size":         true,
		"work_mem":                     true,
		"maintenance_work_mem":         true,
		"max_connections":              true,
		"max_worker_processes":         true,
		"max_parallel_workers":         true,
		"max_parallel_workers_per_gather": true,
		"checkpoint_completion_target": true,
		"wal_buffers":                  true,
		"default_statistics_target":    true,
		"random_page_cost":             true,
		"effective_io_concurrency":     true,
		"min_wal_size":                 true,
		"max_wal_size":                 true,
	},
	"redis": {
		"maxmemory":             true,
		"maxmemory-policy":      true,
		"tcp-backlog":           true,
		"timeout":               true,
		"tcp-keepalive":         true,
		"hz":                    true,
		"lazyfree-lazy-eviction": true,
		"lazyfree-lazy-expire":   true,
		"lazyfree-lazy-server-del": true,
		"activedefrag":          true,
	},
	"litehttpd": {
		"maxConnections":         true,
		"maxSSLConnections":      true,
		"connTimeout":            true,
		"maxKeepAliveReq":        true,
		"keepAliveTimeout":       true,
		"enableGzipCompress":     true,
		"gzipCompressLevel":      true,
		"enableBrCompress":       true,
		"brStaticCompressLevel":  true,
		"enableZstdCompress":      true,
		"zstdCompressLevel":       true,
		"zstdAutoUpdateStatic":    true,
		"zstdStaticCompressLevel": true,
		"maxCachedFileSize":       true,
		"totalInMemCacheSize":    true,
		"maxMMapFileSize":        true,
		"totalMMapCacheSize":     true,
		"lsapiMaxChildren":       true,
		"lsapiMaxIdle":           true,
	},
}

func resolveOptimizerTarget(cfg *runtimeCfg, service, phpVer string) (string, string, error) {
	root := ""
	if cfg != nil && cfg.optimizerRoot != "" {
		root = strings.TrimRight(filepath.ToSlash(cfg.optimizerRoot), "/")
	}
	joinRoot := func(abs string) string {
		if root == "" {
			return abs
		}
		return root + abs
	}

	switch service {
	case "php":
		ver := strings.TrimSpace(phpVer)
		if ver == "" {
			ver = detectActiveRemiPHPDir(joinRoot)
		}
		if !reOptPHPVer.MatchString(ver) {
			return "", "", fmt.Errorf("invalid php_version %q (expected 80..86)", ver)
		}
		return joinRoot(fmt.Sprintf("/etc/opt/remi/php%s/php.d/99-llstack-optimizer.ini", ver)), "", nil
	case "mariadb":
		return joinRoot("/etc/my.cnf.d/99-llstack-optimizer.cnf"), "mariadb.service", nil
	case "postgresql":
		pgData := joinRoot("/var/lib/pgsql/data")
		if st, err := os.Stat(pgData); err == nil && st.IsDir() {
			return path.Join(pgData, "conf.d/99-llstack-optimizer.conf"), "postgresql.service", nil
		}
		return joinRoot("/etc/llstack/postgresql-optimizer.conf"), "postgresql.service", nil
	case "redis":
		return joinRoot("/etc/llstack/redis-optimizer.conf"), "", nil
	case "litehttpd":
		return joinRoot("/etc/llstack/litehttpd-optimizer.conf"), "", nil
	default:
		return "", "", fmt.Errorf("unsupported optimizer service %q", service)
	}
}

func detectActiveRemiPHPDir(joinRoot func(string) string) string {
	for _, ver := range []string{"85", "86", "84", "83", "82", "81", "80"} {
		dir := joinRoot(fmt.Sprintf("/etc/opt/remi/php%s/php.d", ver))
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return ver
		}
	}
	return "85"
}

// ValidateOptimizerContent checks that every directive in content is on the
// strict per-service allowlist and contains no dangerous or shell characters.
func ValidateOptimizerContent(service, content string) error {
	allowed, ok := allowedOptimizerKeys[service]
	if !ok {
		return fmt.Errorf("unsupported optimizer service %q", service)
	}
	if len(content) > maxOptimizerContentBytes {
		return fmt.Errorf("optimizer content exceeds %d bytes", maxOptimizerContentBytes)
	}
	if strings.ContainsRune(content, 0) {
		return errors.New("optimizer content contains NUL byte")
	}
	if strings.Contains(content, "$(") || strings.Contains(content, "`") {
		return errors.New("optimizer content contains forbidden shell metacharacters")
	}

	lines := strings.Split(content, "\n")
	for idx, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if service == "mariadb" && line == "[mysqld]" {
			continue
		}

		var key, val string
		switch service {
		case "php", "mariadb", "postgresql":
			m := reOptKVEquals.FindStringSubmatch(line)
			if m == nil {
				return fmt.Errorf("line %d: expected key = value syntax", idx+1)
			}
			key, val = strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
			// Strip optional single quotes around safe scalar values (PostgreSQL style).
			if service == "postgresql" && len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
				val = val[1 : len(val)-1]
			}
		case "redis", "litehttpd":
			m := reOptKVSpace.FindStringSubmatch(line)
			if m == nil {
				return fmt.Errorf("line %d: expected 'key value' syntax", idx+1)
			}
			key, val = strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
		}

		if !allowed[key] {
			return fmt.Errorf("line %d: directive %q is not in allowlist for service %q", idx+1, key, service)
		}
		if !reOptSafeVal.MatchString(val) || len(val) > 64 {
			return fmt.Errorf("line %d: invalid value %q for directive %q", idx+1, val, key)
		}
	}
	return nil
}

func opOptimizerRead(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Service    string `json:"service"`
		PHPVersion string `json:"php_version,omitempty"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("optimizer.read: %w", err)
	}
	target, _, err := resolveOptimizerTarget(cfg, a.Service, a.PHPVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("optimizer.read: %w", err)
	}
	data, readErr := os.ReadFile(target)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return &plan{}, map[string]any{
				"service":     a.Service,
				"target_path": target,
				"exists":      false,
				"content":     "",
			}, nil
		}
		return nil, nil, fmt.Errorf("optimizer.read: %w", readErr)
	}
	if len(data) > maxOptimizerContentBytes {
		return nil, nil, fmt.Errorf("optimizer.read: %s exceeds %d byte limit (refusing truncated snapshot)", target, maxOptimizerContentBytes)
	}
	return &plan{}, map[string]any{
		"service":     a.Service,
		"target_path": target,
		"exists":      true,
		"content":     string(data),
	}, nil
}

func opOptimizerApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Service    string `json:"service"`
		PHPVersion string `json:"php_version,omitempty"`
		Content    string `json:"content"`
		Reload     bool   `json:"reload"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("optimizer.apply: %w", err)
	}
	target, systemdUnit, err := resolveOptimizerTarget(cfg, a.Service, a.PHPVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("optimizer.apply: %w", err)
	}
	trimmed := strings.TrimSpace(a.Content)
	p := &plan{}
	removed := false
	if trimmed == "" {
		// Empty content removes the drop-in file cleanly (used during rollback to baseline).
		p.remove(target)
		removed = true
	} else {
		if err := ValidateOptimizerContent(a.Service, a.Content); err != nil {
			return nil, nil, fmt.Errorf("optimizer.apply: %w", err)
		}
		content := a.Content
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		p.mkdir(path.Dir(target))
		p.write(fileWrite{path: target, content: content, mode: 0o644})
	}

	reloaded := false
	if a.Reload && (cfg == nil || cfg.optimizerRoot == "") {
		if systemdUnit != "" {
			systemctl, _ := bin("systemctl")
			if exec.Command(systemctl, "is-active", "--quiet", systemdUnit).Run() == nil {
				if systemdUnit == "postgresql.service" {
					p.exec(systemctl, "reload", systemdUnit)
				} else {
					p.exec(systemctl, "reload-or-restart", systemdUnit)
				}
				reloaded = true
			}
		} else if a.Service == "litehttpd" {
			lswsctrl, _ := bin("lswsctrl")
			if _, stErr := os.Stat(lswsctrl); stErr == nil {
				p.exec(lswsctrl, "reload")
				reloaded = true
			}
		}
	}

	return p, map[string]any{
		"service":     a.Service,
		"target_path": target,
		"removed":     removed,
		"reloaded":    reloaded,
	}, nil
}
