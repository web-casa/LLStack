//go:build linux

package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	wpMaxConfigBytes = 256 << 10
	wpMaxHeaderBytes = 8 << 10
	wpMaxScanEntries = 200
)

var (
	reWPVersionLine   = regexp.MustCompile(`\$wp_version\s*=\s*['"]([0-9a-zA-Z._-]+)['"]`)
	reWPPrefixLine    = regexp.MustCompile(`\$table_prefix\s*=\s*['"]([a-zA-Z0-9_]+)['"]`)
	reWPDebugTrue     = regexp.MustCompile(`(?i)define\s*\(\s*['"]WP_DEBUG['"]\s*,\s*true\s*\)`)
	reWPDisallowEdit  = regexp.MustCompile(`(?i)define\s*\(\s*['"]DISALLOW_FILE_EDIT['"]\s*,\s*true\s*\)`)
	reWPRedisPath     = regexp.MustCompile(`(?i)define\s*\(\s*['"]WP_REDIS_PATH['"]\s*,\s*['"]([^'"]+)['"]\s*\)`)
	reWPPluginName    = regexp.MustCompile(`(?im)^\s*\*?\s*Plugin Name:\s*(.+)$`)
	reWPThemeName     = regexp.MustCompile(`(?im)^\s*\*?\s*Theme Name:\s*(.+)$`)
	reWPHeaderVersion = regexp.MustCompile(`(?im)^\s*\*?\s*Version:\s*([0-9a-zA-Z._-]+)`)
)

const (
	wpHardenBeginMarker = "# BEGIN LLStack WP Hardening"
	wpHardenEndMarker   = "# END LLStack WP Hardening"
	wpRedisBeginMarker  = "// BEGIN LLStack Redis Cache"
	wpRedisEndMarker    = "// END LLStack Redis Cache"
)

const wpHardeningHtaccessBlock = `# BEGIN LLStack WP Hardening
Options -Indexes
<Files "wp-config.php">
    Require all denied
</Files>
<Files "xmlrpc.php">
    Require all denied
</Files>
<FilesMatch "^\.(env|git|htaccess)">
    Require all denied
</FilesMatch>
# END LLStack WP Hardening
`

const wpUploadsNoPHPHtaccess = `# Managed by LLStack WordPress Hardening
<FilesMatch "\.(?i:php|phtml|phar|php[3-8])$">
    Require all denied
</FilesMatch>
`

func resolveWPCLI() string {
	for _, cand := range []string{"/usr/local/bin/wp", "/usr/bin/wp"} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

// buildSitePHPPath builds a sanitized PATH that puts installed REMI PHP CLIs ahead
// of system PATH so wp-cli runs on the site's modern PHP 8.x runtime.
func buildSitePHPPath(cfg *runtimeCfg, siteID string) string {
	dirs := []string{}
	if cfg != nil && cfg.registry != nil {
		if entry, ok := cfg.registry.Get(siteID); ok && entry.PHPVersion != "" {
			short := strings.ReplaceAll(entry.PHPVersion, ".", "")
			cand := fmt.Sprintf("/opt/remi/php%s/root/usr/bin", short)
			if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
				dirs = append(dirs, cand)
			}
		}
	}
	for _, ver := range []string{"85", "84", "86", "83", "82", "81", "80"} {
		cand := fmt.Sprintf("/opt/remi/php%s/root/usr/bin", ver)
		if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
			dirs = append(dirs, cand)
		}
	}
	dirs = append(dirs, "/usr/local/bin", "/usr/bin", "/bin")
	return strings.Join(dirs, ":")
}

func runWPCLIAsSiteUser(ctx context.Context, cfg *runtimeCfg, siteID, wpBin string, argv []string, stdinData string) ([]byte, []byte, int, error) {
	uid, gid, err := lookupSiteUIDGID(siteID)
	if err != nil {
		return nil, nil, -1, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, siteID, "home")
	siteTmp := filepath.Join(cfg.sitesRoot, siteID, "tmp")

	runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	fullArgv := append([]string{"--path=" + siteHome, "--no-color"}, argv...)
	cmd := exec.CommandContext(runCtx, wpBin, fullArgv...)
	cmd.Dir = siteHome
	if stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	}
	cmd.Env = []string{
		"PATH=" + buildSitePHPPath(cfg, siteID),
		"LANG=C.UTF-8",
		"HOME=" + siteHome,
		"TMPDIR=" + siteTmp,
		"WP_CLI_CACHE_DIR=" + filepath.Join(siteTmp, "wp-cli-cache"),
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGTERM,
	}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	stdout := &cappedBuffer{limit: litehttpdOutLimit, onOverflow: cancel}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err = cmd.Run()
	if stdout.overflowed {
		return stdout.buf.Bytes(), stderr.buf.Bytes(), -1, fmt.Errorf("wp-cli output exceeded %d bytes", litehttpdOutLimit)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.buf.Bytes(), stderr.buf.Bytes(), ee.ExitCode(), nil
		}
		return stdout.buf.Bytes(), stderr.buf.Bytes(), -1, err
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), 0, nil
}

// runWPScan inspects a site's document root strictly through Go 1.27 os.OpenRoot
// (preventing symlink escapes) and returns WordPress version, config posture,
// installed plugins/themes, and .htaccess hardening status without requiring wp-cli.
func runWPScan(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateWPScan(cfg, raw)
	if err != nil {
		return nil, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, args.Site, "home")
	root, err := os.OpenRoot(siteHome)
	if err != nil {
		return nil, fmt.Errorf("wp.scan open root: %w", err)
	}
	defer root.Close()

	res := map[string]any{
		"site":             args.Site,
		"wp_path":          siteHome,
		"detected":         false,
		"wp_cli_available": resolveWPCLI() != "",
		"plugins":          []map[string]any{},
		"themes":           []map[string]any{},
	}

	cfgBytes, cfgMode, cfgErr := readRootFileLimited(root, "wp-config.php", wpMaxConfigBytes)
	verBytes, _, verErr := readRootFileLimited(root, "wp-includes/version.php", wpMaxHeaderBytes)
	if cfgErr != nil && verErr != nil {
		return res, nil
	}
	res["detected"] = true

	wpVersion := ""
	if verErr == nil {
		if m := reWPVersionLine.FindSubmatch(verBytes); m != nil {
			wpVersion = string(m[1])
		}
	}
	res["wp_version"] = wpVersion

	tablePrefix := "wp_"
	wpDebug := false
	disallowEdit := false
	redisPath := ""
	cfgPermsOK := false
	if cfgErr == nil {
		cfgStr := string(cfgBytes)
		if m := reWPPrefixLine.FindStringSubmatch(cfgStr); m != nil {
			tablePrefix = m[1]
		}
		wpDebug = reWPDebugTrue.MatchString(cfgStr)
		disallowEdit = reWPDisallowEdit.MatchString(cfgStr)
		if m := reWPRedisPath.FindStringSubmatch(cfgStr); m != nil {
			redisPath = m[1]
		}
		cfgPermsOK = (cfgMode.Perm() &^ 0o640) == 0
	}

	res["table_prefix"] = tablePrefix
	res["wp_debug"] = wpDebug
	res["disallow_file_edit"] = disallowEdit
	res["wp_config_mode"] = fmt.Sprintf("%04o", cfgMode.Perm())
	res["wp_config_perms_ok"] = cfgPermsOK
	res["redis_cache_configured"] = redisPath != ""
	res["redis_socket_path"] = redisPath

	readmeExists := rootFileExists(root, "readme.html") || rootFileExists(root, "license.txt") || rootFileExists(root, "wp-config-sample.php")
	res["readme_exists"] = readmeExists

	htBytes, _, htErr := readRootFileLimited(root, ".htaccess", wpMaxConfigBytes)
	htActive := ""
	if htErr == nil {
		htActive = stripHtaccessComments(string(htBytes))
	}
	res["htaccess_exists"] = htErr == nil
	res["htaccess_protects_wp_config"] = hasFilesDenyBlock(htActive, "wp-config.php")
	res["htaccess_blocks_xmlrpc"] = hasFilesDenyBlock(htActive, "xmlrpc.php")
	res["htaccess_disables_indexes"] = hasOptionsNoIndexes(htActive)

	upHtBytes, _, upErr := readRootFileLimited(root, "wp-content/uploads/.htaccess", 32<<10)
	upActive := ""
	if upErr == nil {
		upActive = strings.ToLower(stripHtaccessComments(string(upHtBytes)))
	}
	res["uploads_no_php"] = upErr == nil && strings.Contains(upActive, "php") && (strings.Contains(upActive, "require all denied") || strings.Contains(upActive, "deny from all"))

	res["plugins"] = scanWPPlugins(root)
	res["themes"] = scanWPThemes(root)

	// Optional enrichment when wp-cli is installed (graceful best-effort).
	if wpBin := resolveWPCLI(); wpBin != "" {
		if stdout, _, code, err := runWPCLIAsSiteUser(ctx, cfg, args.Site, wpBin, []string{"option", "get", "siteurl"}, ""); err == nil && code == 0 {
			res["site_url"] = strings.TrimSpace(string(stdout))
		}
	}
	return res, nil
}

func runWPAction(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, argv, err := validateWPAction(cfg, raw)
	if err != nil {
		return nil, err
	}
	wpBin := resolveWPCLI()
	if wpBin == "" {
		return nil, errors.New("wp.action: wp-cli is not installed on this server (/usr/local/bin/wp or /usr/bin/wp)")
	}
	stdinData := ""
	if args.Action == "user_password" {
		stdinData = args.Password
	}
	stdout, stderr, exitCode, err := runWPCLIAsSiteUser(ctx, cfg, args.Site, wpBin, argv, stdinData)
	if err != nil {
		return nil, fmt.Errorf("wp.action exec: %w", err)
	}
	if exitCode != 0 {
		return nil, fmt.Errorf("wp-cli exited %d: %s", exitCode, strings.TrimSpace(string(stderr)))
	}
	out := map[string]any{
		"site":      args.Site,
		"action":    args.Action,
		"exit_code": exitCode,
		"raw":       strings.TrimSpace(string(stdout)),
	}
	if len(bytes.TrimSpace(stdout)) > 0 {
		var parsed any
		if json.Unmarshal(stdout, &parsed) == nil {
			out["data"] = parsed
		}
	}
	return out, nil
}

func runWPHarden(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateWPHarden(cfg, raw)
	if err != nil {
		return nil, err
	}
	uid, gid, err := lookupSiteUIDGID(args.Site)
	if err != nil {
		return nil, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, args.Site, "home")
	root, err := os.OpenRoot(siteHome)
	if err != nil {
		return nil, fmt.Errorf("wp.harden open root: %w", err)
	}
	defer root.Close()

	applied := []string{}
	for _, act := range args.Actions {
		switch act {
		case "wp_config_perms":
			f, err := root.OpenFile("wp-config.php", os.O_RDONLY, 0)
			if err != nil {
				return nil, fmt.Errorf("wp.harden wp_config_perms: %w", err)
			}
			cErr := f.Chmod(0o640)
			oErr := f.Chown(int(uid), int(gid))
			_ = f.Close()
			if cErr != nil {
				return nil, fmt.Errorf("wp.harden chmod wp-config.php: %w", cErr)
			}
			if oErr != nil {
				return nil, fmt.Errorf("wp.harden chown wp-config.php: %w", oErr)
			}
			applied = append(applied, act)

		case "disallow_file_edit":
			if err := mutateWPConfigInRoot(root, uid, gid, func(src string) string {
				return upsertWPDefine(src, "DISALLOW_FILE_EDIT", "true")
			}); err != nil {
				return nil, fmt.Errorf("wp.harden disallow_file_edit: %w", err)
			}
			applied = append(applied, act)

		case "disable_wp_debug":
			if err := mutateWPConfigInRoot(root, uid, gid, func(src string) string {
				s := upsertWPDefine(src, "WP_DEBUG", "false")
				return upsertWPDefine(s, "WP_DEBUG_DISPLAY", "false")
			}); err != nil {
				return nil, fmt.Errorf("wp.harden disable_wp_debug: %w", err)
			}
			applied = append(applied, act)

		case "remove_readme":
			for _, f := range []string{"readme.html", "license.txt", "wp-config-sample.php"} {
				if rmErr := root.Remove(f); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					return nil, fmt.Errorf("wp.harden remove %s: %w", f, rmErr)
				}
			}
			applied = append(applied, act)

		case "htaccess_hardening":
			curBytes, _, _ := readRootFileLimited(root, ".htaccess", wpMaxConfigBytes)
			updated := upsertManagedBlock(string(curBytes), wpHardenBeginMarker, wpHardenEndMarker, wpHardeningHtaccessBlock)
			// Always audit hardened .htaccess through litehttpd-audit --strict before atomic install!
			htPayload, _ := json.Marshal(map[string]any{
				"site":    args.Site,
				"content": updated,
				"strict":  true,
			})
			if _, err := runLitehttpdHtaccessUpdate(ctx, cfg, htPayload); err != nil {
				return nil, fmt.Errorf("wp.harden htaccess_hardening: %w", err)
			}
			applied = append(applied, act)

		case "uploads_no_php":
			if err := ensureRootSubdir(root, "wp-content", uid, gid); err != nil {
				return nil, fmt.Errorf("wp.harden uploads_no_php: %w", err)
			}
			if err := ensureRootSubdir(root, "wp-content/uploads", uid, gid); err != nil {
				return nil, fmt.Errorf("wp.harden uploads_no_php: %w", err)
			}
			if err := writeFileAtomicallyInRoot(root, "wp-content/uploads/.htaccess", []byte(wpUploadsNoPHPHtaccess), 0o644, uid, gid); err != nil {
				return nil, fmt.Errorf("wp.harden uploads_no_php write: %w", err)
			}
			applied = append(applied, act)

		case "redis_cache":
			block := fmt.Sprintf("%s\ndefine('WP_REDIS_SCHEME', 'unix');\ndefine('WP_REDIS_PATH', '%s');\ndefine('WP_REDIS_PASSWORD', '%s');\ndefine('WP_REDIS_PREFIX', '%s:');\ndefine('WP_CACHE', true);\n%s\n",
				wpRedisBeginMarker, args.RedisSocket, args.RedisPassword, args.Site, wpRedisEndMarker)
			if err := mutateWPConfigInRoot(root, uid, gid, func(src string) string {
				return upsertManagedWPConfigBlock(src, wpRedisBeginMarker, wpRedisEndMarker, block)
			}); err != nil {
				return nil, fmt.Errorf("wp.harden redis_cache: %w", err)
			}
			applied = append(applied, act)
		}
	}

	return map[string]any{
		"site":    args.Site,
		"applied": applied,
	}, nil
}

func readRootFileLimited(root *os.Root, name string, limit int64) ([]byte, fs.FileMode, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, 0, err
	}
	return b, fi.Mode(), nil
}

func rootFileExists(root *os.Root, name string) bool {
	fi, err := root.Stat(name)
	return err == nil && fi.Mode().IsRegular()
}

func ensureRootSubdir(root *os.Root, rel string, uid, gid uint32) error {
	if fi, err := root.Stat(rel); err == nil {
		if fi.IsDir() {
			return nil
		}
		return fmt.Errorf("%s exists and is not a directory", rel)
	}
	if err := root.Mkdir(rel, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Chown(int(uid), int(gid)); err != nil {
		return fmt.Errorf("chown %s: %w", rel, err)
	}
	// llstack-priv.service runs with UMask=0077; explicitly chmod 0755 so LiteHTTPD (nobody) can traverse uploads/media dirs.
	if err := d.Chmod(0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", rel, err)
	}
	return nil
}

func writeFileAtomicallyInRoot(root *os.Root, relPath string, content []byte, mode os.FileMode, uid, gid uint32) error {
	dir := filepath.Dir(relPath)
	base := filepath.Base(relPath)
	tmpName := fmt.Sprintf(".%s.llstack-%d.tmp", base, time.Now().UnixNano())
	if dir != "." && dir != "" {
		tmpName = filepath.Join(dir, tmpName)
	}
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	// Chown BEFORE atomic Rename so the replaced file is never transiently owned by root:root.
	if err := f.Chown(int(uid), int(gid)); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if err := root.Rename(tmpName, relPath); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	return nil
}

func stripHtaccessComments(src string) string {
	var sb strings.Builder
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		sb.WriteString(trim)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func hasFilesDenyBlock(activeSrc, filename string) bool {
	lower := strings.ToLower(activeSrc)
	target := strings.ToLower(filename)
	reBlock := regexp.MustCompile(`(?is)<files(?:match)?\s+[^>]*` + regexp.QuoteMeta(target) + `[^>]*>(.*?)</files(?:match)?>`)
	for _, m := range reBlock.FindAllStringSubmatch(lower, -1) {
		body := m[1]
		if strings.Contains(body, "require all denied") || strings.Contains(body, "deny from all") {
			return true
		}
	}
	return false
}

func hasOptionsNoIndexes(activeSrc string) bool {
	for _, line := range strings.Split(activeSrc, "\n") {
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) >= 2 && fields[0] == "options" {
			for _, f := range fields[1:] {
				if f == "-indexes" {
					return true
				}
			}
		}
	}
	return false
}

func mutateWPConfigInRoot(root *os.Root, uid, gid uint32, fn func(string) string) error {
	raw, _, err := readRootFileLimited(root, "wp-config.php", wpMaxConfigBytes)
	if err != nil {
		return err
	}
	updated := fn(string(raw))
	return writeFileAtomicallyInRoot(root, "wp-config.php", []byte(updated), 0o640, uid, gid)
}

func upsertWPDefine(src, name, phpExpr string) string {
	re := regexp.MustCompile(`(?im)define\s*\(\s*['"]` + regexp.QuoteMeta(name) + `['"]\s*,\s*[^)]*\)\s*;`)
	replacement := fmt.Sprintf("define('%s', %s);", name, phpExpr)
	if re.MatchString(src) {
		return re.ReplaceAllString(src, replacement)
	}
	return insertBeforeWPSettings(src, replacement+"\n")
}

func upsertManagedWPConfigBlock(src, begin, end, block string) string {
	startIdx := strings.Index(src, begin)
	endIdx := strings.Index(src, end)
	if startIdx >= 0 && endIdx > startIdx {
		after := endIdx + len(end)
		if after < len(src) && src[after] == '\n' {
			after++
		}
		return src[:startIdx] + block + src[after:]
	}
	return insertBeforeWPSettings(src, block)
}

func insertBeforeWPSettings(src, snippet string) string {
	markers := []string{
		"/* That's all, stop editing!",
		"require_once ABSPATH . 'wp-settings.php';",
		`require_once(ABSPATH . 'wp-settings.php');`,
	}
	for _, m := range markers {
		if idx := strings.Index(src, m); idx >= 0 {
			return src[:idx] + snippet + "\n" + src[idx:]
		}
	}
	if !strings.HasSuffix(src, "\n") {
		src += "\n"
	}
	return src + "\n" + snippet
}

func upsertManagedBlock(src, begin, end, block string) string {
	startIdx := strings.Index(src, begin)
	endIdx := strings.Index(src, end)
	if startIdx >= 0 && endIdx > startIdx {
		after := endIdx + len(end)
		if after < len(src) && src[after] == '\n' {
			after++
		}
		return src[:startIdx] + block + src[after:]
	}
	if strings.TrimSpace(src) == "" {
		return block
	}
	return block + "\n" + src
}

func scanWPPlugins(root *os.Root) []map[string]any {
	out := []map[string]any{}
	dir, err := root.Open("wp-content/plugins")
	if err != nil {
		return out
	}
	defer dir.Close()
	entries, err := dir.ReadDir(wpMaxScanEntries)
	if err != nil {
		return out
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "index.php" {
			continue
		}
		var slug, title, ver string
		if e.IsDir() {
			slug = name
			// Check <slug>/<slug>.php first, then any top-level .php in <slug>/.
			subDir, err := root.Open("wp-content/plugins/" + slug)
			if err != nil {
				continue
			}
			subFiles, _ := subDir.ReadDir(32)
			_ = subDir.Close()
			candidates := []string{slug + ".php"}
			for _, sf := range subFiles {
				if !sf.IsDir() && strings.HasSuffix(sf.Name(), ".php") && sf.Name() != slug+".php" {
					candidates = append(candidates, sf.Name())
				}
			}
			for _, c := range candidates {
				hdr, _, err := readRootFileLimited(root, "wp-content/plugins/"+slug+"/"+c, wpMaxHeaderBytes)
				if err != nil {
					continue
				}
				if m := reWPPluginName.FindSubmatch(hdr); m != nil {
					title = strings.TrimSpace(string(m[1]))
					if vm := reWPHeaderVersion.FindSubmatch(hdr); vm != nil {
						ver = strings.TrimSpace(string(vm[1]))
					}
					break
				}
			}
		} else if strings.HasSuffix(name, ".php") {
			slug = strings.TrimSuffix(name, ".php")
			hdr, _, err := readRootFileLimited(root, "wp-content/plugins/"+name, wpMaxHeaderBytes)
			if err == nil {
				if m := reWPPluginName.FindSubmatch(hdr); m != nil {
					title = strings.TrimSpace(string(m[1]))
					if vm := reWPHeaderVersion.FindSubmatch(hdr); vm != nil {
						ver = strings.TrimSpace(string(vm[1]))
					}
				}
			}
		} else {
			continue
		}
		if title == "" {
			title = slug
		}
		out = append(out, map[string]any{
			"slug":    slug,
			"name":    title,
			"version": ver,
		})
	}
	return out
}

func scanWPThemes(root *os.Root) []map[string]any {
	out := []map[string]any{}
	dir, err := root.Open("wp-content/themes")
	if err != nil {
		return out
	}
	defer dir.Close()
	entries, err := dir.ReadDir(wpMaxScanEntries)
	if err != nil {
		return out
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		slug := e.Name()
		hdr, _, err := readRootFileLimited(root, "wp-content/themes/"+slug+"/style.css", wpMaxHeaderBytes)
		if err != nil {
			continue
		}
		title := slug
		ver := ""
		if m := reWPThemeName.FindSubmatch(hdr); m != nil {
			title = strings.TrimSpace(string(m[1]))
		}
		if vm := reWPHeaderVersion.FindSubmatch(hdr); vm != nil {
			ver = strings.TrimSpace(string(vm[1]))
		}
		out = append(out, map[string]any{
			"slug":    slug,
			"name":    title,
			"version": ver,
		})
	}
	return out
}
