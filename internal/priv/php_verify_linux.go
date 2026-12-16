//go:build linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	rePHPInfoSingle    = regexp.MustCompile(`^(PHP Version|Loaded Configuration File|Server API)\s+=>\s+(.*)$`)
	rePHPInfoDirective = regexp.MustCompile(`^(open_basedir|memory_limit|upload_max_filesize|post_max_size|max_execution_time|sys_temp_dir|session\.save_path|disable_functions)\s+=>\s+(.*?)\s+=>\s+(.*)$`)
)

// runPHPVerifyIni runs the site's actual REMI/OLS lsphp binary under the site's
// unprivileged UID sandbox (`www-<site>`) loading `/srv/llstack/sites/<site>/conf/php.ini`
// via `lsphp -q -c <ini> -i` (read-only phpinfo dump — no temp script execution needed)
// and verifies that the loaded php.ini matches the site's root-owned config.
func runPHPVerifyIni(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a struct {
		Site       string `json:"site"`
		PHPVersion string `json:"php_version"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, fmt.Errorf("php.verify_ini: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, errors.New("php.verify_ini: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, fmt.Errorf("php.verify_ini: %w", err)
	}
	if a.PHPVersion == "" {
		return nil, errors.New("php.verify_ini: php_version is required")
	}
	if !rePHPVer.MatchString(a.PHPVersion) {
		return nil, fmt.Errorf("php.verify_ini: unsupported php_version %q", a.PHPVersion)
	}
	lsphpBin := resolveLSPHPBinary(a.PHPVersion)
	if fi, err := os.Stat(lsphpBin); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("php.verify_ini: lsphp binary not installed for PHP %s (%s)", a.PHPVersion, lsphpBin)
	}

	iniPath := filepath.Join(cfg.sitesRoot, a.Site, "conf", "php.ini")
	argv := []string{"-q", "-c", iniPath, "-i"}
	stdout, stderr, exitCode, err := runAsSiteUser(ctx, a.Site, cfg.sitesRoot, lsphpBin, argv)
	if err != nil {
		return nil, fmt.Errorf("php.verify_ini exec: %w", err)
	}
	if exitCode != 0 {
		return nil, fmt.Errorf("php.verify_ini lsphp exited %d: %s", exitCode, truncateOutput(stderr))
	}
	effective := parseLsphpInfo(string(stdout))
	if effective["php_version"] == "" {
		return nil, fmt.Errorf("php.verify_ini: failed to parse phpinfo output (%s)", truncateOutput(stdout))
	}
	if filepath.Clean(effective["loaded_ini"]) != filepath.Clean(iniPath) {
		return nil, fmt.Errorf("php.verify_ini: expected loaded php.ini %q, got %q", iniPath, effective["loaded_ini"])
	}
	return map[string]any{
		"ok":          true,
		"site":        a.Site,
		"php_version": a.PHPVersion,
		"binary":      lsphpBin,
		"ini_path":    iniPath,
		"effective":   effective,
	}, nil
}

// parseLsphpInfo extracts key runtime directives from `lsphp -q -c <ini> -i` plain text output
// using anchored regexes (no hardcoded default SAPI; Master Value reflects the loaded php.ini).
func parseLsphpInfo(out string) map[string]string {
	res := map[string]string{}
	singleMap := map[string]string{
		"PHP Version":               "php_version",
		"Loaded Configuration File": "loaded_ini",
		"Server API":                "sapi",
	}
	dirMap := map[string]string{
		"open_basedir":        "open_basedir",
		"memory_limit":        "memory_limit",
		"upload_max_filesize": "upload_max_filesize",
		"post_max_size":       "post_max_size",
		"max_execution_time":  "max_execution_time",
		"sys_temp_dir":        "sys_temp_dir",
		"session.save_path":   "session_save_path",
		"disable_functions":   "disable_functions",
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if m := rePHPInfoSingle.FindStringSubmatch(line); m != nil {
			dst := singleMap[m[1]]
			val := strings.TrimSpace(m[2])
			if val != "" && (dst != "php_version" || res[dst] == "") {
				res[dst] = val
			}
			continue
		}
		if m := rePHPInfoDirective.FindStringSubmatch(line); m != nil {
			dst := dirMap[m[1]]
			val := strings.TrimSpace(m[3])
			if val == "no value" {
				val = ""
			}
			res[dst] = val
		}
	}
	return res
}
