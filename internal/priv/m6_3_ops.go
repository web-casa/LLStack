package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	reHtpasswdUser = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	reHtpasswdHash = regexp.MustCompile(`^(\$apr1\$|\$2[aby]\$|\$5\$|\$6\$)[a-zA-Z0-9./$+=_-]{16,128}$`)
)

type htpasswdEntry struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
}

type siteHtpasswdSyncArgs struct {
	Site    string          `json:"site"`
	Entries []htpasswdEntry `json:"entries"`
}

// runSiteHtpasswdSync writes /srv/llstack/sites/<site>/auth/.htpasswd (dir 0750 root:<olsWorkerGroup>,
// file 0640 root:<olsWorkerGroup>) using os.OpenRoot. Empty entries removes .htpasswd cleanly.
func runSiteHtpasswdSync(_ context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a siteHtpasswdSyncArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("site.htpasswd_sync args: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, fmt.Errorf("invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, filepath.Join(cfg.sitesRoot, a.Site, "home")); err != nil {
		return nil, err
	}
	if len(a.Entries) > 200 {
		return nil, fmt.Errorf("too many htpasswd entries (max 200)")
	}

	siteDir := filepath.Join(cfg.sitesRoot, a.Site)
	authDir := filepath.Join(siteDir, "auth")

	if len(a.Entries) == 0 {
		if root, err := os.OpenRoot(authDir); err == nil {
			_ = root.Remove(".htpasswd")
			root.Close()
		}
		return map[string]any{"site": a.Site, "count": 0, "removed": true}, nil
	}

	var buf strings.Builder
	seen := map[string]bool{}
	for _, e := range a.Entries {
		if !reHtpasswdUser.MatchString(e.Username) {
			return nil, fmt.Errorf("invalid htpasswd username: %q", e.Username)
		}
		if !reHtpasswdHash.MatchString(e.Hash) || strings.ContainsAny(e.Hash, "\r\n:\x00") {
			return nil, fmt.Errorf("invalid htpasswd hash for %q", e.Username)
		}
		if seen[e.Username] {
			continue
		}
		seen[e.Username] = true
		buf.WriteString(e.Username)
		buf.WriteByte(':')
		buf.WriteString(e.Hash)
		buf.WriteByte('\n')
	}

	if err := os.MkdirAll(authDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir auth dir: %w", err)
	}
	if info, err := os.Lstat(authDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("auth dir is not a real directory")
	}
	root, err := os.OpenRoot(authDir)
	if err != nil {
		return nil, fmt.Errorf("open auth root: %w", err)
	}
	defer root.Close()

	const tmpName = ".htpasswd.tmp"
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open temp htpasswd: %w", err)
	}
	if _, err := f.WriteString(buf.String()); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("write temp htpasswd: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := root.Rename(tmpName, ".htpasswd"); err != nil {
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("atomic rename htpasswd: %w", err)
	}

	if os.Geteuid() == 0 {
		_, workerGroup := detectOLSWorker("")
		if grp, err := user.LookupGroup(workerGroup); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				_ = os.Chown(authDir, 0, gid)
				_ = os.Chmod(authDir, 0o750)
				_ = os.Chown(filepath.Join(authDir, ".htpasswd"), 0, gid)
				_ = os.Chmod(filepath.Join(authDir, ".htpasswd"), 0o640)
			}
		}
	}

	return map[string]any{
		"site":  a.Site,
		"count": len(seen),
		"path":  filepath.ToSlash(filepath.Join(authDir, ".htpasswd")),
	}, nil
}

type fileChmodArgs struct {
	Site string `json:"site"`
	Path string `json:"path"`
	Mode string `json:"mode"` // octal string e.g. "0644" or "755"
}

// runFileChmod applies chmod strictly inside site home/ via os.OpenRoot.
// Hard security invariant: ONLY standard permission bits 0000..0777 are allowed;
// setuid (4000), setgid (2000), and sticky (1000) bits are strictly rejected.
func runFileChmod(_ context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a fileChmodArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("file.chmod args: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, fmt.Errorf("invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, filepath.Join(cfg.sitesRoot, a.Site, "home")); err != nil {
		return nil, err
	}
	modeStr := strings.TrimSpace(a.Mode)
	if len(modeStr) < 3 || len(modeStr) > 4 {
		return nil, fmt.Errorf("mode must be 3 or 4 octal digits (0000..0777)")
	}
	parsed, err := strconv.ParseUint(modeStr, 8, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid octal mode %q", a.Mode)
	}
	if parsed > 0o777 {
		return nil, fmt.Errorf("special mode bits (setuid/setgid/sticky) are forbidden: %q", a.Mode)
	}
	rel := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(a.Path)), "/")
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		return nil, fmt.Errorf("invalid target path %q", a.Path)
	}

	homeDir := filepath.Join(cfg.sitesRoot, a.Site, "home")
	root, err := os.OpenRoot(homeDir)
	if err != nil {
		return nil, fmt.Errorf("open site home root: %w", err)
	}
	defer root.Close()

	info, err := root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("lstat target: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to chmod symlink")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open target: %w", err)
	}
	err = f.Chmod(os.FileMode(parsed))
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("chmod: %w", err)
	}

	return map[string]any{
		"site": a.Site,
		"path": rel,
		"mode": fmt.Sprintf("%04o", parsed),
	}, nil
}

type phpExtArgs struct {
	PHPVersion string `json:"php_version"`
}

// runPHPExtensions lists loaded modules of an allowlisted lsphp binary via `lsphp -m`.
func runPHPExtensions(ctx context.Context, _ *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a phpExtArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("php.extensions args: %w", err)
	}
	if !rePHPVer.MatchString(a.PHPVersion) {
		return nil, fmt.Errorf("unsupported php_version %q", a.PHPVersion)
	}
	bin := resolveLSPHPBinary(a.PHPVersion)
	if _, err := os.Stat(bin); err != nil {
		return map[string]any{"php_version": a.PHPVersion, "installed": false, "extensions": []string{}}, nil
	}
	out, err := exec.CommandContext(ctx, bin, "-m").Output()
	if err != nil {
		return nil, fmt.Errorf("lsphp -m failed: %w", err)
	}
	exts := []string{}
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		exts = append(exts, line)
	}
	return map[string]any{
		"php_version": a.PHPVersion,
		"installed":   true,
		"binary":      bin,
		"extensions":  exts,
	}, nil
}

type phpOpcacheArgs struct {
	Site string `json:"site"`
}

// runPHPOpcacheReset clears per-site PHP OPcache safely by restarting the site's isolated systemd lsphp service.
func runPHPOpcacheReset(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a phpOpcacheArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("php.opcache_reset args: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, fmt.Errorf("invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, filepath.Join(cfg.sitesRoot, a.Site, "home")); err != nil {
		return nil, err
	}
	unit := fmt.Sprintf("llstack-lsphp-%s.service", a.Site)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "try-reload-or-restart", unit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return map[string]any{"site": a.Site, "unit": unit, "reset": true}, nil
}
