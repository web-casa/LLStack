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
	"sort"
	"strconv"
	"strings"
)

var (
	reHtpasswdUser = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	reHtpasswdHash = regexp.MustCompile(`^(\$apr1\$|\$2[aby]\$|\$5\$|\$6\$)[a-zA-Z0-9./$+=_-]{16,128}$`)
	reHtpasswdFile = regexp.MustCompile(`^(\.htpasswd|htpasswd_[0-9a-f]{16})$`)
)

type htpasswdEntry struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
}

type siteHtpasswdSyncArgs struct {
	Site    string                     `json:"site"`
	Entries []htpasswdEntry            `json:"entries,omitempty"`
	Files   map[string][]htpasswdEntry `json:"files,omitempty"`
}

// runSiteHtpasswdSync writes per-path htpasswd files under /srv/llstack/sites/<site>/auth/
// (dir 0750 root:<olsWorkerGroup>, files 0640 root:<olsWorkerGroup>) using os.OpenRoot,
// pruning any stale htpasswd_* / .htpasswd files not in the desired set.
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

	desiredFiles := map[string][]htpasswdEntry{}
	if len(a.Files) > 0 {
		if len(a.Files) > 64 {
			return nil, fmt.Errorf("too many htpasswd files (max 64)")
		}
		for fname, list := range a.Files {
			if !reHtpasswdFile.MatchString(fname) {
				return nil, fmt.Errorf("invalid htpasswd filename: %q", fname)
			}
			if len(list) > 0 {
				desiredFiles[fname] = list
			}
		}
	} else if len(a.Entries) > 0 {
		desiredFiles[".htpasswd"] = a.Entries
	}

	siteDir := filepath.Join(cfg.sitesRoot, a.Site)
	authDir := filepath.Join(siteDir, "auth")

	if len(desiredFiles) == 0 {
		if root, err := os.OpenRoot(authDir); err == nil {
			if dirEnts, rErr := os.ReadDir(authDir); rErr == nil {
				for _, de := range dirEnts {
					if !de.IsDir() && reHtpasswdFile.MatchString(de.Name()) {
						_ = root.Remove(de.Name())
					}
				}
			}
			root.Close()
		}
		return map[string]any{"site": a.Site, "count": 0, "removed": true}, nil
	}

	rendered := make(map[string]string, len(desiredFiles))
	totalUsers := 0
	for fname, entries := range desiredFiles {
		if len(entries) > 200 {
			return nil, fmt.Errorf("too many htpasswd entries in %s (max 200)", fname)
		}
		var buf strings.Builder
		seen := map[string]bool{}
		for _, e := range entries {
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
			totalUsers++
			buf.WriteString(e.Username)
			buf.WriteByte(':')
			buf.WriteString(e.Hash)
			buf.WriteByte('\n')
		}
		rendered[fname] = buf.String()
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

	var workerGID int
	hasGID := false
	if os.Geteuid() == 0 {
		_, workerGroup := detectOLSWorker("")
		if grp, err := user.LookupGroup(workerGroup); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				workerGID = gid
				hasGID = true
				_ = os.Chown(authDir, 0, workerGID)
				_ = os.Chmod(authDir, 0o750)
			}
		}
	}

	for fname, body := range rendered {
		tmpName := fname + ".tmp"
		f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
		if err != nil {
			return nil, fmt.Errorf("open temp %s: %w", fname, err)
		}
		if _, err := f.WriteString(body); err != nil {
			f.Close()
			_ = root.Remove(tmpName)
			return nil, fmt.Errorf("write temp %s: %w", fname, err)
		}
		if err := f.Close(); err != nil {
			_ = root.Remove(tmpName)
			return nil, err
		}
		if err := root.Rename(tmpName, fname); err != nil {
			_ = root.Remove(tmpName)
			return nil, fmt.Errorf("atomic rename %s: %w", fname, err)
		}
		if hasGID {
			_ = os.Chown(filepath.Join(authDir, fname), 0, workerGID)
			_ = os.Chmod(filepath.Join(authDir, fname), 0o640)
		}
	}

	// Prune stale htpasswd files no longer in desiredFiles
	if dirEnts, rErr := os.ReadDir(authDir); rErr == nil {
		for _, de := range dirEnts {
			if !de.IsDir() && reHtpasswdFile.MatchString(de.Name()) {
				if _, keep := rendered[de.Name()]; !keep {
					_ = root.Remove(de.Name())
				}
			}
		}
	}

	return map[string]any{
		"site":  a.Site,
		"count": totalUsers,
		"files": len(rendered),
		"path":  filepath.ToSlash(authDir),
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

// runPHPExtensions lists loaded PHP modules for an allowlisted PHP version.
// Prefer the sibling CLI binary (`php -m`) because `lsphp` does not support `-m` (it prints Usage help);
// if only `lsphp` is installed, query `get_loaded_extensions()` cleanly via `lsphp -q` stdin.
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
	lsphpBin := resolveLSPHPBinary(a.PHPVersion)
	if _, err := os.Stat(lsphpBin); err != nil {
		return map[string]any{"php_version": a.PHPVersion, "installed": false, "extensions": []string{}}, nil
	}
	digits := strings.ReplaceAll(a.PHPVersion, ".", "")
	cliCandidates := []string{
		filepath.Join(filepath.Dir(lsphpBin), "php"),
		"/usr/bin/php" + digits,
	}
	var out []byte
	var err error
	usedBin := lsphpBin
	var exts []string
	for _, cand := range cliCandidates {
		if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
			cliOut, cliErr := exec.CommandContext(ctx, cand, "-m").Output()
			if cliErr == nil {
				parsed := parsePHPExtensionsOutput(string(cliOut))
				if len(parsed) > 0 {
					usedBin = cand
					exts = parsed
					break
				}
			}
		}
	}
	if len(exts) == 0 {
		cmd := exec.CommandContext(ctx, lsphpBin, "-q")
		cmd.Stdin = strings.NewReader("<?php echo implode(\"\\n\", get_loaded_extensions());\n")
		out, err = cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("php extensions query (%s) failed: %w", lsphpBin, err)
		}
		usedBin = lsphpBin
		exts = parsePHPExtensionsOutput(string(out))
	}
	return map[string]any{
		"php_version": a.PHPVersion,
		"installed":   true,
		"binary":      usedBin,
		"extensions":  exts,
	}, nil
}

func parsePHPExtensionsOutput(raw string) []string {
	seen := map[string]struct{}{}
	exts := []string{}
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "-") || strings.Contains(line, ":") {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		exts = append(exts, line)
	}
	sort.Slice(exts, func(i, j int) bool {
		return strings.ToLower(exts[i]) < strings.ToLower(exts[j])
	})
	return exts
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
	unit := fmt.Sprintf("llstack-lsphp@%s.service", a.Site)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "try-reload-or-restart", unit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return map[string]any{"site": a.Site, "unit": unit, "reset": true}, nil
}
