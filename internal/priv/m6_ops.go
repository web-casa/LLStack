package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

var upgradeCheckMu sync.Mutex

type lscachePurgeArgs struct {
	Site string `json:"site"`
}

// runLSCachePurge safely purges cached files under a site's cache directory
// using os.OpenRoot so symlinks can never escape outside the site boundary.
func runLSCachePurge(_ context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a lscachePurgeArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("lscache.purge args: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, fmt.Errorf("invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, filepath.Join(cfg.sitesRoot, a.Site, "home")); err != nil {
		return nil, err
	}

	// Candidate per-site LiteHTTPD/LSCache directories (both inside site dir and standard lscache layout).
	candidates := []string{
		filepath.Join(cfg.sitesRoot, a.Site, "cache"),
		filepath.Join(cfg.sitesRoot, a.Site, "lscache"),
		filepath.Join("/var/cache/lsws", a.Site),
	}

	purgedFiles := 0
	var purgedBytes int64
	scannedDirs := 0

	for _, dir := range candidates {
		info, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("lscache stat %s: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("lscache target %s is not a real directory", dir)
		}
		scannedDirs++
		files, nbytes, err := purgeDirWithRoot(dir)
		if err != nil {
			return nil, err
		}
		purgedFiles += files
		purgedBytes += nbytes
	}

	return map[string]any{
		"site":         a.Site,
		"purged_files": purgedFiles,
		"purged_bytes": purgedBytes,
		"scanned_dirs": scannedDirs,
	}, nil
}

func purgeDirWithRoot(dir string) (int, int64, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, 0, fmt.Errorf("open cache root: %w", err)
	}
	defer root.Close()

	var files []string
	var dirs []string
	var totalBytes int64

	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." || p == ".cacheman.shm" || p == ".cacheman.lock" {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// Remove symlink entries directly without following them.
			files = append(files, p)
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if info, statErr := d.Info(); statErr == nil {
			totalBytes += info.Size()
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("walk cache root: %w", err)
	}

	removed := 0
	for _, f := range files {
		if rmErr := root.Remove(f); rmErr != nil && !os.IsNotExist(rmErr) {
			return removed, totalBytes, fmt.Errorf("remove cache entry %s: %w", f, rmErr)
		}
		removed++
	}
	// Remove empty subdirectories deepest-first.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = root.Remove(dirs[i])
	}
	return removed, totalBytes, nil
}

// runUpgradeCheck queries dnf in read-only mode (plugins disabled, bounded timeout, serialized via mutex)
// to report whether a GPG-signed llstack RPM update is available.
// dnf check-update exit codes: 0 = up-to-date, 100 = update available, other = error.
func runUpgradeCheck(ctx context.Context, _ *runtimeCfg, _ json.RawMessage) (map[string]any, error) {
	if !upgradeCheckMu.TryLock() {
		return nil, errors.New("an RPM update check is already running; please retry shortly")
	}
	defer upgradeCheckMu.Unlock()

	dnfBin := "/usr/bin/dnf"
	if _, err := os.Stat(dnfBin); err != nil {
		return map[string]any{
			"supported":        false,
			"update_available": false,
			"reason":           "dnf not available on this host",
		}, nil
	}

	cmd := exec.CommandContext(ctx, dnfBin,
		"check-update",
		"--quiet",
		"--setopt=plugins=0",
		"--setopt=timeout=15",
		"llstack",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("dnf check-update exec: %w", err)
		}
	}

	if exitCode == 0 {
		return map[string]any{
			"supported":        true,
			"update_available": false,
			"available_ver":    "",
		}, nil
	}
	if exitCode == 100 {
		ver, repo := parseDNFCheckUpdateLine(stdout.String(), "llstack")
		return map[string]any{
			"supported":        true,
			"update_available": true,
			"available_ver":    ver,
			"repo":             repo,
		}, nil
	}

	msg := strings.TrimSpace(stderr.String())
	if msg == "" {
		msg = strings.TrimSpace(stdout.String())
	}
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return nil, fmt.Errorf("dnf check-update failed (exit %d): %s", exitCode, msg)
}

func parseDNFCheckUpdateLine(output, pkgPrefix string) (version, repo string) {
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Obsoleting") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == pkgPrefix || strings.HasPrefix(fields[0], pkgPrefix+".")) {
			version = fields[1]
			if len(fields) >= 3 {
				repo = fields[2]
			}
			return version, repo
		}
	}
	return "", ""
}
