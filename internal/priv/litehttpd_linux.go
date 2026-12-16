//go:build linux

package priv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// auditStageRoot is a root-owned traverse-only directory (0711 root:root) where
// proposed .htaccess files are staged read-only (0644 root:root) for unprivileged
// litehttpd-audit validation without ever placing root-managed files inside
// tenant-writable directories (eliminates symlink/chown TOCTOU races).
const auditStageRoot = "/run/llstack/audit-stage"

func lookupSiteUIDGID(siteID string) (uint32, uint32, error) {
	pu, err := user.Lookup("www-" + siteID)
	if err != nil {
		return 0, 0, fmt.Errorf("site user www-%s not found: %w", siteID, err)
	}
	uid, err1 := strconv.Atoi(pu.Uid)
	gid, err2 := strconv.Atoi(pu.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, errors2(err1, err2)
	}
	if uid <= 0 || gid <= 0 {
		return 0, 0, errors.New("refusing uid 0 or gid 0 for site sandbox")
	}
	return uint32(uid), uint32(gid), nil
}

// ensureRootTraverseDir creates or verifies a root-owned non-symlink directory
// with exact permissions (e.g. 0711 root:root).
func ensureRootTraverseDir(dir string, perm os.FileMode) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("refusing non-directory or symlink stage root %s", dir)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && (st.Uid != 0 || st.Gid != 0) {
			return fmt.Errorf("stage root %s is not owned by root:root", dir)
		}
		if fi.Mode().Perm() != perm {
			if err := os.Chmod(dir, perm); err != nil {
				return fmt.Errorf("chmod stage root %s: %w", dir, err)
			}
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(dir, perm); err != nil {
		return fmt.Errorf("mkdir stage root %s: %w", dir, err)
	}
	if err := os.Chmod(dir, perm); err != nil {
		return fmt.Errorf("chmod stage root %s: %w", dir, err)
	}
	return nil
}

// runAsSiteUser executes an allowlisted binary dropped to the tenant site's UID/GID
// inside its own process group with a minimal sanitized environment, bounded output
// buffers (terminating the entire process group on overflow/timeout), and WaitDelay.
func runAsSiteUser(ctx context.Context, siteID, sitesRoot, binPath string, argv []string) ([]byte, []byte, int, error) {
	uid, gid, err := lookupSiteUIDGID(siteID)
	if err != nil {
		return nil, nil, -1, err
	}
	siteHome := filepath.Join(sitesRoot, siteID, "home")
	siteTmp := filepath.Join(sitesRoot, siteID, "tmp")

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, argv...)
	cmd.Dir = siteHome
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"HOME=" + siteHome,
		"TMPDIR=" + siteTmp,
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
		return stdout.buf.Bytes(), stderr.buf.Bytes(), -1, fmt.Errorf("output exceeded %d bytes limit", litehttpdOutLimit)
	}
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
			return stdout.buf.Bytes(), stderr.buf.Bytes(), exitCode, nil
		}
		return stdout.buf.Bytes(), stderr.buf.Bytes(), -1, err
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), exitCode, nil
}

type cappedBuffer struct {
	buf        bytes.Buffer
	limit      int
	overflowed bool
	onOverflow func()
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.limit - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
			c.overflowed = true
			if c.onOverflow != nil {
				c.onOverflow()
			}
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.overflowed = true
		if c.onOverflow != nil {
			c.onOverflow()
		}
	}
	return len(p), nil
}

// resolveLitehttpdTool locates an allowlisted LiteHTTPD CLI binary across both
// /usr/bin (standalone litehttpd RPM) and /usr/local/lsws/bin (bundled openlitespeed-litehttpd RPM).
func resolveLitehttpdTool(primary, fallback string) string {
	for _, cand := range []string{primary, fallback} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return primary
}

// runLitehttpdAudit runs `litehttpd-audit --format json [--strict]` inside the site's
// unprivileged UID sandbox against its document root.
func runLitehttpdAudit(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateLitehttpdAudit(cfg, raw)
	if err != nil {
		return nil, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, args.Site, "home")
	argv := []string{"--format", "json"}
	if args.Strict {
		argv = append(argv, "--strict")
	}
	argv = append(argv, siteHome)

	auditBin := resolveLitehttpdTool(litehttpdAuditBin, "/usr/local/lsws/bin/litehttpd-audit")
	stdout, stderr, exitCode, err := runAsSiteUser(ctx, args.Site, cfg.sitesRoot, auditBin, argv)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.audit exec: %w", err)
	}
	var parsed any
	if len(bytes.TrimSpace(stdout)) > 0 {
		_ = json.Unmarshal(stdout, &parsed)
	}
	return map[string]any{
		"site":      args.Site,
		"strict":    args.Strict,
		"exit_code": exitCode,
		"passed":    exitCode == 0,
		"report":    parsed,
		"raw":       string(stdout),
		"stderr":    string(stderr),
	}, nil
}

// runLitehttpdExplain runs `litehttpd-explain --root <siteHome> --format json ...`
// strictly as the unprivileged site UID (never root).
func runLitehttpdExplain(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateLitehttpdExplain(cfg, raw)
	if err != nil {
		return nil, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, args.Site, "home")
	argv := []string{
		"--root", siteHome,
		"--vhroot", siteHome,
		"--uri", args.URI,
		"--method", args.Method,
		"--host", args.Host,
		"--ip", args.IP,
		"--format", "json",
	}
	if args.UA != "" {
		argv = append(argv, "--ua", args.UA)
	}
	if args.HTTPS {
		argv = append(argv, "--https")
	}
	if args.SimHTTPFails > 0 {
		argv = append(argv, "--sim-http-fails", strconv.Itoa(args.SimHTTPFails))
	}
	if args.SimChallengeFails > 0 {
		argv = append(argv, "--sim-challenge-fails", strconv.Itoa(args.SimChallengeFails))
	}
	if args.SimPowCleared {
		argv = append(argv, "--sim-pow-cleared")
	}

	explainBin := resolveLitehttpdTool(litehttpdExplainBin, "/usr/local/lsws/bin/litehttpd-explain")
	stdout, stderr, exitCode, err := runAsSiteUser(ctx, args.Site, cfg.sitesRoot, explainBin, argv)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.explain exec: %w", err)
	}
	var parsed any
	if len(bytes.TrimSpace(stdout)) > 0 {
		_ = json.Unmarshal(stdout, &parsed)
	}
	return map[string]any{
		"site":      args.Site,
		"exit_code": exitCode,
		"result":    parsed,
		"raw":       string(stdout),
		"stderr":    string(stderr),
	}, nil
}

// runLitehttpdHtaccessUpdate stages the proposed .htaccess inside a root-owned
// traverse-only directory (/run/llstack/audit-stage, 0711 root:root) so tenants
// can neither list nor replace the audited file, runs `litehttpd-audit --format json [--strict]`
// as the unprivileged site user, and then atomically installs .htaccess inside
// os.OpenRoot(siteHome) using fd-only fchown after Rename (zero TOCTOU window).
func runLitehttpdHtaccessUpdate(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateLitehttpdHtaccessUpdate(cfg, raw)
	if err != nil {
		return nil, err
	}
	uid, gid, err := lookupSiteUIDGID(args.Site)
	if err != nil {
		return nil, err
	}
	siteHome := filepath.Join(cfg.sitesRoot, args.Site, "home")

	if err := ensureRootTraverseDir(auditStageRoot, 0o711); err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update stage root: %w", err)
	}
	stageDir, err := os.MkdirTemp(auditStageRoot, "lht-audit-*")
	if err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update stage dir: %w", err)
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o711); err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update stage chmod: %w", err)
	}

	contentBytes := []byte(args.Content)
	sum := sha256.Sum256(contentBytes)
	contentSHA := hex.EncodeToString(sum[:])

	// Root-owned 0644 staged file: unprivileged litehttpd-audit can read it,
	// while the tenant user cannot rename, symlink, or modify it.
	stageFile := filepath.Join(stageDir, ".htaccess")
	sf, err := os.OpenFile(stageFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update stage create: %w", err)
	}
	if _, err := sf.Write(contentBytes); err != nil {
		sf.Close()
		return nil, fmt.Errorf("litehttpd.htaccess_update stage write: %w", err)
	}
	if err := sf.Chmod(0o644); err != nil {
		sf.Close()
		return nil, fmt.Errorf("litehttpd.htaccess_update stage file chmod: %w", err)
	}
	if err := sf.Close(); err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update stage close: %w", err)
	}

	argv := []string{"--format", "json"}
	if args.Strict {
		argv = append(argv, "--strict")
	}
	argv = append(argv, stageFile)

	auditBin := resolveLitehttpdTool(litehttpdAuditBin, "/usr/local/lsws/bin/litehttpd-audit")
	stdout, stderr, exitCode, err := runAsSiteUser(ctx, args.Site, cfg.sitesRoot, auditBin, argv)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update audit exec: %w", err)
	}
	var parsed any
	if len(bytes.TrimSpace(stdout)) > 0 {
		_ = json.Unmarshal(stdout, &parsed)
	}
	if exitCode != 0 {
		return nil, fmt.Errorf("litehttpd-audit rejected .htaccess (exit=%d): %s %s", exitCode, truncateOutput(stdout), truncateOutput(stderr))
	}

	// Atomically install into siteHome via Go 1.27 os.OpenRoot:
	// Create as 0600 root:root -> write -> sync -> chmod 0644 -> atomic Rename -> fchown(fd) -> close.
	// This prevents the tenant from tampering with the staged file before Rename.
	root, err := os.OpenRoot(siteHome)
	if err != nil {
		return nil, fmt.Errorf("open site root %s: %w", siteHome, err)
	}
	defer root.Close()

	tmpName := fmt.Sprintf(".htaccess.llstack-%d.tmp", time.Now().UnixNano())
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create staged .htaccess in root: %w", err)
	}
	if _, err := f.Write(contentBytes); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := root.Rename(tmpName, ".htaccess"); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("atomic replace .htaccess: %w", err)
	}
	if err := f.Chown(int(uid), int(gid)); err != nil {
		f.Close()
		return nil, fmt.Errorf("fchown installed .htaccess: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close installed .htaccess: %w", err)
	}

	return map[string]any{
		"site":   args.Site,
		"bytes":  len(contentBytes),
		"sha256": contentSHA,
		"strict": args.Strict,
		"audit":  parsed,
		"passed": true,
	}, nil
}
