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
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	htaccessSiteMu    sync.Mutex
	htaccessSiteLocks = map[string]chan struct{}{}
)

func getHtaccessSiteChan(siteID string) chan struct{} {
	htaccessSiteMu.Lock()
	defer htaccessSiteMu.Unlock()
	ch, ok := htaccessSiteLocks[siteID]
	if !ok {
		ch = make(chan struct{}, 1)
		htaccessSiteLocks[siteID] = ch
	}
	return ch
}

func lockHtaccessSite(siteID string) func() {
	ch := getHtaccessSiteChan(siteID)
	ch <- struct{}{}
	return func() { <-ch }
}

func htaccessSiteLockPath(cfg *runtimeCfg, siteID string) string {
	dir := "/run/llstack/locks"
	if cfg != nil && cfg.stageDir != "" {
		dir = filepath.Join(cfg.stageDir, "locks")
	}
	return filepath.Join(dir, "htaccess-"+siteID+".lock")
}

// acquireFlockFileCtx acquires an exclusive non-blocking flock with context-aware
// backoff. As root it verifies the lock directory and lock file are non-symlink,
// regular, and owned by uid 0.
func acquireFlockFileCtx(ctx context.Context, lockPath string) (*os.File, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lockDir := filepath.Dir(lockPath)
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare lock dir %s: %w", lockDir, err)
	}
	if os.Geteuid() == 0 {
		dirFI, err := os.Lstat(lockDir)
		if err != nil {
			return nil, fmt.Errorf("stat lock dir %s: %w", lockDir, err)
		}
		if dirFI.Mode()&os.ModeSymlink != 0 || !dirFI.IsDir() {
			return nil, fmt.Errorf("refusing symlink or non-directory lock dir %s", lockDir)
		}
		if st, ok := dirFI.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return nil, fmt.Errorf("lock dir %s must be owned by root (got uid %d)", lockDir, st.Uid)
		}
		_ = os.Chmod(lockDir, 0o700)
	}

	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	fi, err := lf.Stat()
	if err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("fstat lock file %s: %w", lockPath, err)
	}
	if !fi.Mode().IsRegular() {
		_ = lf.Close()
		return nil, fmt.Errorf("refusing non-regular lock file %s", lockPath)
	}
	if os.Geteuid() == 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			_ = lf.Close()
			return nil, fmt.Errorf("lock file %s must be owned by root (got uid %d)", lockPath, st.Uid)
		}
	}

	delay := 5 * time.Millisecond
	const maxDelay = 50 * time.Millisecond
	for {
		err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return lf, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = lf.Close()
			return nil, fmt.Errorf("flock %s: %w", lockPath, err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = lf.Close()
			return nil, fmt.Errorf("wait flock %s: %w", lockPath, ctx.Err())
		case <-timer.C:
		}
		if delay < maxDelay {
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		}
	}
}

func releaseFileLock(lf *os.File) {
	if lf == nil {
		return
	}
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	_ = lf.Close()
}

// lockHtaccessSiteCtx serializes per-site .htaccess and policy mutations both
// in-process and across processes using flock(LOCK_EX|LOCK_NB) with ctx cancellation.
// Lock ordering invariant: ALWAYS acquire site lock BEFORE policyEtcMu.
func lockHtaccessSiteCtx(ctx context.Context, cfg *runtimeCfg, siteID string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !reSiteID.MatchString(siteID) {
		return nil, fmt.Errorf("invalid site id for lock: %q", siteID)
	}
	ch := getHtaccessSiteChan(siteID)
	select {
	case ch <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("acquire site lock %s: %w", siteID, ctx.Err())
	}
	lf, err := acquireFlockFileCtx(ctx, htaccessSiteLockPath(cfg, siteID))
	if err != nil {
		<-ch
		return nil, fmt.Errorf("acquire cross-process site lock %s: %w", siteID, err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			releaseFileLock(lf)
			<-ch
		})
	}, nil
}

// verifySameFileInRoot confirms that the directory entry tmpName inside root still
// refers to the exact regular non-symlink inode held by f (matching Dev and Ino).
func verifySameFileInRoot(root *os.Root, f *os.File, tmpName string) error {
	fInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat temp file %s: %w", tmpName, err)
	}
	lInfo, err := root.Lstat(tmpName)
	if err != nil {
		return fmt.Errorf("lstat temp file %s: %w", tmpName, err)
	}
	if lInfo.Mode()&os.ModeSymlink != 0 || !lInfo.Mode().IsRegular() || !fInfo.Mode().IsRegular() {
		return fmt.Errorf("temp file %s replaced with non-regular file or symlink", tmpName)
	}
	fStat, ok1 := fInfo.Sys().(*syscall.Stat_t)
	lStat, ok2 := lInfo.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return fmt.Errorf("stat metadata unavailable for %s", tmpName)
	}
	if fStat.Dev != lStat.Dev || fStat.Ino != lStat.Ino {
		return fmt.Errorf("temp file %s inode changed before rename (fd %d:%d != path %d:%d)",
			tmpName, fStat.Dev, fStat.Ino, lStat.Dev, lStat.Ino)
	}
	return nil
}

// verifySameFilePath confirms that dstPath still refers to the exact regular
// non-symlink inode held by f (matching Dev and Ino).
func verifySameFilePath(f *os.File, dstPath string) error {
	fInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat temp file %s: %w", dstPath, err)
	}
	lInfo, err := os.Lstat(dstPath)
	if err != nil {
		return fmt.Errorf("lstat temp file %s: %w", dstPath, err)
	}
	if lInfo.Mode()&os.ModeSymlink != 0 || !lInfo.Mode().IsRegular() || !fInfo.Mode().IsRegular() {
		return fmt.Errorf("temp file %s replaced with non-regular file or symlink", dstPath)
	}
	fStat, ok1 := fInfo.Sys().(*syscall.Stat_t)
	lStat, ok2 := lInfo.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return fmt.Errorf("stat metadata unavailable for %s", dstPath)
	}
	if fStat.Dev != lStat.Dev || fStat.Ino != lStat.Ino {
		return fmt.Errorf("temp file %s inode changed before rename (fd %d:%d != path %d:%d)",
			dstPath, fStat.Dev, fStat.Ino, lStat.Dev, lStat.Ino)
	}
	return nil
}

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

// cleanupStaleAuditStageDirs removes leftover lht-auth-* and lht-audit-* temp
// directories from auditStageRoot on daemon startup (best-effort, root-owned non-symlinks only).
func cleanupStaleAuditStageDirs(stageRoot string) {
	cleanupStaleAuditStageDirsOwned(stageRoot, true)
}

func cleanupStaleAuditStageDirsOwned(stageRoot string, requireRoot bool) {
	rootFI, err := os.Lstat(stageRoot)
	if err != nil {
		return
	}
	if rootFI.Mode()&os.ModeSymlink != 0 || !rootFI.IsDir() {
		return
	}
	if requireRoot {
		if st, ok := rootFI.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return
		}
	}
	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "lht-auth-") && !strings.HasPrefix(name, "lht-audit-") {
			continue
		}
		p := filepath.Join(stageRoot, name)
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		if requireRoot {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				continue
			}
		}
		_ = os.RemoveAll(p)
	}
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

// writeExplainAuthFile stages a single-line Authorization header inside a root-owned
// traverse-only directory under auditStageRoot with mode 0600 owned by site UID/GID.
// The returned cleanup function zeroes the file bytes before removing the temp directory.
func writeExplainAuthFile(stageRoot string, uid, gid uint32, authHeader string) (string, func(), error) {
	if err := ensureRootTraverseDir(stageRoot, 0o711); err != nil {
		return "", nil, fmt.Errorf("explain auth stage root: %w", err)
	}
	tmpDir, err := os.MkdirTemp(stageRoot, "lht-auth-*")
	if err != nil {
		return "", nil, fmt.Errorf("explain auth stage dir: %w", err)
	}
	if err := os.Chmod(tmpDir, 0o711); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth stage dir chmod: %w", err)
	}
	authPath := filepath.Join(tmpDir, "auth")
	f, err := os.OpenFile(authPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth file create: %w", err)
	}
	payload := []byte(authHeader + "\n")
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth file write: %w", err)
	}
	clear(payload)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth file chmod: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(int(uid), int(gid)); err != nil {
			_ = f.Close()
			_ = os.RemoveAll(tmpDir)
			return "", nil, fmt.Errorf("explain auth file chown: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth file sync: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, fmt.Errorf("explain auth file close: %w", err)
	}
	cleanup := func() {
		if wf, werr := os.OpenFile(authPath, os.O_WRONLY|syscall.O_NOFOLLOW, 0); werr == nil {
			if fi, serr := wf.Stat(); serr == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= explainMaxAuthBytes+16 {
				zeros := make([]byte, fi.Size())
				_, _ = wf.WriteAt(zeros, 0)
				_ = wf.Sync()
			}
			_ = wf.Close()
		}
		_ = os.RemoveAll(tmpDir)
	}
	return authPath, cleanup, nil
}

func resolveValidBotBundle(cfg *runtimeCfg) (string, bool) {
	etcDir := cfg.getLitehttpdEtcDir()
	bundlePath := filepath.Join(etcDir, "verified-bots.conf")
	walkStart := "/"
	if cfg.litehttpdEtcDir != "" {
		walkStart = cfg.litehttpdEtcDir
	}
	requireRoot := cfg.litehttpdEtcDir == "" && os.Geteuid() == 0
	if _, err := checkPathNoSymlinkRootOwned(walkStart, bundlePath, requireRoot); err != nil {
		return "", false
	}
	data, _, err := readM5RegularNoFollow(bundlePath, verifiedBotsMaxBytes)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return "", false
	}
	sum, err := ParseVerifiedBotsBundle(string(data), time.Now().Unix())
	if err != nil || (sum.CIDRsCount == 0 && sum.ActiveKeysCount == 0) {
		return "", false
	}
	return bundlePath, true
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
	for _, h := range args.Headers {
		argv = append(argv, "--header", h)
	}
	if args.AuthHeader != "" {
		uid, gid, uerr := lookupSiteUIDGID(args.Site)
		if uerr != nil {
			return nil, fmt.Errorf("litehttpd.explain: %w", uerr)
		}
		authPath, cleanup, ferr := writeExplainAuthFile(auditStageRoot, uid, gid, args.AuthHeader)
		if ferr != nil {
			return nil, fmt.Errorf("litehttpd.explain: %w", ferr)
		}
		defer cleanup()
		argv = append(argv, "--auth-file", authPath)
	}
	botBundleUsed := false
	botBundlePath := ""
	if args.UseBotBundle {
		if bp, ok := resolveValidBotBundle(cfg); ok {
			argv = append(argv, "--bot-bundle", bp)
			botBundleUsed = true
			botBundlePath = bp
		}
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
	res := map[string]any{
		"site":            args.Site,
		"exit_code":       exitCode,
		"result":          parsed,
		"raw":             string(stdout),
		"stderr":          string(stderr),
		"bot_bundle_used": botBundleUsed,
	}
	if botBundlePath != "" {
		res["bot_bundle_path"] = botBundlePath
	}
	return res, nil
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
	// Serialize per-site writes (in-process + cross-process flock), enforce optional expected_sha256 CAS,
	// then create as 0600 root:root -> write -> sync -> chmod 0644 -> verify inode -> atomic Rename -> fchown(fd) -> close.
	unlockSite, err := lockHtaccessSiteCtx(ctx, cfg, args.Site)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.htaccess_update lock: %w", err)
	}
	defer unlockSite()

	root, err := os.OpenRoot(siteHome)
	if err != nil {
		return nil, fmt.Errorf("open site root %s: %w", siteHome, err)
	}
	defer root.Close()

	if args.ExpectedSHA256 != "" {
		curF, openErr := root.OpenFile(".htaccess", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			if errors.Is(openErr, os.ErrNotExist) {
				if args.ExpectedSHA256 != "absent" {
					return nil, fmt.Errorf("litehttpd.htaccess_update conflict: .htaccess was removed concurrently (expected %s)", args.ExpectedSHA256[:min(16, len(args.ExpectedSHA256))])
				}
			} else {
				return nil, fmt.Errorf("litehttpd.htaccess_update cas read: %w", openErr)
			}
		} else {
			curBytes, readErr := io.ReadAll(io.LimitReader(curF, htaccessMaxBytes+1))
			_ = curF.Close()
			if readErr != nil {
				return nil, fmt.Errorf("litehttpd.htaccess_update cas read: %w", readErr)
			}
			curSum := sha256.Sum256(curBytes)
			curSHA := hex.EncodeToString(curSum[:])
			if args.ExpectedSHA256 == "absent" {
				return nil, fmt.Errorf("litehttpd.htaccess_update conflict: .htaccess was created concurrently (current %s)", curSHA[:16])
			}
			if curSHA != args.ExpectedSHA256 {
				return nil, fmt.Errorf("litehttpd.htaccess_update conflict: .htaccess changed concurrently (got %s, expected %s)", curSHA[:16], args.ExpectedSHA256[:16])
			}
		}
	}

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
	if err := verifySameFileInRoot(root, f, tmpName); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("verify staged .htaccess: %w", err)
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

	newEpoch, epochStatus, epochErr := BumpLitehttpdPolicyEpoch(cfg.getLitehttpdMetricsShmPath())
	res := map[string]any{
		"site":         args.Site,
		"bytes":        len(contentBytes),
		"sha256":       contentSHA,
		"strict":       args.Strict,
		"audit":        parsed,
		"passed":       true,
		"policy_epoch": newEpoch,
		"epoch_status": epochStatus,
	}
	if epochErr != nil {
		res["epoch_error"] = epochErr.Error()
	}
	return res, nil
}
