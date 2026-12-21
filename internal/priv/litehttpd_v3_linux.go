//go:build linux

package priv

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func detectLitehttpdAdminConflict(ctx context.Context) string {
	systemctl := binPaths["systemctl"]
	if systemctl != "" {
		if _, _, code, err := runRootTool(ctx, systemctl, []string{"is-active", "--quiet", "litehttpd-admin"}, 3*time.Second); err == nil && code == 0 {
			return "active"
		}
		if out, _, code, err := runRootTool(ctx, systemctl, []string{"is-enabled", "litehttpd-admin"}, 3*time.Second); err == nil && code == 0 {
			st := strings.TrimSpace(string(out))
			if st == "enabled" || st == "enabled-runtime" {
				return "enabled"
			}
		}
	}
	if findExistingTool("/usr/bin/litehttpd-admin", "/usr/local/bin/litehttpd-admin") != "" {
		return "installed"
	}
	return "none"
}

func detectZstdConfigured(confPath string) bool {
	b, err := os.ReadFile(confPath)
	if err != nil {
		return false
	}
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "enableZstdCompress") && fields[1] == "1" {
			return true
		}
		if strings.EqualFold(fields[0], "zstdCompressLevel") {
			return true
		}
	}
	return false
}

func scanBinaryForToken(binPath string, needle []byte) bool {
	f, err := os.OpenFile(binPath, os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	const (
		chunkSize = 1 << 20
		maxScan   = 64 << 20
	)
	overlap := len(needle)
	buf := make([]byte, chunkSize+overlap)
	carry := 0
	var scanned int64
	for scanned < maxScan {
		n, rerr := f.Read(buf[carry : carry+chunkSize])
		if n > 0 {
			window := buf[:carry+n]
			if bytes.Contains(window, needle) {
				return true
			}
			scanned += int64(n)
			if len(window) >= overlap {
				carry = overlap
				copy(buf[:carry], window[len(window)-overlap:])
			} else {
				carry = len(window)
			}
		}
		if rerr != nil {
			break
		}
	}
	return false
}

func probeToolContains(ctx context.Context, binPath string, args []string, needles ...string) bool {
	if binPath == "" {
		return false
	}
	stdout, stderr, _, err := runRootTool(ctx, binPath, args, 5*time.Second)
	if err != nil {
		return false
	}
	combined := string(stdout) + "\n" + string(stderr)
	for _, n := range needles {
		if !strings.Contains(combined, n) {
			return false
		}
	}
	return true
}

func runLitehttpdCapabilities(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a struct{}
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.capabilities: %w", err)
		}
	}
	confPath := cfg.getOLSConfPath()
	id := detectOLSIdentity(confPath)

	olsBin := findExistingTool(binPaths["lshttpd"], "/usr/local/lsws/bin/openlitespeed")
	olsVersion := ""
	pqcPresent := false
	if olsBin != "" {
		if out, errOut, _, err := runRootTool(ctx, olsBin, []string{"-v"}, 5*time.Second); err == nil {
			ver := strings.TrimSpace(string(out))
			if ver == "" {
				ver = strings.TrimSpace(string(errOut))
			}
			if idx := strings.IndexByte(ver, '\n'); idx >= 0 {
				ver = strings.TrimSpace(ver[:idx])
			}
			olsVersion = ver
		}
		pqcPresent = scanBinaryForToken(olsBin, []byte("X25519MLKEM768"))
	}

	auditBin := findExistingTool(litehttpdAuditBin, "/usr/local/lsws/bin/litehttpd-audit")
	explainBin := findExistingTool(litehttpdExplainBin, "/usr/local/lsws/bin/litehttpd-explain")
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)

	cliVersion := ""
	if auditBin != "" {
		if out, errOut, _, err := runRootTool(ctx, auditBin, []string{"--version"}, 5*time.Second); err == nil {
			v := strings.TrimSpace(string(out))
			if v == "" {
				v = strings.TrimSpace(string(errOut))
			}
			if idx := strings.IndexByte(v, '\n'); idx >= 0 {
				v = strings.TrimSpace(v[:idx])
			}
			cliVersion = v
		}
	}

	shmSnap, shmStatus, _ := ReadLitehttpdMetricsSHM(cfg.getLitehttpdMetricsShmPath())
	shmFeatures := shmFeaturesList(shmSnap.FeatureFlags)

	rtSnap, _ := ReadRTReport(cfg.getRTReportDir())
	conflict := detectLitehttpdAdminConflict(ctx)

	features := map[string]bool{
		"cl6":                 shmSnap.HasCL6,
		"cl7":                 shmSnap.HasCL7,
		"cl8":                 shmSnap.HasCL8,
		"cl9":                 shmSnap.HasCL9,
		"cl10":                shmSnap.HasCL10,
		"policy_epoch_bump":   shmSnap.HasCL9,
		"worker_vault":        id.WorkerVault,
		"ols_audit":           probeToolContains(ctx, auditBin, []string{"--help"}, "--ols-config"),
		"explain_auth_file":   probeToolContains(ctx, explainBin, []string{"--help"}, "--auth-file"),
		"explain_headers":     probeToolContains(ctx, explainBin, []string{"--help"}, "--header"),
		"explain_bot_bundle":  probeToolContains(ctx, explainBin, []string{"--help"}, "--bot-bundle"),
		"firewalld_whitelist": probeToolContains(ctx, fwBin, []string{"--help"}, "whitelist"),
		"edge_jwt_key_sync":   !id.WorkerVault && !id.WorkerVaultUnknown,
		"global_mod_config":   true,
	}

	return map[string]any{
		"ols_version":              olsVersion,
		"cli_version":              cliVersion,
		"worker_identity":          id,
		"shm_status":               shmStatus,
		"shm_feature_flags":        shmSnap.FeatureFlags,
		"shm_features":             shmFeatures,
		"zstd_configured":          detectZstdConfigured(confPath),
		"pqc_symbol_present":       pqcPresent,
		"rtreport_available":       rtSnap.Available,
		"rtreport_status":          rtSnap.Status,
		"litehttpd_admin_conflict": conflict,
		"features":                 features,
	}, nil
}

func runLitehttpdTelemetry(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a struct{}
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.telemetry: %w", err)
		}
	}
	rtSnap, rtErr := ReadRTReport(cfg.getRTReportDir())
	shmSnap, shmStatus, shmErr := ReadLitehttpdMetricsSHM(cfg.getLitehttpdMetricsShmPath())
	res := map[string]any{
		"rtreport_available": rtSnap.Available,
		"rtreport_status":    rtSnap.Status,
		"rtreport":           rtSnap,
		"shm_available":      shmStatus == "ok",
		"shm_status":         shmStatus,
		"shm":                shmSnap,
	}
	if rtErr != nil {
		res["rtreport_error"] = rtErr.Error()
	}
	if shmErr != nil {
		res["shm_error"] = shmErr.Error()
	}
	return res, nil
}

func runLitehttpdOLSAudit(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateOLSAuditArgs(cfg, raw)
	if err != nil {
		return nil, err
	}
	confPath := cfg.getOLSConfPath()
	argv := []string{"--ols-config", confPath, "--format", "json"}
	for _, id := range a.WPSiteIDs {
		wpRoot := filepath.Join(cfg.sitesRoot, id, "home")
		fi, lerr := os.Lstat(wpRoot)
		if lerr != nil {
			return nil, fmt.Errorf("litehttpd.ols_audit: site %s home unavailable: %w", id, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("litehttpd.ols_audit: refusing symlink or non-directory home for site %s: %s", id, wpRoot)
		}
		argv = append(argv, "--wp-root", wpRoot)
	}
	auditBin := findExistingTool(litehttpdAuditBin, "/usr/local/lsws/bin/litehttpd-audit")
	if auditBin == "" {
		return nil, errors.New("litehttpd-audit binary not installed")
	}
	stdout, stderr, code, err := runRootTool(ctx, auditBin, argv, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.ols_audit exec: %w", err)
	}
	if code != 0 && code != 2 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-audit --ols-config failed (exit %d): %s", code, msg)
	}
	var parsed any
	if len(bytes.TrimSpace(stdout)) > 0 {
		_ = json.Unmarshal(bytes.TrimSpace(stdout), &parsed)
	}
	return map[string]any{
		"ols_config": confPath,
		"wp_sites":   a.WPSiteIDs,
		"exit_code":  code,
		"report":     parsed,
		"raw":        string(stdout),
		"stderr":     string(stderr),
	}, nil
}

func lookupGroupID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

func ensureEdgeJWTDir(dir, workerGroup string) (int, error) {
	if workerGroup == "" || strings.EqualFold(workerGroup, "root") {
		return -1, fmt.Errorf("refusing unsafe worker group %q for edge-jwt secret directory", workerGroup)
	}
	workerGID := -1
	if g, err := lookupGroupID(workerGroup); err == nil {
		workerGID = g
	} else if os.Geteuid() == 0 {
		return -1, fmt.Errorf("lookup worker group %q failed: %w", workerGroup, err)
	}
	if os.Geteuid() == 0 && workerGID <= 0 {
		return -1, fmt.Errorf("refusing gid %d for edge-jwt secret directory (group %q)", workerGID, workerGroup)
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return -1, fmt.Errorf("refusing symlink or non-directory %s", dir)
		}
		if os.Geteuid() == 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				return -1, fmt.Errorf("%s must be owned by root", dir)
			}
			if err := os.Chown(dir, 0, workerGID); err != nil {
				return -1, err
			}
			if err := os.Chmod(dir, 0o750); err != nil {
				return -1, err
			}
		}
		return workerGID, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return -1, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return -1, err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 0, workerGID); err != nil {
			return -1, err
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return -1, err
		}
	}
	return workerGID, nil
}

func runLitehttpdEdgeJWTSecretSync(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateEdgeJWTSecretSync(cfg, raw)
	if err != nil {
		return nil, err
	}
	id := detectOLSIdentity(cfg.getOLSConfPath())
	if id.WorkerGroup == "" || strings.EqualFold(id.WorkerGroup, "root") {
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_sync: refusing unsafe worker group %q", id.WorkerGroup)
	}
	etcDir := cfg.getLitehttpdEtcDir()
	edgeDir := filepath.Join(etcDir, "edge-jwt")
	workerGID, err := ensureEdgeJWTDir(edgeDir, id.WorkerGroup)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_sync dir: %w", err)
	}

	root, err := os.OpenRoot(edgeDir)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_sync open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileName := a.Site + "-" + a.SecretID + ".key"
	secretBytes := []byte(a.Secret)
	defer clear(secretBytes)
	fingerprint := sha256Hex(secretBytes)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmpName := "." + fileName + ".llstack-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_sync create: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := f.Write(secretBytes); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return nil, err
	}
	if os.Geteuid() == 0 {
		if workerGID <= 0 {
			_ = f.Close()
			return nil, fmt.Errorf("litehttpd.edge_jwt_secret_sync: refusing gid %d for key file", workerGID)
		}
		if err := f.Chown(0, workerGID); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := verifySameFileInRoot(root, f, tmpName); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := root.Rename(tmpName, fileName); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		cleanup = false
		return nil, err
	}
	cleanup = false
	if d, err := os.Open(edgeDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	return map[string]any{
		"site":      a.Site,
		"secret_id": a.SecretID,
		"path":      filepath.Join(edgeDir, fileName),
		"sha256":    fingerprint,
	}, nil
}

func runLitehttpdEdgeJWTSecretDelete(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateEdgeJWTSecretDelete(cfg, raw)
	if err != nil {
		return nil, err
	}
	edgeDir := filepath.Join(cfg.getLitehttpdEtcDir(), "edge-jwt")
	fileName := a.Site + "-" + a.SecretID + ".key"
	fullPath := filepath.Join(edgeDir, fileName)

	root, err := os.OpenRoot(edgeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{
				"site":      a.Site,
				"secret_id": a.SecretID,
				"path":      fullPath,
				"deleted":   false,
			}, nil
		}
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_delete open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(fileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{
				"site":      a.Site,
				"secret_id": a.SecretID,
				"path":      fullPath,
				"deleted":   false,
			}, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("litehttpd.edge_jwt_secret_delete: refusing non-regular or symlink %s", fullPath)
	}
	if err := root.Remove(fileName); err != nil {
		return nil, err
	}
	return map[string]any{
		"site":      a.Site,
		"secret_id": a.SecretID,
		"path":      fullPath,
		"deleted":   true,
	}, nil
}

func readOLSConfNoFollow(confPath string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(confPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxGlobalConfBytes {
		return nil, fi, fmt.Errorf("invalid or oversized OLS config %s", confPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGlobalConfBytes+1))
	if err != nil || int64(len(data)) > maxGlobalConfBytes {
		return nil, fi, fmt.Errorf("failed to read OLS config %s", confPath)
	}
	return data, fi, nil
}

func acquireGlobalConfLock(ctx context.Context, lockPath string) (*os.File, error) {
	return acquireFlockFileCtx(ctx, lockPath)
}

func writeFileAtomicPreserveOwner(dst string, data []byte, fi os.FileInfo) error {
	mode := os.FileMode(0o644)
	var preserveOwner bool
	var uid, gid int
	if fi != nil {
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			preserveOwner = true
			uid = int(st.Uid)
			gid = int(st.Gid)
		}
	}
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".llstack-global-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if preserveOwner && os.Geteuid() == 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := verifySameFilePath(tmp, tmpPath); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup = false
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func runLitehttpdGlobalConfigGet(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a struct{}
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.global_config_get: %w", err)
		}
	}
	confPath := cfg.getOLSConfPath()
	data, _, err := readOLSConfNoFollow(confPath)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.global_config_get: %w", err)
	}
	parsed := ParseGlobalModConfig(string(data))
	return map[string]any{
		"path":                     confPath,
		"sha256":                   sha256Hex(data),
		"config":                   parsed,
		"litehttpd_admin_conflict": detectLitehttpdAdminConflict(ctx),
	}, nil
}

func runLitehttpdGlobalConfigPut(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateGlobalConfigPutArgs(raw)
	if err != nil {
		return nil, err
	}
	doReload := true
	if a.Reload != nil {
		doReload = *a.Reload
	}

	lf, err := acquireGlobalConfLock(ctx, cfg.getGlobalConfLockPath())
	if err != nil {
		return nil, fmt.Errorf("litehttpd.global_config_put: %w", err)
	}
	defer releaseFileLock(lf)

	confPath := cfg.getOLSConfPath()
	curBytes, curFI, err := readOLSConfNoFollow(confPath)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.global_config_put read: %w", err)
	}
	curSHA := sha256Hex(curBytes)
	if curSHA != a.ExpectedSHA256 {
		return nil, fmt.Errorf("litehttpd.global_config_put: conflict detected (current sha256 %s != expected %s)", curSHA, a.ExpectedSHA256)
	}

	updatedStr, err := UpdateGlobalModConfig(string(curBytes), a.Config)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.global_config_put update: %w", err)
	}
	newBytes := []byte(updatedStr)
	newSHA := sha256Hex(newBytes)

	if err := writeFileAtomicPreserveOwner(confPath, newBytes, curFI); err != nil {
		return nil, fmt.Errorf("litehttpd.global_config_put write: %w", err)
	}

	rollbackIfUnchanged := func(cause string) error {
		latestBytes, latestFI, rerr := readOLSConfNoFollow(confPath)
		if rerr != nil {
			return fmt.Errorf("%s (rollback skipped: failed to re-read %s: %v)", cause, confPath, rerr)
		}
		latestSHA := sha256Hex(latestBytes)
		if latestSHA != newSHA {
			return fmt.Errorf("%s (conflict: file modified concurrently to %s, refusing to overwrite)", cause, latestSHA)
		}
		if werr := writeFileAtomicPreserveOwner(confPath, curBytes, latestFI); werr != nil {
			return fmt.Errorf("%s (rollback write failed: %v)", cause, werr)
		}
		return fmt.Errorf("%s (rolled back to sha256 %s)", cause, curSHA)
	}

	reloaded := false
	if doReload {
		lshttpdBin := findExistingTool(binPaths["lshttpd"], "/usr/local/lsws/bin/openlitespeed")
		if lshttpdBin != "" {
			tOut, tErrOut, tCode, tErr := runRootTool(ctx, lshttpdBin, []string{"-t"}, 15*time.Second)
			combined := append(append([]byte{}, tOut...), tErrOut...)
			if tErr != nil {
				return nil, rollbackIfUnchanged(fmt.Sprintf("lshttpd -t failed: %v", tErr))
			}
			// Match existing tolerateWarn semantics: non-zero fails only when output contains "[ERROR]".
			if tCode != 0 && bytes.Contains(combined, []byte("[ERROR]")) {
				return nil, rollbackIfUnchanged(fmt.Sprintf("lshttpd -t rejected config (exit %d): %s", tCode, truncateOutput(combined)))
			}
		}
		lswsctrlBin := findExistingTool(binPaths["lswsctrl"])
		if lswsctrlBin != "" {
			rOut, rErrOut, rCode, rErr := runRootTool(ctx, lswsctrlBin, []string{"reload"}, 15*time.Second)
			if rErr != nil {
				return nil, rollbackIfUnchanged(fmt.Sprintf("lswsctrl reload failed: %v", rErr))
			}
			if rCode != 0 {
				combined := append(append([]byte{}, rOut...), rErrOut...)
				return nil, rollbackIfUnchanged(fmt.Sprintf("lswsctrl reload exited %d: %s", rCode, truncateOutput(combined)))
			}
			reloaded = true
		}
	}

	return map[string]any{
		"path":     confPath,
		"sha256":   newSHA,
		"prev_sha": curSHA,
		"reloaded": reloaded,
		"config":   ParseGlobalModConfig(updatedStr),
	}, nil
}
