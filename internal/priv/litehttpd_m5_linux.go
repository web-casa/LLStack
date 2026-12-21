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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const verifiedBotsMaxBytes = 2 << 20 // 2 MiB

// policyEtcMu serializes all mutations and signing operations touching /etc/litehttpd
// (verified-bots.conf, policy.key, policy-pubkeys.txt, manifests/) to eliminate
// concurrent read-modify-write races and key revocation resurrection.
var policyEtcMu sync.Mutex

// checkPathNoSymlinkRootOwned walks every path component from startDir (normally "/") to target
// verifying zero symlinks, root ownership (uid==0), and zero group/world write bits (mode & 0o022 == 0).
// Mirrors LiteHTTPD's O_NOFOLLOW fail-closed contract for /etc/litehttpd/verified-bots.conf.
func checkPathNoSymlinkRootOwned(startDir, target string, requireRoot bool) (os.FileInfo, error) {
	clean := filepath.Clean(target)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("path %q must be absolute", target)
	}
	base := filepath.Clean(startDir)
	if base == "" || !filepath.IsAbs(base) {
		base = "/"
	}
	rel, err := filepath.Rel(base, clean)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("path %q escapes base %q", clean, base)
	}
	var parts []string
	if rel != "." {
		parts = strings.Split(rel, string(os.PathSeparator))
	}
	checkOne := func(p string, isLast bool) error {
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("stat %s: %w", p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink refused at %s", p)
		}
		if !isLast && !fi.IsDir() {
			return fmt.Errorf("non-directory component %s", p)
		}
		if isLast && !fi.Mode().IsRegular() {
			return fmt.Errorf("not a regular file: %s", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("insecure write permissions (%04o) on %s (group/other write forbidden)", fi.Mode().Perm(), p)
		}
		if requireRoot {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				return fmt.Errorf("%s is owned by uid %d (must be root uid 0)", p, st.Uid)
			}
		}
		return nil
	}
	if err := checkOne(base, len(parts) == 0); err != nil {
		return nil, err
	}
	cur := base
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if err := checkOne(cur, i == len(parts)-1); err != nil {
			return nil, err
		}
	}
	return os.Lstat(clean)
}

func readM5RegularNoFollow(path string, maxBytes int64) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fi, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxBytes {
		return nil, fi, fmt.Errorf("%s exceeds %d byte limit", path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fi, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fi, fmt.Errorf("%s exceeds %d byte limit", path, maxBytes)
	}
	return data, fi, nil
}

func findExistingTool(candidates ...string) string {
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

func runRootTool(ctx context.Context, binPath string, argv []string, timeout time.Duration) ([]byte, []byte, int, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, argv...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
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

	err := cmd.Run()
	if stdout.overflowed {
		return stdout.buf.Bytes(), stderr.buf.Bytes(), -1, fmt.Errorf("tool output exceeded %d bytes", litehttpdOutLimit)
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

func runLitehttpdVerifiedBotsCheck(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a verifiedBotsCheckArgs
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.verified_bots_check: %w", err)
		}
	}
	bundlePath := filepath.Join(cfg.getLitehttpdEtcDir(), "verified-bots.conf")
	requireRoot := cfg.litehttpdEtcDir == "" && os.Geteuid() == 0
	walkStart := "/"
	if cfg.litehttpdEtcDir != "" {
		walkStart = cfg.litehttpdEtcDir
	}

	res := map[string]any{
		"path":               bundlePath,
		"exists":             false,
		"valid":              false,
		"bots_count":         0,
		"cidrs_count":        0,
		"active_keys_count":  0,
		"expired_keys_count": 0,
		"policy_cli_checked": false,
		"reason":             "",
	}

	fi, err := checkPathNoSymlinkRootOwned(walkStart, bundlePath, requireRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res["reason"] = "verified-bots.conf is missing (enabling AIPolicyVerify would fail closed with HTTP 500)"
			return res, nil
		}
		res["exists"] = true
		res["reason"] = err.Error()
		return res, nil
	}
	res["exists"] = true
	res["size_bytes"] = fi.Size()
	res["mode"] = fmt.Sprintf("%04o", fi.Mode().Perm())
	res["mtime"] = fi.ModTime().UTC().Format(time.RFC3339)

	data, _, err := readM5RegularNoFollow(bundlePath, verifiedBotsMaxBytes)
	if err != nil {
		res["reason"] = fmt.Sprintf("read bundle failed: %v", err)
		return res, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		res["reason"] = "verified-bots.conf is empty (enabling AIPolicyVerify would fail closed with HTTP 500)"
		return res, nil
	}

	summary, err := ParseVerifiedBotsBundle(string(data), time.Now().Unix())
	if err != nil {
		res["reason"] = fmt.Sprintf("bundle syntax error: %v", err)
		return res, nil
	}
	res["bots_count"] = summary.BotsCount
	res["cidrs_count"] = summary.CIDRsCount
	res["active_keys_count"] = summary.ActiveKeysCount
	res["expired_keys_count"] = summary.ExpiredKeysCount
	res["bot_ids"] = summary.BotIDs

	if summary.CIDRsCount == 0 && summary.ActiveKeysCount == 0 {
		res["reason"] = "bundle has zero CIDRs and zero unexpired keys (enabling AIPolicyVerify would fail closed with HTTP 500)"
		return res, nil
	}

	if policyBin := findExistingTool(litehttpdPolicyBin, litehttpdPolicyFallback); policyBin != "" {
		stdout, stderr, code, runErr := runRootTool(ctx, policyBin, []string{"bot-verify-bundle", bundlePath}, 10*time.Second)
		res["policy_cli_checked"] = true
		if runErr != nil {
			res["reason"] = fmt.Sprintf("litehttpd-policy bot-verify-bundle failed: %v", runErr)
			return res, nil
		}
		if code != 0 {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = strings.TrimSpace(string(stdout))
			}
			res["reason"] = fmt.Sprintf("litehttpd-policy bot-verify-bundle rejected bundle (exit %d): %s", code, msg)
			return res, nil
		}
	} else if cfg.litehttpdEtcDir == "" {
		// Fail closed in production when the authoritative litehttpd-policy verifier binary is missing.
		res["reason"] = "litehttpd-policy binary is not installed; refusing to approve verified-bots.conf without authoritative verification"
		return res, nil
	}

	res["valid"] = true
	res["reason"] = "ok"
	return res, nil
}

func runLitehttpdVerifiedBotsUpdate(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a verifiedBotsUpdateArgs
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.verified_bots_update: %w", err)
		}
	}
	updateBin := findExistingTool(litehttpdUpdateBotsBin, litehttpdUpdateBotsAlt)
	if updateBin == "" {
		return nil, errors.New("litehttpd-update-verified-bots binary not installed")
	}

	policyEtcMu.Lock()
	defer policyEtcMu.Unlock()

	etcDir := cfg.getLitehttpdEtcDir()
	bundlePath := filepath.Join(etcDir, "verified-bots.conf")
	backupPath := filepath.Join(cfg.stageDir, "verified-bots.last-good.conf")

	// Preserve last known good bundle before running external HTTPS feed sync.
	_, preStatErr := os.Lstat(bundlePath)
	existedBefore := preStatErr == nil
	var hadBackup bool
	if prevCheck, err := runLitehttpdVerifiedBotsCheck(ctx, cfg, nil); err == nil {
		if valid, _ := prevCheck["valid"].(bool); valid {
			if prevBytes, _, rErr := readM5RegularNoFollow(bundlePath, verifiedBotsMaxBytes); rErr == nil {
				if mkErr := os.MkdirAll(cfg.stageDir, 0o700); mkErr != nil {
					return nil, fmt.Errorf("prepare stage dir for last-good backup: %w", mkErr)
				}
				if chErr := os.Chmod(cfg.stageDir, 0o700); chErr != nil {
					return nil, fmt.Errorf("harden stage dir permissions: %w", chErr)
				}
				if wErr := writeFileAtomic(backupPath, prevBytes, 0o600); wErr == nil {
					hadBackup = true
				}
			}
		}
	}

	stdout, stderr, code, err := runRootTool(ctx, updateBin, nil, 25*time.Second)
	restoreLastGood := func(reason string) (map[string]any, error) {
		rolledBack := false
		removedPartial := false
		if hadBackup {
			if prev, _, rErr := readM5RegularNoFollow(backupPath, verifiedBotsMaxBytes); rErr == nil {
				if wErr := writeFileAtomic(bundlePath, prev, 0o644); wErr == nil {
					rolledBack = true
				}
			}
		} else if !existedBefore {
			if fi, lerr := os.Lstat(bundlePath); lerr == nil && !fi.IsDir() {
				if rerr := os.Remove(bundlePath); rerr == nil {
					removedPartial = true
				}
			}
		}
		return map[string]any{
			"updated":         false,
			"rolled_back":     rolledBack,
			"removed_partial": removedPartial,
			"reason":          reason,
		}, fmt.Errorf("verified-bots sync failed (last-good preserved=%v, removed_partial=%v): %s", rolledBack, removedPartial, reason)
	}

	if err != nil {
		return restoreLastGood(err.Error())
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return restoreLastGood(fmt.Sprintf("exit %d: %s", code, msg))
	}

	postCheck, err := runLitehttpdVerifiedBotsCheck(ctx, cfg, nil)
	if err != nil {
		return restoreLastGood(err.Error())
	}
	if valid, _ := postCheck["valid"].(bool); !valid {
		reason, _ := postCheck["reason"].(string)
		return restoreLastGood("post-update verification failed: " + reason)
	}
	postCheck["updated"] = true
	postCheck["rolled_back"] = false
	postCheck["stdout"] = strings.TrimSpace(string(stdout))
	return postCheck, nil
}

func runLitehttpdModSecNativeStatus(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a modsecNativeStatusArgs
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.modsec_native_status: %w", err)
		}
	}
	modPaths := []string{
		"/usr/local/lsws/modules/mod_security.so",
		"/usr/lib64/openlitespeed/modules/mod_security.so",
	}
	modPath := ""
	for _, p := range modPaths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			modPath = p
			break
		}
	}

	crsPaths := []string{
		"/usr/local/lsws/conf/owasp-crs",
		"/etc/modsecurity.d/owasp-crs",
		"/usr/share/modsecurity-crs",
		"/etc/httpd/modsecurity.d/activated_rules",
	}
	crsPath := ""
	for _, p := range crsPaths {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			crsPath = p
			break
		}
	}

	olsConf := cfg.getOLSConfPath()
	moduleEnabled := false
	if b, err := os.ReadFile(olsConf); err == nil {
		txt := string(b)
		if strings.Contains(txt, "module mod_security") || strings.Contains(txt, "mod_security.so") {
			moduleEnabled = true
		}
	}

	return map[string]any{
		"experimental":      true,
		"module_installed":  modPath != "",
		"module_path":       modPath,
		"module_configured": moduleEnabled,
		"crs_installed":     crsPath != "",
		"crs_path":          crsPath,
		"bridge_note":       ".htaccess SecRuleEngine bridge supports ONLY On/Off; DetectionOnly is blocked by panel because LiteHTTPD treats it as On with a warning. Configure DetectionOnly natively in OLS vhost/global mod_security.",
	}, nil
}

func extractPubkeyKID(line string) string {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return ""
	}
	if idx := strings.IndexByte(t, '='); idx > 0 {
		return strings.TrimSpace(t[:idx])
	}
	fields := strings.Fields(t)
	if len(fields) >= 2 {
		return fields[0]
	}
	return ""
}

func parsePubkeysFile(content string) []string {
	kids := make([]string, 0)
	seen := make(map[string]bool)
	for _, raw := range strings.Split(content, "\n") {
		kid := extractPubkeyKID(raw)
		if kid != "" && !seen[kid] {
			seen[kid] = true
			kids = append(kids, kid)
		}
	}
	return kids
}

func ensureRootDir(dir string, perm os.FileMode) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("refusing symlink or non-directory %s", dir)
		}
		if os.Geteuid() == 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				return fmt.Errorf("%s must be owned by root", dir)
			}
			_ = os.Chmod(dir, perm)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(dir, 0, 0)
		_ = os.Chmod(dir, perm)
	}
	return nil
}

func parsePrivKeyKID(content []byte) string {
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "kid=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "kid="))
		}
	}
	return ""
}

// checkPrivateKeyStrict verifies the Ed25519 private key has zero symlinks, root ownership,
// and strictly owner-only permissions (perm &^ 0o600 == 0, rejecting 0644/0444/group/other bits).
func checkPrivateKeyStrict(walkStart, privKeyPath string, requireRoot bool) (string, error) {
	fi, err := checkPathNoSymlinkRootOwned(walkStart, privKeyPath, requireRoot)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&^0o600 != 0 {
		return "", fmt.Errorf("private key %s has insecure permissions %04o (must be 0600 or stricter)", privKeyPath, fi.Mode().Perm())
	}
	raw, _, err := readM5RegularNoFollow(privKeyPath, 64<<10)
	if err != nil {
		return "", err
	}
	kid := parsePrivKeyKID(raw)
	clear(raw)
	return kid, nil
}

func runLitehttpdPolicyStatus(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicyStatus(cfg, raw)
	if err != nil {
		return nil, err
	}
	etcDir := cfg.getLitehttpdEtcDir()
	privKeyPath := filepath.Join(etcDir, "policy.key")
	pubKeyPath := filepath.Join(etcDir, "policy-pubkeys.txt")
	policyBin := findExistingTool(litehttpdPolicyBin, litehttpdPolicyFallback)

	privKeyExists := false
	privKeyMode := ""
	privKeyInsecure := false
	activeKID := ""
	if fi, err := os.Lstat(privKeyPath); err == nil && fi.Mode().IsRegular() {
		privKeyExists = true
		privKeyMode = fmt.Sprintf("%04o", fi.Mode().Perm())
		if fi.Mode().Perm()&^0o600 != 0 {
			privKeyInsecure = true
		} else if b, _, rErr := readM5RegularNoFollow(privKeyPath, 64<<10); rErr == nil {
			activeKID = parsePrivKeyKID(b)
			clear(b)
		}
	}

	kids := make([]string, 0)
	pubKeyExists := false
	if b, _, err := readM5RegularNoFollow(pubKeyPath, 256<<10); err == nil {
		pubKeyExists = true
		kids = parsePubkeysFile(string(b))
	}

	res := map[string]any{
		"cli_available":     policyBin != "",
		"cli_path":          policyBin,
		"priv_key_path":     privKeyPath,
		"priv_key_exists":   privKeyExists,
		"priv_key_mode":     privKeyMode,
		"priv_key_insecure": privKeyInsecure,
		"active_kid":        activeKID,
		"pub_key_path":      pubKeyPath,
		"pub_key_exists":    pubKeyExists,
		"active_kids":       kids,
	}
	if a.Site != "" {
		manifestPath := filepath.Join(etcDir, "manifests", a.Site+".manifest.txt")
		_, mErr := os.Lstat(manifestPath)
		res["manifest_path"] = manifestPath
		res["manifest_exists"] = mErr == nil

		siteHome := filepath.Join(cfg.sitesRoot, a.Site, "home")
		sigExists := false
		if root, err := os.OpenRoot(siteHome); err == nil {
			if fi, sErr := root.Lstat(".htaccess.sig"); sErr == nil && fi.Mode().IsRegular() {
				sigExists = true
			}
			_ = root.Close()
		}
		res["site"] = a.Site
		res["sig_exists"] = sigExists
	}
	return res, nil
}

func zeroFileBytes(path string, maxBytes int64) {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxBytes {
		return
	}
	zeros := make([]byte, fi.Size())
	_, _ = f.WriteAt(zeros, 0)
	_ = f.Sync()
}

func runLitehttpdPolicyKeygen(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicyKeygen(raw)
	if err != nil {
		return nil, err
	}
	policyBin := findExistingTool(litehttpdPolicyBin, litehttpdPolicyFallback)
	if policyBin == "" {
		return nil, errors.New("litehttpd-policy binary not installed")
	}

	policyEtcMu.Lock()
	defer policyEtcMu.Unlock()

	etcDir := cfg.getLitehttpdEtcDir()
	if err := ensureRootDir(etcDir, 0o755); err != nil {
		return nil, err
	}
	privKeyPath := filepath.Join(etcDir, "policy.key")
	pubKeyPath := filepath.Join(etcDir, "policy-pubkeys.txt")

	if _, err := os.Lstat(privKeyPath); err == nil && !a.Rotate {
		return nil, errors.New("policy private key already exists; pass rotate=true for zero-downtime key rotation")
	}

	tmpDir, err := os.MkdirTemp(etcDir, ".llstack-keygen-*")
	if err != nil {
		return nil, fmt.Errorf("create keygen temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	tmpPriv := filepath.Join(tmpDir, "policy.key")
	tmpPub := filepath.Join(tmpDir, "policy.pub")
	defer zeroFileBytes(tmpPriv, 64<<10)
	stdout, stderr, code, err := runRootTool(ctx, policyBin, []string{
		"keygen", "--kid", a.KeyID,
		"--private-out", tmpPriv,
		"--public-out", tmpPub,
		"--force",
	}, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-policy keygen: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-policy keygen exited %d: %s", code, msg)
	}

	newPriv, _, err := readM5RegularNoFollow(tmpPriv, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read generated private key: %w", err)
	}
	defer clear(newPriv)
	newPub, _, err := readM5RegularNoFollow(tmpPub, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read generated public key: %w", err)
	}

	// Merge public keyring so existing signatures remain valid during rotation until revoked.
	var mergedLines []string
	if existingPub, _, rErr := readM5RegularNoFollow(pubKeyPath, 256<<10); rErr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(existingPub)), "\n") {
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			if extractPubkeyKID(t) == a.KeyID {
				continue
			}
			mergedLines = append(mergedLines, t)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(newPub)), "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			mergedLines = append(mergedLines, t)
		}
	}
	mergedPub := strings.Join(mergedLines, "\n") + "\n"

	// Keep at most ONE overwritten backup (policy.key.prev, 0600 root:root) to prevent unbounded stale key accumulation.
	if a.Rotate {
		if oldPriv, _, rErr := readM5RegularNoFollow(privKeyPath, 64<<10); rErr == nil {
			_ = writeFileAtomic(privKeyPath+".prev", oldPriv, 0o600)
			clear(oldPriv)
		}
	}

	// Install updated public keyring FIRST, then atomically swap private key (0600 root:root via fd).
	if err := writeFileAtomic(pubKeyPath, []byte(mergedPub), 0o644); err != nil {
		return nil, fmt.Errorf("install public keyring: %w", err)
	}
	if err := writeFileAtomic(privKeyPath, newPriv, 0o600); err != nil {
		return nil, fmt.Errorf("install private key: %w", err)
	}
	stampTouched, stampErr := touchWorkerVaultStampIfEnabled(cfg)
	newEpoch, epochStatus, epochErr := BumpLitehttpdPolicyEpoch(cfg.getLitehttpdMetricsShmPath())

	res := map[string]any{
		"kid":                        a.KeyID,
		"rotated":                    a.Rotate,
		"active_kids":                parsePubkeysFile(mergedPub),
		"pub_key_path":               pubKeyPath,
		"worker_vault_stamp_touched": stampTouched,
		"policy_epoch":               newEpoch,
		"epoch_status":               epochStatus,
	}
	if stampErr != nil {
		res["worker_vault_stamp_error"] = stampErr.Error()
	}
	if epochErr != nil {
		res["epoch_error"] = epochErr.Error()
	}
	return res, nil
}

func runLitehttpdPolicyRevokeKey(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicyRevokeKey(raw)
	if err != nil {
		return nil, err
	}

	policyEtcMu.Lock()
	defer policyEtcMu.Unlock()

	etcDir := cfg.getLitehttpdEtcDir()
	pubKeyPath := filepath.Join(etcDir, "policy-pubkeys.txt")
	existingPub, _, err := readM5RegularNoFollow(pubKeyPath, 256<<10)
	if err != nil {
		return nil, fmt.Errorf("read public keyring: %w", err)
	}
	var kept []string
	removed := false
	for _, line := range strings.Split(strings.TrimSpace(string(existingPub)), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if extractPubkeyKID(t) == a.KeyID {
			removed = true
			continue
		}
		kept = append(kept, t)
	}
	if !removed {
		return nil, fmt.Errorf("kid %q not found in keyring", a.KeyID)
	}
	if len(kept) == 0 {
		return nil, errors.New("refusing to revoke the last active public key (rotate to a new key first or use emergency unlock)")
	}
	out := strings.Join(kept, "\n") + "\n"
	if err := writeFileAtomic(pubKeyPath, []byte(out), 0o644); err != nil {
		return nil, fmt.Errorf("write public keyring: %w", err)
	}
	stampTouched, stampErr := touchWorkerVaultStampIfEnabled(cfg)

	// Clean up previous private key backup if it belongs to the revoked kid.
	prevKeyPath := filepath.Join(etcDir, "policy.key.prev")
	if b, _, rErr := readM5RegularNoFollow(prevKeyPath, 64<<10); rErr == nil {
		prevKID := parsePrivKeyKID(b)
		clear(b)
		if prevKID == a.KeyID {
			_ = os.Remove(prevKeyPath)
		}
	}

	res := map[string]any{
		"revoked_kid":                a.KeyID,
		"active_kids":                parsePubkeysFile(out),
		"worker_vault_stamp_touched": stampTouched,
	}
	if stampErr != nil {
		res["worker_vault_stamp_error"] = stampErr.Error()
	}
	newEpoch, epochStatus, epochErr := BumpLitehttpdPolicyEpoch(cfg.getLitehttpdMetricsShmPath())
	res["policy_epoch"] = newEpoch
	res["epoch_status"] = epochStatus
	if epochErr != nil {
		res["epoch_error"] = epochErr.Error()
	}
	return res, nil
}

// writeFileAtomicInRoot atomically installs a regular file inside an os.OpenRoot handle
// using O_CREATE|O_EXCL|O_NOFOLLOW + fd-level Chmod/Chown/Sync + root.Rename (zero symlink TOCTOU).
func writeFileAtomicInRoot(root *os.Root, name string, data []byte, perm os.FileMode, rootOwned bool) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := "." + name + ".llstack-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if rootOwned && os.Geteuid() == 0 {
		if err := f.Chown(0, 0); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := verifySameFileInRoot(root, f, tmpName); err != nil {
		_ = f.Close()
		return err
	}
	if err := root.Rename(tmpName, name); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup = false
		return err
	}
	cleanup = false
	return nil
}

func runLitehttpdPolicySign(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicySign(cfg, raw)
	if err != nil {
		return nil, err
	}
	policyBin := findExistingTool(litehttpdPolicyBin, litehttpdPolicyFallback)
	if policyBin == "" {
		return nil, errors.New("litehttpd-policy binary not installed")
	}

	// Lock ordering invariant: acquire per-site lock BEFORE policyEtcMu.
	unlockSite, err := lockHtaccessSiteCtx(ctx, cfg, a.Site)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.policy_sign lock: %w", err)
	}
	defer unlockSite()

	policyEtcMu.Lock()
	defer policyEtcMu.Unlock()

	etcDir := cfg.getLitehttpdEtcDir()
	privKeyPath := filepath.Join(etcDir, "policy.key")
	walkStart := "/"
	if cfg.litehttpdEtcDir != "" {
		walkStart = cfg.litehttpdEtcDir
	}
	activeKID, err := checkPrivateKeyStrict(walkStart, privKeyPath, cfg.litehttpdEtcDir == "" && os.Geteuid() == 0)
	if err != nil {
		return nil, fmt.Errorf("policy private key check failed: %w", err)
	}

	// Open site home via os.OpenRoot and read .htaccess strictly via O_NOFOLLOW fd so the
	// root-privileged litehttpd-policy binary NEVER traverses or writes inside a tenant-writable dir.
	siteHome := filepath.Join(cfg.sitesRoot, a.Site, "home")
	root, err := os.OpenRoot(siteHome)
	if err != nil {
		return nil, fmt.Errorf("open site home %s: %w", siteHome, err)
	}
	defer root.Close()

	htFile, err := root.OpenFile(".htaccess", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf(".htaccess open failed for site %s: %w", a.Site, err)
	}
	htInfo, err := htFile.Stat()
	if err != nil {
		_ = htFile.Close()
		return nil, fmt.Errorf(".htaccess stat failed for site %s: %w", a.Site, err)
	}
	if !htInfo.Mode().IsRegular() || htInfo.Size() > htaccessMaxBytes {
		_ = htFile.Close()
		return nil, fmt.Errorf("refusing non-regular or oversized .htaccess for site %s", a.Site)
	}
	htBytes, err := io.ReadAll(io.LimitReader(htFile, htaccessMaxBytes+1))
	_ = htFile.Close()
	if err != nil || len(htBytes) > htaccessMaxBytes {
		return nil, fmt.Errorf("read .htaccess failed for site %s", a.Site)
	}
	sum := sha256.Sum256(htBytes)
	htSHA256 := hex.EncodeToString(sum[:])
	if a.ExpectedSHA256 != "" && htSHA256 != a.ExpectedSHA256 {
		return nil, fmt.Errorf("litehttpd.policy_sign: .htaccess changed before signing (sha256 mismatch: got %s, expected %s)", htSHA256[:16], a.ExpectedSHA256[:16])
	}
	if HasHtaccessDetectionOnly(string(htBytes)) {
		return nil, errors.New("litehttpd.policy_sign: refusing to sign .htaccess containing forbidden SecRuleEngine DetectionOnly")
	}

	// Stage .htaccess inside a root-only 0700 directory so litehttpd-audit & litehttpd-policy
	// operate exclusively on the exact immutable root-controlled copy (eliminates audit bypass & symlink TOCTOU).
	stageParent := cfg.stageDir
	if stageParent == "" {
		stageParent = os.TempDir()
	}
	if err := os.MkdirAll(stageParent, 0o700); err != nil {
		return nil, fmt.Errorf("prepare policy sign stage dir: %w", err)
	}
	tmpStage, err := os.MkdirTemp(stageParent, "policy-sign-*")
	if err != nil {
		return nil, fmt.Errorf("create policy sign temp dir: %w", err)
	}
	defer os.RemoveAll(tmpStage)
	if err := os.Chmod(tmpStage, 0o700); err != nil {
		return nil, err
	}

	stagedHT := filepath.Join(tmpStage, ".htaccess")
	if err := os.WriteFile(stagedHT, htBytes, 0o600); err != nil {
		return nil, fmt.Errorf("stage .htaccess copy: %w", err)
	}

	// Re-audit the exact staged bytes with litehttpd-audit --strict before signing.
	// In production (root + default system etcDir), fail closed if litehttpd-audit is missing.
	auditBin := findExistingTool(litehttpdAuditBin, "/usr/local/lsws/bin/litehttpd-audit")
	if auditBin == "" && cfg.litehttpdEtcDir == "" && os.Geteuid() == 0 {
		return nil, errors.New("litehttpd.policy_sign: litehttpd-audit binary not found; refusing to sign without strict audit")
	}
	if auditBin != "" {
		aOut, aErrOut, aCode, aErr := runRootTool(ctx, auditBin, []string{"--strict", "--json", stagedHT}, 15*time.Second)
		if aErr != nil {
			return nil, fmt.Errorf("litehttpd-audit --strict before signing: %w", aErr)
		}
		if aCode != 0 {
			msg := strings.TrimSpace(string(aErrOut))
			if msg == "" {
				msg = strings.TrimSpace(string(aOut))
			}
			return nil, fmt.Errorf("litehttpd.policy_sign: refusing to sign .htaccess rejected by litehttpd-audit --strict (exit %d): %s", aCode, msg)
		}
	}

	argv := []string{
		"sign",
		"--key", privKeyPath,
		"--domain", a.Site,
		"--root", tmpStage,
		"--version", strconv.FormatInt(a.Version, 10),
		"--expires", a.Expires,
		stagedHT,
	}
	stdout, stderr, code, err := runRootTool(ctx, policyBin, argv, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-policy sign: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-policy sign exited %d: %s", code, msg)
	}

	sigBytes, _, err := readM5RegularNoFollow(filepath.Join(tmpStage, ".htaccess.sig"), 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read staged .htaccess.sig: %w", err)
	}

	// Atomically install .htaccess.sig into siteHome using os.OpenRoot + fd-level chmod/chown.
	if err := writeFileAtomicInRoot(root, ".htaccess.sig", sigBytes, 0o644, true); err != nil {
		return nil, fmt.Errorf("install .htaccess.sig safely: %w", err)
	}

	manifestPath := ""
	if a.GenerateManifest {
		manDir := filepath.Join(etcDir, "manifests")
		if err := ensureRootDir(manDir, 0o755); err != nil {
			return nil, fmt.Errorf("ensure manifest dir: %w", err)
		}
		stagedManifest := filepath.Join(tmpStage, "manifest.txt")
		mOut, mErrOut, mCode, mErr := runRootTool(ctx, policyBin, []string{
			"manifest-gen",
			"--domain", a.Site,
			"--root", tmpStage,
			"--out", stagedManifest,
		}, 15*time.Second)
		if mErr != nil {
			return nil, fmt.Errorf("litehttpd-policy manifest-gen: %w", mErr)
		}
		if mCode != 0 {
			msg := strings.TrimSpace(string(mErrOut))
			if msg == "" {
				msg = strings.TrimSpace(string(mOut))
			}
			return nil, fmt.Errorf("litehttpd-policy manifest-gen exited %d: %s", mCode, msg)
		}
		manBytes, _, rErr := readM5RegularNoFollow(stagedManifest, 256<<10)
		if rErr != nil {
			return nil, fmt.Errorf("read staged manifest: %w", rErr)
		}
		manifestPath = filepath.Join(manDir, a.Site+".manifest.txt")
		if err := writeFileAtomic(manifestPath, manBytes, 0o644); err != nil {
			return nil, fmt.Errorf("install manifest atomically: %w", err)
		}
	}

	newEpoch, epochStatus, epochErr := BumpLitehttpdPolicyEpoch(cfg.getLitehttpdMetricsShmPath())
	res := map[string]any{
		"site":            a.Site,
		"kid":             activeKID,
		"version":         a.Version,
		"expires":         a.Expires,
		"htaccess_sha256": htSHA256,
		"manifest_path":   manifestPath,
		"policy_epoch":    newEpoch,
		"epoch_status":    epochStatus,
	}
	if epochErr != nil {
		res["epoch_error"] = epochErr.Error()
	}
	return res, nil
}

func runLitehttpdPolicyVerify(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicyVerify(cfg, raw)
	if err != nil {
		return nil, err
	}
	policyBin := findExistingTool(litehttpdPolicyBin, litehttpdPolicyFallback)
	if policyBin == "" {
		return nil, errors.New("litehttpd-policy binary not installed")
	}

	etcDir := cfg.getLitehttpdEtcDir()
	pubKeyPath := filepath.Join(etcDir, "policy-pubkeys.txt")
	siteHome := filepath.Join(cfg.sitesRoot, a.Site, "home")
	htPath := filepath.Join(siteHome, ".htaccess")

	argv := []string{
		"verify",
		"--keyring", pubKeyPath,
		"--domain", a.Site,
		"--root", siteHome,
	}
	manifestPath := filepath.Join(etcDir, "manifests", a.Site+".manifest.txt")
	if fi, mErr := os.Lstat(manifestPath); mErr == nil && fi.Mode().IsRegular() {
		argv = append(argv, "--manifest", manifestPath)
	}
	argv = append(argv, htPath)

	stdout, stderr, code, err := runAsSiteUser(ctx, a.Site, cfg.sitesRoot, policyBin, argv)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-policy verify: %w", err)
	}
	return map[string]any{
		"site":      a.Site,
		"verified":  code == 0,
		"exit_code": code,
		"stdout":    strings.TrimSpace(string(stdout)),
		"stderr":    strings.TrimSpace(string(stderr)),
	}, nil
}

func runLitehttpdPolicyUnlock(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validatePolicyUnlock(cfg, raw)
	if err != nil {
		return nil, err
	}
	// Lock ordering invariant: acquire per-site lock BEFORE policyEtcMu.
	unlockSite, err := lockHtaccessSiteCtx(ctx, cfg, a.Site)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.policy_unlock lock: %w", err)
	}
	defer unlockSite()

	policyEtcMu.Lock()
	defer policyEtcMu.Unlock()
	etcDir := cfg.getLitehttpdEtcDir()
	manifestPath := filepath.Join(etcDir, "manifests", a.Site+".manifest.txt")
	manifestRemoved := false
	if fi, err := os.Lstat(manifestPath); err == nil && fi.Mode().IsRegular() {
		if rErr := os.Remove(manifestPath); rErr == nil {
			manifestRemoved = true
		}
	}

	sigRemoved := false
	siteHome := filepath.Join(cfg.sitesRoot, a.Site, "home")
	if root, err := os.OpenRoot(siteHome); err == nil {
		if fi, sErr := root.Lstat(".htaccess.sig"); sErr == nil && fi.Mode().IsRegular() {
			if rErr := root.Remove(".htaccess.sig"); rErr == nil {
				sigRemoved = true
			}
		}
		_ = root.Close()
	}

	newEpoch, epochStatus, epochErr := BumpLitehttpdPolicyEpoch(cfg.getLitehttpdMetricsShmPath())
	res := map[string]any{
		"site":             a.Site,
		"unlocked":         true,
		"manifest_removed": manifestRemoved,
		"sig_removed":      sigRemoved,
		"policy_epoch":     newEpoch,
		"epoch_status":     epochStatus,
	}
	if epochErr != nil {
		res["epoch_error"] = epochErr.Error()
	}
	return res, nil
}

func runLitehttpdFirewalldStatus(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldStatus(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return map[string]any{
			"state":     "not_installed",
			"available": false,
			"reason":    "litehttpd-firewalld binary is not installed",
		}, nil
	}
	if _, err := os.Stat(litehttpdFirewalldSock); err != nil {
		return map[string]any{
			"state":     "daemon_offline",
			"available": false,
			"socket":    litehttpdFirewalldSock,
			"reason":    "litehttpd-firewalld.service is not running (socket unavailable)",
		}, nil
	}

	argv := []string{"status", "--json"}
	if a.Source != "" {
		argv = append(argv, "--source", a.Source)
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, argv, 10*time.Second)
	if err != nil {
		return map[string]any{
			"state":     "daemon_offline",
			"available": false,
			"reason":    err.Error(),
		}, nil
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return map[string]any{
			"state":     "daemon_offline",
			"available": false,
			"reason":    fmt.Sprintf("status exited %d: %s", code, msg),
		}, nil
	}

	var parsed any
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &parsed); err != nil {
		return map[string]any{
			"state":     "error",
			"available": false,
			"reason":    "invalid JSON from litehttpd-firewalld status",
		}, nil
	}
	return map[string]any{
		"state":     "ok",
		"available": true,
		"status":    parsed,
	}, nil
}

func runLitehttpdFirewalldMetrics(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a firewalldMetricsArgs
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.firewalld_metrics: %w", err)
		}
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return map[string]any{
			"state":     "not_installed",
			"available": false,
			"reason":    "litehttpd-firewalld binary is not installed",
		}, nil
	}

	shmExists := false
	if _, err := os.Stat(litehttpdMetricsShmPath); err == nil {
		shmExists = true
	}
	sockExists := false
	if _, err := os.Stat(litehttpdFirewalldSock); err == nil {
		sockExists = true
	}
	if !shmExists && !sockExists {
		return map[string]any{
			"state":          "metrics_unavailable",
			"available":      false,
			"shm_present":    false,
			"daemon_running": false,
			"reason":         "neither /run/litehttpd/metrics.shm nor /run/litehttpd-firewalld/firewall.sock is present",
		}, nil
	}

	stdout, stderr, code, err := runRootTool(ctx, fwBin, []string{"metrics", "--json"}, 10*time.Second)
	if err != nil {
		return map[string]any{
			"state":          "metrics_unavailable",
			"available":      false,
			"shm_present":    shmExists,
			"daemon_running": sockExists,
			"reason":         err.Error(),
		}, nil
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return map[string]any{
			"state":          "metrics_unavailable",
			"available":      false,
			"shm_present":    shmExists,
			"daemon_running": sockExists,
			"reason":         fmt.Sprintf("metrics exited %d: %s", code, msg),
		}, nil
	}

	var parsed any
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &parsed); err != nil {
		return map[string]any{
			"state":          "error",
			"available":      false,
			"shm_present":    shmExists,
			"daemon_running": sockExists,
			"reason":         "invalid JSON from litehttpd-firewalld metrics",
		}, nil
	}
	return map[string]any{
		"state":          "ok",
		"available":      true,
		"shm_present":    shmExists,
		"daemon_running": sockExists,
		"metrics":        parsed,
	}, nil
}

func runLitehttpdFirewalldBan(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldBan(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return nil, errors.New("litehttpd-firewalld binary is not installed")
	}
	argv := []string{"ban", a.Target, "--source", a.Source}
	if a.TTL > 0 {
		argv = append(argv, "--ttl", strconv.FormatInt(a.TTL, 10))
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, argv, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-firewalld ban: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-firewalld ban failed (exit %d): %s", code, msg)
	}
	return map[string]any{
		"target": a.Target,
		"ttl":    a.TTL,
		"source": a.Source,
		"output": strings.TrimSpace(string(stdout)),
	}, nil
}

func runLitehttpdFirewalldUnban(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldUnban(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return nil, errors.New("litehttpd-firewalld binary is not installed")
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, []string{"unban", a.Target}, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-firewalld unban: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-firewalld unban failed (exit %d): %s", code, msg)
	}
	return map[string]any{
		"target": a.Target,
		"output": strings.TrimSpace(string(stdout)),
	}, nil
}

func runLitehttpdFirewalldFlush(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldFlush(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return nil, errors.New("litehttpd-firewalld binary is not installed")
	}
	var argv []string
	if a.All {
		argv = []string{"flush", "--all", "--yes"}
	} else {
		argv = []string{"flush", "--source", a.Source}
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, argv, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-firewalld flush: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-firewalld flush failed (exit %d): %s", code, msg)
	}
	return map[string]any{
		"all":    a.All,
		"source": a.Source,
		"output": strings.TrimSpace(string(stdout)),
	}, nil
}

// touchWorkerVaultStampIfEnabled safely touches <olsConfDir>/worker_vault.conf.stamp
// (using O_NOFOLLOW) when httpd_config.conf has `workerVault 1`.
func touchWorkerVaultStampIfEnabled(cfg *runtimeCfg) (bool, error) {
	confPath := cfg.getOLSConfPath()
	if !detectOLSIdentity(confPath).WorkerVault {
		return false, nil
	}
	stampPath := filepath.Join(filepath.Dir(confPath), "worker_vault.conf.stamp")
	if fi, err := os.Lstat(stampPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return false, fmt.Errorf("refusing non-regular or symlink stamp path %s", stampPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := os.OpenFile(stampPath, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return false, fmt.Errorf("touch %s: %w", stampPath, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close %s: %w", stampPath, err)
	}
	now := time.Now()
	if err := os.Chtimes(stampPath, now, now); err != nil {
		return false, fmt.Errorf("chtimes %s: %w", stampPath, err)
	}
	return true, nil
}

func runLitehttpdFirewalldWhitelist(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		var a firewalldWhitelistArgs
		if err := strictDecode(raw, &a); err != nil {
			return nil, fmt.Errorf("litehttpd.firewalld_whitelist: %w", err)
		}
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return map[string]any{
			"state":     "not_installed",
			"available": false,
			"reason":    "litehttpd-firewalld binary is not installed",
		}, nil
	}
	if _, err := os.Stat(litehttpdFirewalldSock); err != nil {
		return map[string]any{
			"state":     "daemon_offline",
			"available": false,
			"socket":    litehttpdFirewalldSock,
			"reason":    "litehttpd-firewalld.service is not running (socket unavailable)",
		}, nil
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, []string{"whitelist", "--json"}, 10*time.Second)
	if err != nil {
		return map[string]any{
			"state":     "daemon_offline",
			"available": false,
			"reason":    err.Error(),
		}, nil
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return map[string]any{
			"state":     "error",
			"available": false,
			"reason":    fmt.Sprintf("whitelist exited %d: %s", code, msg),
		}, nil
	}
	var parsed any
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &parsed); err != nil {
		return map[string]any{
			"state":     "error",
			"available": false,
			"reason":    "invalid JSON from litehttpd-firewalld whitelist",
		}, nil
	}
	return map[string]any{
		"state":     "ok",
		"available": true,
		"whitelist": parsed,
	}, nil
}

func runLitehttpdFirewalldAllow(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldAllow(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return nil, errors.New("litehttpd-firewalld binary is not installed")
	}
	argv := []string{"allow", a.Target}
	if a.Note != "" {
		argv = append(argv, "--note", a.Note)
	}
	if a.Force {
		argv = append(argv, "--force")
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, argv, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-firewalld allow: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-firewalld allow failed (exit %d): %s", code, msg)
	}
	return map[string]any{
		"target": a.Target,
		"note":   a.Note,
		"force":  a.Force,
		"output": strings.TrimSpace(string(stdout)),
	}, nil
}

func runLitehttpdFirewalldUnallow(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	a, err := validateFirewalldUnallow(raw)
	if err != nil {
		return nil, err
	}
	fwBin := findExistingTool(litehttpdFirewalldBin, litehttpdFirewalldAlt)
	if fwBin == "" {
		return nil, errors.New("litehttpd-firewalld binary is not installed")
	}
	stdout, stderr, code, err := runRootTool(ctx, fwBin, []string{"unallow", a.Target}, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("litehttpd-firewalld unallow: %w", err)
	}
	if code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("litehttpd-firewalld unallow failed (exit %d): %s", code, msg)
	}
	return map[string]any{
		"target": a.Target,
		"output": strings.TrimSpace(string(stdout)),
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".llstack-atomic-*")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
