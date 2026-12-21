//go:build linux

package priv

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLockHtaccessSiteCtxCancelAndFlock(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCfg()
	cfg.stageDir = tmp

	lockPath := htaccessSiteLockPath(cfg, "site001")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("acquire test flock: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := lockHtaccessSiteCtx(ctx, cfg, "site001"); err == nil {
		t.Fatal("expected lockHtaccessSiteCtx to fail when flock is held and ctx expires")
	}

	// Verify policy_unlock respects the same site lock before policyEtcMu.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel2()
	if _, err := runLitehttpdPolicyUnlock(ctx2, cfg, mustJSON(t, map[string]any{
		"site":    "site001",
		"confirm": "UNLOCK-POLICY-site001",
	})); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("expected policy_unlock lock error while flock held, got %v", err)
	}

	// Releasing flock allows acquisition immediately.
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockHtaccessSiteCtx(context.Background(), cfg, "site001")
	if err != nil {
		t.Fatalf("expected lockHtaccessSiteCtx to succeed after release: %v", err)
	}
	unlock()
}

func TestVerifySameFileInRootAndPath(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	f, err := root.OpenFile("tmp.file", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if err := verifySameFileInRoot(root, f, "tmp.file"); err != nil {
		t.Fatalf("expected matching inode in root to pass: %v", err)
	}
	if err := verifySameFilePath(f, filepath.Join(dir, "tmp.file")); err != nil {
		t.Fatalf("expected matching inode on path to pass: %v", err)
	}

	// Swap directory entry with a brand-new inode.
	p := filepath.Join(dir, "tmp.file")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifySameFileInRoot(root, f, "tmp.file"); err == nil || !strings.Contains(err.Error(), "inode changed") {
		t.Fatalf("expected inode mismatch in root, got %v", err)
	}
	if err := verifySameFilePath(f, p); err == nil || !strings.Contains(err.Error(), "inode changed") {
		t.Fatalf("expected inode mismatch on path, got %v", err)
	}
}

func TestZeroFileBytesAndPolicyEpochBumps(t *testing.T) {
	tmp := t.TempDir()
	secretPath := filepath.Join(tmp, "policy.key")
	if err := os.WriteFile(secretPath, []byte("TOP-SECRET-KEY-MATERIAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	zeroFileBytes(secretPath, 64<<10)
	after, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range after {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %x", i, b)
		}
	}

	// policy_unlock & policy_revoke_key must bump CL9 policy_epoch in SHM.
	etcDir := filepath.Join(tmp, "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(etcDir, "policy-pubkeys.txt")
	if err := os.WriteFile(pubPath, []byte("k1=ed25519:AAAA\nk2=ed25519:BBBB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shmPath := filepath.Join(tmp, "metrics.shm")
	if err := os.WriteFile(shmPath, buildTestSHMPage(FeatCL9, 5), 0o600); err != nil {
		t.Fatal(err)
	}
	siteHome := filepath.Join(tmp, "sites", "site001", "home")
	if err := os.MkdirAll(siteHome, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := testCfg()
	cfg.stageDir = filepath.Join(tmp, "stage")
	cfg.sitesRoot = filepath.Join(tmp, "sites")
	cfg.litehttpdEtcDir = etcDir
	cfg.metricsShmPath = shmPath

	revRes, err := runLitehttpdPolicyRevokeKey(context.Background(), cfg, mustJSON(t, map[string]any{"kid": "k1"}))
	if err != nil {
		t.Fatalf("policy_revoke_key: %v", err)
	}
	if revRes["epoch_status"] != "bumped" || revRes["policy_epoch"] != uint64(6) {
		t.Fatalf("expected policy_epoch bumped to 6 after revoke, got %+v", revRes)
	}

	unlockRes, err := runLitehttpdPolicyUnlock(context.Background(), cfg, mustJSON(t, map[string]any{
		"site":    "site001",
		"confirm": "UNLOCK-POLICY-site001",
	}))
	if err != nil {
		t.Fatalf("policy_unlock: %v", err)
	}
	if unlockRes["epoch_status"] != "bumped" || unlockRes["policy_epoch"] != uint64(7) {
		t.Fatalf("expected policy_epoch bumped to 7 after unlock, got %+v", unlockRes)
	}
}

func TestDetectOLSIdentityBlockDepthAndTriState(t *testing.T) {
	tmp := t.TempDir()

	// 1. Missing file -> WorkerVaultUnknown=true
	idMissing := detectOLSIdentity(filepath.Join(tmp, "missing.conf"))
	if idMissing.WorkerVault || !idMissing.WorkerVaultUnknown {
		t.Fatalf("expected missing conf to yield unknown workerVault, got %+v", idMissing)
	}

	// 2. Unrecognized workerVault value -> WorkerVaultUnknown=true
	cBad := filepath.Join(tmp, "bad.conf")
	if err := os.WriteFile(cBad, []byte("user nobody\ngroup nogroup\nworkerVault maybe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	idBad := detectOLSIdentity(cBad)
	if idBad.WorkerVault || !idBad.WorkerVaultUnknown {
		t.Fatalf("expected unrecognized workerVault to be unknown, got %+v", idBad)
	}

	// 3. Block-depth awareness + inline comment stripping
	cNested := filepath.Join(tmp, "nested.conf")
	nested := `
# comment with { unbalanced brace
virtualhost evil {
  user eviluser
  group evilgroup
  workerUser evilworker
  workerVault 1
}
module mod_test {
  param <<<END
  } # fake close inside heredoc
  END
  workerVault 1
}
user realmaster # master user
group nogroup # worker group
workerUser realworker
workerVault off # explicitly disabled
`
	if err := os.WriteFile(cNested, []byte(nested), 0o644); err != nil {
		t.Fatal(err)
	}
	idNested := detectOLSIdentity(cNested)
	if idNested.MasterUser != "realmaster" || idNested.WorkerUser != "realworker" || idNested.WorkerGroup != "nogroup" || idNested.WorkerVault || idNested.WorkerVaultUnknown {
		t.Fatalf("unexpected block-depth parsed identity: %+v", idNested)
	}

	// 4. Absent top-level workerVault in readable file -> false, unknown=false
	cAbsent := filepath.Join(tmp, "absent.conf")
	if err := os.WriteFile(cAbsent, []byte("user nobody\ngroup nogroup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	idAbsent := detectOLSIdentity(cAbsent)
	if idAbsent.WorkerVault || idAbsent.WorkerVaultUnknown {
		t.Fatalf("expected absent workerVault to default off/known, got %+v", idAbsent)
	}

	// 5. "on" / "true" enable workerVault
	for _, val := range []string{"1", "on", "ON", "true"} {
		c := filepath.Join(tmp, "on_"+val+".conf")
		if err := os.WriteFile(c, []byte("user nobody\ngroup nogroup\nworkerVault "+val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := detectOLSIdentity(c)
		if !got.WorkerVault || got.WorkerVaultUnknown {
			t.Fatalf("workerVault %q: expected true/known, got %+v", val, got)
		}
	}
}

func TestEdgeJWTSecretSyncHardeningAndAuditLog(t *testing.T) {
	tmp := t.TempDir()
	etcDir := filepath.Join(tmp, "etc")
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	cfg := testCfg()
	cfg.litehttpdEtcDir = etcDir
	cfg.olsConfPath = olsConf

	// 1. Control chars rejected
	for _, badSecret := range []string{
		strings.Repeat("a", 32) + "\n",
		strings.Repeat("a", 32) + "\r",
		strings.Repeat("a", 32) + "\x00",
		strings.Repeat("a", 32) + "\x1f",
		strings.Repeat("a", 32) + "\x7f",
	} {
		if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerVault 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		raw := mustJSON(t, map[string]any{"site": "site001", "secret_id": "k1", "secret": badSecret})
		if _, err := validateEdgeJWTSecretSync(cfg, raw); err == nil {
			t.Errorf("expected control-char secret %q rejected", badSecret)
		}
	}

	// 2. Unknown workerVault rejected (fail-closed)
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerVault bogus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rawOK := mustJSON(t, map[string]any{
		"site":      "site001",
		"secret_id": "k1",
		"secret":    "super-secret-jwt-key-1234567890-abcdef",
	})
	if _, err := validateEdgeJWTSecretSync(cfg, rawOK); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("expected unknown workerVault fail-closed rejection, got %v", err)
	}

	// 3. ensureEdgeJWTDir refuses empty or root group
	for _, badGroup := range []string{"", "root", "ROOT"} {
		if _, err := ensureEdgeJWTDir(filepath.Join(tmp, "edge-"+badGroup), badGroup); err == nil {
			t.Errorf("expected ensureEdgeJWTDir to reject group %q", badGroup)
		}
	}

	// 4. Priv audit log omits sha256 for litehttpd.edge_jwt_secret_sync
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerVault 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.panelUID = uint32(os.Getuid())
	cfg.panelGID = uint32(os.Getgid())
	logPath := filepath.Join(tmp, "priv.log")
	pl, err := openPrivLog(logPath, cfg.panelGID)
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmp, "priv.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		pl.close()
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		handleConn(cfg, newRegistry(cfg), pl, conn)
	}()

	client, err := net.Dial("unix", sockPath)
	if err != nil {
		pl.close()
		t.Fatal(err)
	}
	reqBytes, _ := json.Marshal(Request{
		Version:   ProtocolVersion,
		Op:        "litehttpd.edge_jwt_secret_sync",
		RequestID: "req-jwt-1",
		Args:      rawOK,
	})
	if _, err := client.Write(append(reqBytes, '\n')); err != nil {
		client.Close()
		pl.close()
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := client.Read(buf)
	client.Close()
	<-done
	pl.close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.Contains(string(buf[:n]), `"ok":true`) {
		t.Fatalf("expected ok response, got %s", string(buf[:n]))
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logBytes), `"sha256"`) {
		t.Fatalf("priv audit log leaked sha256 for edge_jwt_secret_sync: %s", string(logBytes))
	}
}

func TestExplainSensitiveSubstringsAndStageCleanup(t *testing.T) {
	cfg := testCfg()
	forbidden := []string{
		"X-Custom-Token: abc",
		"X-My-Secret: def",
		"X-Api-Key: ghi",
		"X-Apikey: jkl",
		"X-DB-Passwd: mno",
		"X-User-Password: pqr",
		"X-Credential: stu",
		"X-My-Auth: vwx",
	}
	for _, h := range forbidden {
		raw := mustJSON(t, map[string]any{"site": "site001", "headers": []string{h}})
		if _, err := validateLitehttpdExplain(cfg, raw); err == nil {
			t.Errorf("expected sensitive header %q rejected", h)
		}
	}

	// Stage cleanup removes lht-auth-* / lht-audit-* dirs, preserves others & symlinks.
	stage := t.TempDir()
	authDir := filepath.Join(stage, "lht-auth-123")
	auditDir := filepath.Join(stage, "lht-audit-456")
	keepDir := filepath.Join(stage, "keep-dir")
	targetDir := filepath.Join(stage, "real-target")
	symAuth := filepath.Join(stage, "lht-auth-sym")
	for _, d := range []string{authDir, auditDir, keepDir, targetDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(targetDir, symAuth); err != nil {
		t.Fatal(err)
	}
	cleanupStaleAuditStageDirsOwned(stage, false)
	if _, err := os.Lstat(authDir); !os.IsNotExist(err) {
		t.Errorf("expected %s removed", authDir)
	}
	if _, err := os.Lstat(auditDir); !os.IsNotExist(err) {
		t.Errorf("expected %s removed", auditDir)
	}
	if _, err := os.Lstat(keepDir); err != nil {
		t.Errorf("expected %s preserved: %v", keepDir, err)
	}
	if _, err := os.Lstat(symAuth); err != nil {
		t.Errorf("expected symlink %s skipped/preserved: %v", symAuth, err)
	}
	if _, err := os.Lstat(targetDir); err != nil {
		t.Errorf("expected symlink target %s untouched: %v", targetDir, err)
	}
}

func TestGlobalConfCommentHeredocAndBootstrapRegex(t *testing.T) {
	// Comment containing "<<<EOF" must not hide module litehttpd_htaccess.
	conf := `# top comment <<<EOF
serverName demo
listener Default { # inline <<<IGNORED
  address *:80
}
module litehttpd_htaccess {
  ls_enabled 1
  param <<<END_param
  HTAccessStatCacheTTL 100
  END_param
}
`
	updated, err := UpdateGlobalModConfig(conf, GlobalModConfig{StatCacheTTLMS: "250"})
	if err != nil {
		t.Fatalf("UpdateGlobalModConfig failed: %v", err)
	}
	if strings.Count(updated, "module litehttpd_htaccess") != 1 {
		t.Fatalf("expected existing module block updated (not duplicated):\n%s", updated)
	}
	if !strings.Contains(updated, "HTAccessStatCacheTTL 250") {
		t.Fatalf("expected updated TTL in config:\n%s", updated)
	}

	// Dirty standalone END_param key inside existing module block must be rejected.
	dirty := "module litehttpd_htaccess {\n  ls_enabled 1\n  param END_param oops\n}\n"
	if _, err := UpdateGlobalModConfig(dirty, GlobalModConfig{Enabled: "1"}); err == nil {
		t.Fatal("expected dirty END_param key rejected")
	}

	// acquireGlobalConfLock respects ctx cancellation.
	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "global.lock")
	lf, err := acquireGlobalConfLock(context.Background(), lockPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := acquireGlobalConfLock(ctx, lockPath); err == nil {
		releaseFileLock(lf)
		t.Fatal("expected acquireGlobalConfLock to cancel while lock held")
	}
	releaseFileLock(lf)

	// writeFileAtomicPreserveOwner preserves mode and atomically replaces.
	dst := filepath.Join(tmp, "httpd_config.conf")
	if err := os.WriteFile(dst, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomicPreserveOwner(dst, []byte("new-data"), fi); err != nil {
		t.Fatalf("writeFileAtomicPreserveOwner: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "new-data" {
		t.Fatalf("unexpected content %q err=%v", string(got), err)
	}
	if afterFI, err := os.Stat(dst); err != nil || afterFI.Mode().Perm() != 0o640 {
		t.Fatalf("expected mode 0640 preserved, got %v err=%v", afterFI.Mode().Perm(), err)
	}

	// opOlsBootstrapInclude recognizes module litehttpd_htaccess{ without duplicating.
	olsConf := filepath.Join(tmp, "ols.conf")
	body := "include /usr/local/lsws/conf/vhosts/*/main.conf\nmodule litehttpd_htaccess{\n  ls_enabled 1\n}\n"
	if err := os.WriteFile(olsConf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.olsConfPath = olsConf
	_, data, err := newRegistry(cfg)["ols.bootstrap_include"](cfg, mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if data.(map[string]any)["changed"] != false {
		t.Fatalf("expected no-op for module litehttpd_htaccess{, got %+v", data)
	}
}

func TestRTReportBoundedScanUIDCheckAndFirewalldDeniedPrefixes(t *testing.T) {
	// 1. parseRTReport caps scanning at maxRTReportLines (4096).
	var b strings.Builder
	for i := 0; i < maxRTReportLines+10; i++ {
		fmt.Fprintf(&b, "REQ_RATE [s%d]: TOT_REQS: 1\n", i)
	}
	b.WriteString("EOF\n")
	parsed := parseRTReport([]byte(b.String()))
	if len(parsed.vhostRates) != maxRTReportLines {
		t.Fatalf("expected %d parsed lines, got %d", maxRTReportLines, len(parsed.vhostRates))
	}

	// 2. System dir & UID check helpers.
	if !isSystemRTReportDir(DefaultRTReportDir) || !isSystemRTReportDir("/dev/shm/ols/status") || isSystemRTReportDir(t.TempDir()) {
		t.Fatal("isSystemRTReportDir classification mismatch")
	}
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	myUID := uint32(os.Getuid())
	if !rtReportUIDAllowed(fi, map[uint32]bool{myUID: true}) {
		t.Fatal("expected current UID allowed")
	}
	if rtReportUIDAllowed(fi, map[uint32]bool{myUID + 999: true}) {
		t.Fatal("expected foreign UID rejected")
	}

	// 3. Zone-scoped IPv6 rejected by both ban and whitelist validators.
	for _, z := range []string{"fe80::1%eth0", "2001:4860::1%eth0"} {
		if _, err := ValidateFirewalldTarget(z); err == nil {
			t.Errorf("ValidateFirewalldTarget accepted zone-scoped %q", z)
		}
		if _, err := ValidateFirewalldWhitelistTarget(z); err == nil {
			t.Errorf("ValidateFirewalldWhitelistTarget accepted zone-scoped %q", z)
		}
	}

	// 4. Newly denied special-purpose CIDRs and contained IPs in whitelist validator.
	denied := []string{
		"0.0.0.0/8", "0.1.2.3",
		"192.0.0.0/24", "192.0.0.1",
		"192.0.2.0/24", "192.0.2.42",
		"198.18.0.0/15", "198.18.1.1",
		"198.51.100.0/24", "198.51.100.5",
		"203.0.113.0/24", "203.0.113.9",
		"240.0.0.0/4", "240.1.2.3",
		"2001:db8::/32", "2001:db8::1",
		"64:ff9b::/96", "64:ff9b::1",
	}
	for _, d := range denied {
		if _, err := ValidateFirewalldWhitelistTarget(d); err == nil {
			t.Errorf("ValidateFirewalldWhitelistTarget should reject %q", d)
		}
	}

	// 5. runLitehttpdOLSAudit rejects missing or symlinked site home.
	tmp := t.TempDir()
	sites := filepath.Join(tmp, "sites")
	siteDir := filepath.Join(sites, "site001")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.sitesRoot = sites
	raw := mustJSON(t, map[string]any{"wp_site_ids": []string{"site001"}})
	if _, err := runLitehttpdOLSAudit(context.Background(), cfg, raw); err == nil || !strings.Contains(err.Error(), "home unavailable") {
		t.Fatalf("expected missing site home error, got %v", err)
	}
	realTarget := filepath.Join(tmp, "real-home")
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(siteDir, "home")); err != nil {
		t.Fatal(err)
	}
	if _, err := runLitehttpdOLSAudit(context.Background(), cfg, raw); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink site home rejection, got %v", err)
	}
}
