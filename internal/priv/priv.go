// Package priv, AuraPanel'in ayrıcalıklı yardımcı sürecini uygular
// (ARCHITECTURE §3): allowlist tabanlı op'lar, Unix socket + SO_PEERCRED
// kimlik doğrulaması, append-only priv log.
//
// Güvenlik modeli:
//   - Panel process'i root olarak ÇALIŞMAZ; privileged işlemler yalnızca burada.
//   - Kullanıcı girdisi ASLA shell'e aktarılmaz; her op sabit binary + argüman
//     dizisi üretir ve binary'ler binPaths haritasındaki mutlak yollardan gelir.
//   - Yürütme (executePlan) yalnızca Linux'ta derlenir; doğrulama/planlama
//     mantığı (ops.go) çapraz platformdur ve fuzz testlerine açıktır.
package priv

import (
	"context"
	"flag"
	"fmt"
	logpkg "log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Version, -ldflags ile doldurulabilir (priv.ping yanıtında döner).
var Version = "dev"

const (
	requestTimeout = 10 * time.Second
	tarOpTimeout   = 10 * time.Minute
)

// Main is the entrypoint for llstack-priv; returns process exit code.
func Main(argv []string) int {
	if os.Getenv("LLSTACK_FILE_WORKER") == "1" || os.Getenv("AURAPANEL_FILE_WORKER") == "1" {
		return fileWorkerMain(argv)
	}
	if os.Getenv("LLSTACK_SCRIPT_WORKER") == "1" || os.Getenv("AURAPANEL_SCRIPT_WORKER") == "1" {
		return ScriptWorkerMain(argv)
	}
	if len(argv) > 0 && argv[0] == "lsphp-sock-ready" {
		return RunLsphpSockReady(argv[1:], os.Stdout, os.Stderr)
	}

	fs := flag.NewFlagSet("llstack-priv", flag.ContinueOnError)
	socketPath := fs.String("socket", "/run/llstack/priv.sock", "helper Unix socket path")
	panelUser := fs.String("panel-user", "llstack", "panel user allowed to connect to socket")
	privLogPath := fs.String("priv-log", "/var/log/llstack-priv/priv.log", "append-only priv log path")
	registryPath := fs.String("registry", "/var/lib/llstack-priv/registry.json", "root-owned trusted site registry path")
	quotaFS := fs.String("quota-fs", "/", "filesystem quota target")
	opTimeout := fs.Duration("op-timeout", 30*time.Second, "per-op execution timeout")
	check := fs.Bool("check", false, "run environment self-check and exit")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	log := stdLogger()

	if err := requireRoot(); err != nil {
		log.Printf("FATAL: %v", err)
		return 1
	}
	pu, err := user.Lookup(*panelUser)
	if err != nil {
		log.Printf("FATAL: panel kullanıcısı bulunamadı %q: %v", *panelUser, err)
		return 1
	}
	panelUID, err1 := strconv.Atoi(pu.Uid)
	panelGID, err2 := strconv.Atoi(pu.Gid)
	if err1 != nil || err2 != nil {
		log.Printf("FATAL: uid/gid çözümleme: %v %v", err1, err2)
		return 1
	}
	if panelUID == 0 {
		log.Printf("FATAL: panel-user %q cannot have UID 0", *panelUser)
		return 1
	}

	regStore, err := loadSiteRegistry(*registryPath)
	if err != nil {
		log.Printf("FATAL: priv registry: %v", err)
		return 1
	}

	cfg := &runtimeCfg{
		panelUser:   *panelUser,
		panelUID:    uint32(panelUID),
		panelGID:    uint32(panelGID),
		quotaFS:     *quotaFS,
		opTimeout:   *opTimeout,
		sitesRoot:   "/srv/llstack/sites",
		stageDir:    "/var/lib/llstack-priv/stage",
		panelTmpDir: "/var/lib/llstack/tmp",
		nftDir:      "/etc/llstack/nftables",
		cgroupBase:  "/sys/fs/cgroup/llstack",
		systemdDir:  "/etc/systemd/system",
		lsphpRunDir: "/run/llstack/lsphp",
		olsConfPath: defaultOLSConfPath,
		llstackBin:  "/usr/bin/llstack-priv",
		registry:    regStore,
	}

	pl, err := openPrivLog(*privLogPath, cfg.panelGID)
	if err != nil {
		log.Printf("FATAL: priv log: %v", err)
		return 1
	}
	defer pl.close()

	if *check {
		return runCheck(cfg, pl, *socketPath)
	}
	if err := serve(cfg, pl, *socketPath); err != nil {
		log.Printf("FATAL: %v", err)
		return 1
	}
	return 0
}

func stdLogger() *logpkg.Logger {
	return logpkg.New(os.Stderr, "llstack-priv: ", logpkg.LstdFlags)
}

// sdListenEnabled, systemd socket activation'ı algılar (sd_listen_fds
// protokolü): LISTEN_FDS=1 ve LISTEN_PID kendimiz ise fd 3 hazır dinleyen
// sokettir. LISTEN_PID boşsa kendi pid'imiz sayılır (sd_listen_fds davranışı).
func sdListenEnabled() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		return false
	}
	pid := os.Getenv("LISTEN_PID")
	return pid == "" || pid == strconv.Itoa(os.Getpid())
}

// openListener, dinleme soketini açar. systemd socket activation varsa soketi
// devralır (systemdListener — socket dosyası systemd'e aittir, dokunulmaz);
// yoksa dosyayı kendisi oluşturur (0660 root:panel-user).
func openListener(socketPath string, panelGID uint32) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("socket dizini: %w", err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		if err := os.Chmod(dir, 0o755); err != nil {
			return nil, fmt.Errorf("socket dir chmod: %w", err)
		}
		if err := os.Chown(dir, 0, 0); err != nil {
			return nil, fmt.Errorf("socket dir chown: %w", err)
		}
	}
	if ln, ok := systemdListener(); ok {
		return ln, nil
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Lstat(socketPath); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return nil, fmt.Errorf("refusing to remove non-socket path %s", socketPath)
			}
			if err := os.Remove(socketPath); err != nil {
				return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, err)
			}
		}
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("dinleme %s: %w", socketPath, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(socketPath, 0o660); err != nil {
			ln.Close()
			return nil, fmt.Errorf("socket chmod: %w", err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(socketPath, 0, int(panelGID)); err != nil {
				ln.Close()
				return nil, fmt.Errorf("socket chown: %w", err)
			}
		}
	}
	return ln, nil
}

const maxConcurrentConns = 64

// serve accepts connections on the Unix socket with a bounded concurrency cap.
// Socket is 0660 root:panel-user; only panel user (or root for priv.ping) may connect.
func serve(cfg *runtimeCfg, pl *privLog, socketPath string) error {
	cleanupOrphanTerminalUnits()
	cleanupStaleAuditStageDirs(auditStageRoot)

	ln, err := openListener(socketPath, cfg.panelGID)
	if err != nil {
		return err
	}
	defer ln.Close()

	log := stdLogger()
	log.Printf("dinleniyor %s (panel kullanıcısı: %s uid=%d)", socketPath, cfg.panelUser, cfg.panelUID)

	reg := newRegistry(cfg)
	sem := make(chan struct{}, maxConcurrentConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		sem <- struct{}{}
		go func(c net.Conn) {
			defer func() { <-sem }()
			handleConn(cfg, reg, pl, c)
		}(conn)
	}
}

// handleConn, tek bağlantıyı işler: peer kimliği → sıkı decode → op dispatch →
// plan yürütme → yanıt. Her aşama priv log'a yazılır.
func handleConn(cfg *runtimeCfg, reg map[string]opFunc, pl *privLog, conn net.Conn) {
	defer conn.Close()
	// Use a short read deadline only for request decoding so long-running allowlisted ops
	// (up to cfg.opTimeout, e.g. 30s) are never aborted at 10s while writing their response.
	_ = conn.SetReadDeadline(time.Now().Add(requestTimeout))

	uid, pid, err := peerCred(conn)
	entry := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"peer_uid": uid,
		"peer_pid": pid,
	}
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: "peer kimliği alınamadı"})
		entry["result"] = "rejected"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}
	if uid != cfg.panelUID && uid != 0 {
		writeResponse(conn, Response{OK: false, Error: "yetkisiz peer"})
		entry["result"] = "rejected"
		entry["error"] = "yetkisiz peer"
		pl.write(entry)
		return
	}

	req, err := decodeRequest(conn)
	if err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(requestTimeout))
		writeResponse(conn, Response{OK: false, Error: err.Error()})
		entry["result"] = "rejected"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}
	// Clear read deadline during op execution; bound total connection lifetime to opTimeout + 15s.
	_ = conn.SetDeadline(time.Now().Add(cfg.opTimeout + 15*time.Second))
	// Root peers may only invoke read-only health check (llstack ctl doctor);
	// all mutating operations must originate from the unprivileged panel user.
	if uid == 0 && uid != cfg.panelUID && req.Op != "priv.ping" {
		writeResponse(conn, Response{OK: false, Error: "yetkisiz peer", RequestID: req.RequestID})
		entry["result"] = "rejected"
		entry["error"] = "root peer restricted to priv.ping"
		pl.write(entry)
		return
	}
	entry["op"] = req.Op
	entry["request_id"] = req.RequestID

	// terminal.attach: streaming sandboxed PTY session (systemd-run + creack/pty) over existing SO_PEERCRED socket.
	if req.Op == "terminal.attach" {
		handleTerminalAttach(cfg, pl, conn, *req, entry)
		return
	}

	// file.op: plan modeli dışında — worker spawn'ı (site UID + cgroup).
	if req.Op == "file.op" {
		opCtx, cancel := context.WithTimeout(context.Background(), cfg.opTimeout)
		data, err := runFileOp(opCtx, cfg, req.Args)
		cancel()
		if err != nil {
			writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
			entry["result"] = "failed"
			entry["error"] = err.Error()
			pl.write(entry)
			return
		}
		writeResponse(conn, Response{OK: true, Data: data, RequestID: req.RequestID})
		entry["result"] = "success"
		if siteID, ok := data["site"].(string); ok && siteID != "" {
			entry["site"] = siteID
		}
		if sz, ok := data["size"].(float64); ok {
			entry["size"] = int64(sz)
		} else if n, ok := data["bytes"].(float64); ok {
			entry["bytes"] = int64(n)
		}
		if req.Op != "litehttpd.edge_jwt_secret_sync" {
			if sha, ok := data["sha256"].(string); ok && sha != "" {
				entry["sha256"] = sha
			}
		}
		pl.write(entry)
		return
	}

	// script.op: bash betiklerini site kullanıcısı yetkisiyle yürütür.
	if req.Op == "script.op" {
		opCtx, cancel := context.WithTimeout(context.Background(), cfg.opTimeout)
		data, err := runScriptOp(opCtx, req.Args)
		cancel()
		if err != nil {
			writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
			entry["result"] = "failed"
			entry["error"] = err.Error()
			pl.write(entry)
			return
		}
		writeResponse(conn, Response{OK: true, Data: data, RequestID: req.RequestID})
		entry["result"] = "success"
		if siteID, ok := data["site"].(string); ok && siteID != "" {
			entry["site"] = siteID
		}
		if sz, ok := data["size"].(float64); ok {
			entry["size"] = int64(sz)
		} else if n, ok := data["bytes"].(float64); ok {
			entry["bytes"] = int64(n)
		}
		if req.Op != "litehttpd.edge_jwt_secret_sync" {
			if sha, ok := data["sha256"].(string); ok && sha != "" {
				entry["sha256"] = sha
			}
		}
		pl.write(entry)
		return
	}

	// Bulk site tar pack/extract ops run in a single setuid(www-<site>) os.OpenRoot worker
	// with a longer timeout so large WordPress/WooCommerce/Laravel backups & restores are fast.
	if req.Op == "site.tar_extract" || req.Op == "site.tar_pack" {
		_ = conn.SetDeadline(time.Now().Add(tarOpTimeout + 15*time.Second))
		opCtx, cancel := context.WithTimeout(context.Background(), tarOpTimeout)
		var data map[string]any
		if req.Op == "site.tar_extract" {
			data, err = runSiteTarExtract(opCtx, cfg, req.Args)
		} else {
			data, err = runSiteTarPack(opCtx, cfg, req.Args)
		}
		cancel()
		if err != nil {
			writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
			entry["result"] = "failed"
			entry["error"] = err.Error()
			pl.write(entry)
			return
		}
		writeResponse(conn, Response{OK: true, Data: data, RequestID: req.RequestID})
		entry["result"] = "success"
		if siteID, ok := data["site"].(string); ok && siteID != "" {
			entry["site"] = siteID
		}
		pl.write(entry)
		return
	}

	// LiteHTTPD, PHP & WordPress unprivileged site-sandbox operations (litehttpd-audit,
	// litehttpd-explain, audited atomic .htaccess updates via os.OpenRoot, real lsphp
	// php.ini verification, sandboxed WordPress scan/action/harden, and M5 LiteHTTPD
	// security/AI policy/Ed25519 signing/firewalld ops).
	if req.Op == "logs.read_chunk" || req.Op == "litehttpd.audit" || req.Op == "litehttpd.explain" || req.Op == "litehttpd.htaccess_update" ||
		req.Op == "litehttpd.confconv" || req.Op == "php.verify_ini" || req.Op == "wp.scan" || req.Op == "wp.action" || req.Op == "wp.harden" ||
		req.Op == "litehttpd.verified_bots_check" || req.Op == "litehttpd.verified_bots_update" || req.Op == "litehttpd.modsec_native_status" ||
		req.Op == "litehttpd.policy_status" || req.Op == "litehttpd.policy_keygen" || req.Op == "litehttpd.policy_revoke_key" ||
		req.Op == "litehttpd.policy_sign" || req.Op == "litehttpd.policy_verify" || req.Op == "litehttpd.policy_unlock" ||
		req.Op == "litehttpd.firewalld_status" || req.Op == "litehttpd.firewalld_metrics" || req.Op == "litehttpd.firewalld_ban" ||
		req.Op == "litehttpd.firewalld_unban" || req.Op == "litehttpd.firewalld_flush" ||
		req.Op == "litehttpd.firewalld_whitelist" || req.Op == "litehttpd.firewalld_allow" || req.Op == "litehttpd.firewalld_unallow" ||
		req.Op == "litehttpd.capabilities" || req.Op == "litehttpd.telemetry" || req.Op == "litehttpd.ols_audit" ||
		req.Op == "litehttpd.edge_jwt_secret_sync" || req.Op == "litehttpd.edge_jwt_secret_delete" ||
		req.Op == "litehttpd.global_config_get" || req.Op == "litehttpd.global_config_put" ||
		req.Op == "lscache.purge" || req.Op == "upgrade.check" ||
		req.Op == "site.htpasswd_sync" || req.Op == "file.chmod" ||
		req.Op == "php.extensions" || req.Op == "php.opcache_reset" ||
		req.Op == "panel.vhost_apply" || req.Op == "panel.vhost_remove" {
		opCtx, cancel := context.WithTimeout(context.Background(), cfg.opTimeout)
		var data map[string]any
		switch req.Op {
		case "logs.read_chunk":
			data, err = runLogsReadChunk(opCtx, cfg, req.Args)
		case "litehttpd.audit":
			data, err = runLitehttpdAudit(opCtx, cfg, req.Args)
		case "litehttpd.explain":
			data, err = runLitehttpdExplain(opCtx, cfg, req.Args)
		case "litehttpd.htaccess_update":
			data, err = runLitehttpdHtaccessUpdate(opCtx, cfg, req.Args)
		case "litehttpd.confconv":
			data, err = runLitehttpdConfConv(opCtx, cfg, req.Args)
		case "php.verify_ini":
			data, err = runPHPVerifyIni(opCtx, cfg, req.Args)
		case "wp.scan":
			data, err = runWPScan(opCtx, cfg, req.Args)
		case "wp.action":
			data, err = runWPAction(opCtx, cfg, req.Args)
		case "wp.harden":
			data, err = runWPHarden(opCtx, cfg, req.Args)
		case "litehttpd.verified_bots_check":
			data, err = runLitehttpdVerifiedBotsCheck(opCtx, cfg, req.Args)
		case "litehttpd.verified_bots_update":
			data, err = runLitehttpdVerifiedBotsUpdate(opCtx, cfg, req.Args)
		case "litehttpd.modsec_native_status":
			data, err = runLitehttpdModSecNativeStatus(opCtx, cfg, req.Args)
		case "litehttpd.policy_status":
			data, err = runLitehttpdPolicyStatus(opCtx, cfg, req.Args)
		case "litehttpd.policy_keygen":
			data, err = runLitehttpdPolicyKeygen(opCtx, cfg, req.Args)
		case "litehttpd.policy_revoke_key":
			data, err = runLitehttpdPolicyRevokeKey(opCtx, cfg, req.Args)
		case "litehttpd.policy_sign":
			data, err = runLitehttpdPolicySign(opCtx, cfg, req.Args)
		case "litehttpd.policy_verify":
			data, err = runLitehttpdPolicyVerify(opCtx, cfg, req.Args)
		case "litehttpd.policy_unlock":
			data, err = runLitehttpdPolicyUnlock(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_status":
			data, err = runLitehttpdFirewalldStatus(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_metrics":
			data, err = runLitehttpdFirewalldMetrics(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_ban":
			data, err = runLitehttpdFirewalldBan(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_unban":
			data, err = runLitehttpdFirewalldUnban(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_flush":
			data, err = runLitehttpdFirewalldFlush(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_whitelist":
			data, err = runLitehttpdFirewalldWhitelist(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_allow":
			data, err = runLitehttpdFirewalldAllow(opCtx, cfg, req.Args)
		case "litehttpd.firewalld_unallow":
			data, err = runLitehttpdFirewalldUnallow(opCtx, cfg, req.Args)
		case "litehttpd.capabilities":
			data, err = runLitehttpdCapabilities(opCtx, cfg, req.Args)
		case "litehttpd.telemetry":
			data, err = runLitehttpdTelemetry(opCtx, cfg, req.Args)
		case "litehttpd.ols_audit":
			data, err = runLitehttpdOLSAudit(opCtx, cfg, req.Args)
		case "litehttpd.edge_jwt_secret_sync":
			data, err = runLitehttpdEdgeJWTSecretSync(opCtx, cfg, req.Args)
		case "litehttpd.edge_jwt_secret_delete":
			data, err = runLitehttpdEdgeJWTSecretDelete(opCtx, cfg, req.Args)
		case "litehttpd.global_config_get":
			data, err = runLitehttpdGlobalConfigGet(opCtx, cfg, req.Args)
		case "litehttpd.global_config_put":
			data, err = runLitehttpdGlobalConfigPut(opCtx, cfg, req.Args)
		case "lscache.purge":
			data, err = runLSCachePurge(opCtx, cfg, req.Args)
		case "upgrade.check":
			data, err = runUpgradeCheck(opCtx, cfg, req.Args)
		case "site.htpasswd_sync":
			data, err = runSiteHtpasswdSync(opCtx, cfg, req.Args)
		case "file.chmod":
			data, err = runFileChmod(opCtx, cfg, req.Args)
		case "php.extensions":
			data, err = runPHPExtensions(opCtx, cfg, req.Args)
		case "php.opcache_reset":
			data, err = runPHPOpcacheReset(opCtx, cfg, req.Args)
		case "panel.vhost_apply":
			data, err = runPanelVhostApply(opCtx, cfg, req.Args)
		case "panel.vhost_remove":
			data, err = runPanelVhostRemove(opCtx, cfg, req.Args)
		}
		cancel()
		if err != nil {
			writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
			entry["result"] = "failed"
			entry["error"] = err.Error()
			pl.write(entry)
			return
		}
		writeResponse(conn, Response{OK: true, Data: data, RequestID: req.RequestID})
		entry["result"] = "success"
		if siteID, ok := data["site"].(string); ok && siteID != "" {
			entry["site"] = siteID
		}
		if n, ok := data["bytes"].(int); ok {
			entry["bytes"] = n
		}
		if req.Op != "litehttpd.edge_jwt_secret_sync" {
			if sha, ok := data["sha256"].(string); ok && sha != "" {
				entry["sha256"] = sha
			}
		}
		if strict, ok := data["strict"].(bool); ok {
			entry["strict"] = strict
		}
		pl.write(entry)
		return
	}

	fn, ok := reg[req.Op]
	if !ok {
		writeResponse(conn, Response{OK: false, Error: "bilinmeyen op", RequestID: req.RequestID})
		entry["result"] = "rejected"
		entry["error"] = "bilinmeyen op"
		pl.write(entry)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.opTimeout)
	defer cancel()

	// Serialize ols.bootstrap_include with litehttpd.global_config_put across processes.
	if req.Op == "ols.bootstrap_include" {
		lf, lerr := acquireGlobalConfLock(ctx, cfg.getGlobalConfLockPath())
		if lerr != nil {
			writeResponse(conn, Response{OK: false, Error: "ols.bootstrap_include: " + lerr.Error(), RequestID: req.RequestID})
			entry["result"] = "failed"
			entry["error"] = lerr.Error()
			pl.write(entry)
			return
		}
		defer releaseFileLock(lf)
	}

	plan, data, err := fn(cfg, req.Args)
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}

	if err := executePlan(ctx, plan); err != nil {
		writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}
	if err := updateRegistryAfterOp(cfg, req.Op, data); err != nil {
		entry["registry_error"] = err.Error()
		stdLogger().Printf("WARN: registry update after %s failed: %v", req.Op, err)
	}

	writeResponse(conn, Response{OK: true, Data: data, RequestID: req.RequestID})
	entry["result"] = "success"
	pl.write(entry)
}

func updateRegistryAfterOp(cfg *runtimeCfg, op string, data any) error {
	if cfg == nil || cfg.registry == nil {
		return nil
	}
	m, ok := data.(map[string]any)
	if !ok {
		return nil
	}
	siteID, _ := m["site"].(string)
	if siteID == "" {
		return nil
	}
	switch op {
	case "site.prepare":
		return cfg.registry.Upsert(SiteRegistryEntry{
			SiteID:    siteID,
			LinuxUser: "www-" + siteID,
			HomeDir:   filepath.ToSlash(filepath.Join(cfg.sitesRoot, siteID, "home")),
			SliceName: siteSliceName(siteID),
		})
	case "lsphp.apply":
		phpVer, _ := m["php_version"].(string)
		svc, _ := m["service"].(string)
		return cfg.registry.Upsert(SiteRegistryEntry{
			SiteID:       siteID,
			LinuxUser:    "www-" + siteID,
			HomeDir:      filepath.ToSlash(filepath.Join(cfg.sitesRoot, siteID, "home")),
			PHPVersion:   phpVer,
			LSAPIService: svc,
			SliceName:    siteSliceName(siteID),
		})
	case "site.teardown":
		return cfg.registry.Remove(siteID)
	}
	return nil
}

// runCheck, ortamı doğrular ve çıkar: root mu, binary'ler yerinde mi,
// socket dizini açılabilir mi, priv log yazılabilir mi.
func runCheck(cfg *runtimeCfg, pl *privLog, socketPath string) int {
	log := stdLogger()
	fails := 0

	for name, path := range binPaths {
		st, err := os.Stat(path)
		if err != nil || st.IsDir() {
			log.Printf("HATA: binary yok: %s (%s)", path, name)
			fails++
		}
	}

	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("HATA: socket dizini %s: %v", dir, err)
		fails++
	}

	if err := pl.write(map[string]any{
		"ts":     time.Now().UTC().Format(time.RFC3339Nano),
		"op":     "check",
		"result": "success",
	}); err != nil {
		log.Printf("HATA: priv log yazılamadı: %v", err)
		fails++
	}

	if fails > 0 {
		log.Printf("CHECK FAILED: %d sorun", fails)
		return 1
	}
	log.Printf("CHECK OK: panel_user=%s uid=%d socket=%s", cfg.panelUser, cfg.panelUID, socketPath)
	return 0
}
