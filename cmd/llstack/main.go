// AuraPanel — OpenLiteSpeed için hafif, güvenlik öncelikli hosting control panel.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	mysql "github.com/go-sql-driver/mysql" // MariaDB sürücüsü (clean-room, MPL-2.0)

	"github.com/web-casa/llstack-panel/internal/api"
	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/cloudflare"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/cron"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/drift"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/health"
	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/logger"
	"github.com/web-casa/llstack-panel/internal/metrics"
	"github.com/web-casa/llstack-panel/internal/nodejs"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/optimizer"
	"github.com/web-casa/llstack-panel/internal/php"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/security"
	"github.com/web-casa/llstack-panel/internal/sftp"
	"github.com/web-casa/llstack-panel/internal/staging"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/ssl"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/terminal"
	"github.com/web-casa/llstack-panel/internal/webui"
	"github.com/web-casa/llstack-panel/internal/wordpress"
	"github.com/web-casa/llstack-panel/internal/git"
	"github.com/web-casa/llstack-panel/internal/scheduler"
)

var (
	version   = "dev"
	commit    = "none"
	built     = "unknown"
	sourceURL = "https://github.com/web-casa/LLStack/tree/v2"
)

const privSocket = "/run/llstack/priv.sock"

func main() {
	// file.op worker mode: privileged helper re-execs itself under the site UID.
	if os.Getenv("LLSTACK_FILE_WORKER") == "1" || os.Getenv("AURAPANEL_FILE_WORKER") == "1" {
		os.Exit(priv.WorkerMain(os.Args[1:]))
	}
	if os.Getenv("LLSTACK_SCRIPT_WORKER") == "1" || os.Getenv("AURAPANEL_SCRIPT_WORKER") == "1" {
		os.Exit(priv.ScriptWorkerMain(os.Args[1:]))
	}

	// Single binary, multi-mode dispatch via argv[0] or subcommand:
	// llstack-priv / priv, llstack-ctl / ctl, lsphp-sock-ready.
	base := filepath.Base(os.Args[0])
	if base == "llstack-priv" || base == "aurapanel-priv" {
		os.Exit(priv.Main(os.Args[1:]))
	}
	if base == "llstack-ctl" {
		os.Exit(runCtl(os.Args[1:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "priv":
			os.Exit(priv.Main(os.Args[2:]))
		case "ctl":
			os.Exit(runCtl(os.Args[2:], os.Stdout, os.Stderr))
		case "lsphp-sock-ready":
			os.Exit(runLsphpSockReady(os.Args[2:], os.Stdout, os.Stderr))
		}
	}

	cfgPath     := flag.String("config", "", "config file path (default: /etc/llstack/llstack.yaml)")
	check       := flag.Bool("check", false, "run startup checks and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("llstack %s (commit=%s built=%s)\n", version, commit, built)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}
	log := logger.New(cfg.Log.Level, cfg.Log.Format, os.Stderr)

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		log.Error("veritabanı açılamadı", "error", err)
		os.Exit(1)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		log.Error("migration başarısız", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	au := audit.New(st)

	// Master key: encrypted-at-rest sırlarının anahtarı (kurulum üretir;
	// yoksa ilk başlatmada üretilir — dosya DB'de ASLA bulunmaz).
	keyPath := filepath.Join(cfg.Paths.DataDir, "keys", "master.key")
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		key, err := crypto.GenerateKey()
		if err != nil {
			log.Error("anahtar üretilemedi", "error", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			log.Error("keys dizini", "error", err)
			os.Exit(1)
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			log.Error("anahtar yazılamadı", "error", err)
			os.Exit(1)
		}
		log.Warn("master key üretildi", "path", keyPath)
	}
	cipher, err := crypto.LoadKey(keyPath)
	if err != nil {
		log.Error("master key yüklenemedi", "error", err)
		os.Exit(1)
	}

	// Priv istemcisi bootstrap'tan önce: yeni admin'in kimlik bilgileri OLS
	// WebAdmin'e de yazılır (ARCHITECTURE §9.10 — tek giriş çifti).
	privC := privclient.New(privSocket, 30*time.Second)

	// Bootstrap admin: ilk kurulumda rastgele kimlik bilgileri üretilir,
	// yalnızca BİR KEZ yazdırılır, ilk girişte şifre değişimi ZORUNLUDUR.
	if err := bootstrapAdmin(ctx, st, au, log, privC, cfg.Paths.DataDir); err != nil {
		log.Error("bootstrap admin", "error", err)
		os.Exit(1)
	}

	if *check {
		log.Info("kontrol tamam: şema kuruldu, bootstrap hazır")
		return
	}

	sessions := auth.NewSessionStore(st)
	// OLS pipeline: priv üzerinden, loopback health probe'lu.
	sitesRoot := cfg.Paths.SitesRoot
	certsRoot := filepath.Join(cfg.Paths.DataDir, "state", "certs")
	pipeline := ols.NewPipeline(sitesRoot, certsRoot, ols.NewPrivInstaller(privC),
		&ols.HTTPProber{Timeout: 10 * time.Second})
	acmeDir := cfg.SSL.ACMEWebroot
	if acmeDir == "" {
		acmeDir = ols.DefaultACMEWebroot
	}
	pipeline.SetACMEWebroot(acmeDir)

	siteLocks := ols.NewSiteLockMap()
	siteMgr := site.NewManager(st, site.NewPrivOps(privC), pipeline, au, sitesRoot)
	siteMgr.SetVhostConfig(certsRoot, acmeDir)
	siteMgr.SetSiteLocks(siteLocks)

	// Durable jobs ledger: mark any jobs left running before an abrupt restart as interrupted.
	jobQueue := jobs.New(st)
	if n, err := jobQueue.Recover(ctx); err != nil {
		log.Warn("durable jobs recovery failed", "error", err)
	} else if n > 0 {
		log.Warn("recovered interrupted durable jobs from prior restart", "count", n)
	}
	if n, err := st.RecoverStaleRunningBackups(ctx); err != nil {
		log.Warn("stale running backups recovery failed", "error", err)
	} else if n > 0 {
		log.Warn("recovered interrupted running backups from prior restart", "count", n)
	}

	// LiteHTTPD native service (.htaccess audit, explain, 5D BotChallenge/ALTCHA).
	litehttpdSvc := litehttpd.NewService(st, privC, au)

	// File manager backend: Tier-1 (priv file.op under site UID) when helper is reachable.
	var fmBackend fm.Backend
	privReachable := false
	if _, err := privC.Call(ctx, "priv.ping", nil); err == nil {
		privReachable = true
		privBE := fm.NewPrivBackend(privC, sitesRoot)
		privBE.SetStagingDir(filepath.Join(cfg.Paths.DataDir, "tmp"))
		fmBackend = privBE
		auditFound := false
		for _, p := range []string{"/usr/bin/litehttpd-audit", "/usr/local/lsws/bin/litehttpd-audit"} {
			if fi, statErr := os.Stat(p); statErr == nil && !fi.IsDir() {
				auditFound = true
				break
			}
		}
		if auditFound {
			pipeline.SetAdvisoryAuditor(litehttpdSvc, func(siteID string, auditErr error) {
				log.Warn("litehttpd-audit advisory findings during vhost reconcile (non-blocking for user .htaccess)", "site", siteID, "error", auditErr)
			})
			log.Info("fm backend: Tier-1 (priv file.op, site UID + cgroup); LiteHTTPD pipeline advisory auditor enabled")
		} else {
			log.Warn("fm backend: Tier-1; litehttpd-audit not found — pipeline .htaccess auditor disabled")
		}
		if _, err := privC.Call(ctx, "ols.bootstrap_include", nil); err != nil {
			log.Warn("ols.bootstrap_include skipped", "error", err)
		}
	} else {
		fmBackend = fm.NewLocalBackend()
		log.Warn("fm backend: LocalBackend (DEV) — priv helper erişilemedi; üretimde Tier-1 şart")
	}
	files := fm.New(fmBackend, au, sitesRoot)
	uploads := fm.NewUploadService(files, filepath.Join(cfg.Paths.DataDir, "uploads"))
	if removed, err := uploads.CleanupStale(24 * time.Hour); err != nil {
		log.Warn("stale upload staging cleanup failed", "error", err)
	} else if removed > 0 {
		log.Info("cleaned up stale upload staging directories", "count", removed)
	}
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if removed, err := uploads.CleanupStale(24 * time.Hour); err == nil && removed > 0 {
					log.Info("cleaned up stale upload staging directories", "count", removed)
				}
			}
		}
	}()
	archives := fm.NewArchiveService(files)
	trash := fm.NewTrashService(files, cfg.Paths.TrashDir)

	// MariaDB management connection over unix socket (InterpolateParams ensures safe parameterized DDL).
	mysqlCfg := mysql.NewConfig()
	mysqlCfg.User = cfg.MariaDB.User
	mysqlCfg.Passwd = cfg.MariaDB.Password
	mysqlCfg.Net = "unix"
	mysqlCfg.Addr = cfg.MariaDB.Socket
	mysqlCfg.InterpolateParams = true
	mysqlDB, err := sql.Open("mysql", mysqlCfg.FormatDSN())
	if err != nil {
		log.Error("mariadb bağlantısı", "error", err)
		os.Exit(1)
	}
	mysqlDB.SetMaxOpenConns(8)
	mysqlDB.SetMaxIdleConns(2)
	defer mysqlDB.Close()
	dbSvc := db.NewService(st, db.NewMariaDBEngine(mysqlDB), cipher, au)
	dbSvc.SetConnectionConfigs(cfg.MariaDB, cfg.Postgres)
	if pgDB, pgErr := db.OpenPostgresDB(cfg.Postgres); pgErr == nil {
		pgDB.SetMaxOpenConns(8)
		pgDB.SetMaxIdleConns(2)
		defer pgDB.Close()
		pingCtx, pingCancel := context.WithTimeout(ctx, 2*time.Second)
		pgOK := pgDB.PingContext(pingCtx) == nil
		pingCancel()
		if pgOK || cfg.Postgres.DSN != "" {
			dbSvc.SetEngine(db.EnginePostgreSQL, db.NewPostgresEngine(pgDB))
		} else {
			log.Info("postgresql not reachable at startup; engine left unconfigured until available")
		}
	} else {
		log.Warn("postgresql engine init skipped", "error", pgErr)
	}
	redisSvc := redis.NewService(st, privC, cipher, au)
	phpSvc := php.NewService(st, php.NewPrivOps(privC), pipeline, au, sitesRoot, certsRoot)
	phpSvc.SetACMEWebroot(acmeDir)
	phpSvc.SetSiteLocks(siteLocks)
	if privReachable {
		if vers, err := phpSvc.SyncVersions(ctx); err != nil {
			log.Warn("startup php.detect failed", "error", err)
		} else {
			log.Info("startup php runtimes synced", "versions", vers)
		}
	}
	// ACME (dedicated 0755 webroot separated from 0750 DataDir, optional custom DirectoryURL + root-owned CA bundle)
	acmeSolver, solverErr := ssl.NewLocalSolver(acmeDir)
	if solverErr != nil {
		log.Warn("acme webroot init failed; HTTP-01 issuance unavailable until directory is writable", "path", acmeDir, "error", solverErr)
	}
	acmeEmail, _, _ := st.GetSetting(ctx, "acme_email")
	if acmeEmail == "" {
		acmeEmail = "admin@localhost"
	}
	acmeClient := ssl.NewLetsEncryptClient(acmeEmail, acmeSolver)
	acmeClient.AccountStore = ssl.NewStoreAccountKeyStore(st, cipher)
	if cfg.SSL.ACMEDirectoryURL != "" {
		acmeClient.DirectoryURL = cfg.SSL.ACMEDirectoryURL
	}
	if cfg.SSL.ACMECABundle != "" {
		acmeClient.CABundlePath = cfg.SSL.ACMECABundle
	}

	sslSvc := ssl.NewService(st, ssl.NewCertStore(certsRoot), acmeClient, pipeline, au, sitesRoot, certsRoot, 30*24*time.Hour)
	sslSvc.SetACMEWebroot(acmeDir)
	sslSvc.SetSiteLocks(siteLocks)

	sftpSvc := sftp.NewService(st, au, sitesRoot)
	var sftpSrv *sftp.Server
	if cfg.SFTP.Enabled {
		hostKeyPath := cfg.SFTP.HostKeyPath
		if hostKeyPath == "" {
			hostKeyPath = filepath.Join(cfg.Paths.DataDir, "sftp_host_ed25519_key")
		}
		var sftpErr error
		sftpSrv, sftpErr = sftp.NewServer(cfg.SFTP.Address, hostKeyPath, sftpSvc, files, log)
		if sftpErr != nil {
			log.Error("standalone SFTP server init failed", "error", sftpErr)
		} else if boundAddr, startErr := sftpSrv.Start(); startErr != nil {
			log.Error("standalone SFTP server listen failed", "addr", cfg.SFTP.Address, "error", startErr)
		} else {
			log.Info("standalone pure-Go SFTP server listening", "addr", boundAddr)
			defer sftpSrv.Close()
		}
	}

	// Yedekler: master key'i yedek anahtarı olarak kullan (Faz 2'de ayrı
	// backup key yönetimi gelecek).
	backupKey, err := os.ReadFile(keyPath)
	if err != nil {
		log.Error("backup key", "error", err)
		os.Exit(1)
	}
	defer clear(backupKey)
	bkSvc, err := backup.NewService(st, backup.NewLocalStorage(cfg.Paths.BackupDir),
		backupKey, archives, db.NewMariaDBDumpEngine(cfg.MariaDB.User, cfg.MariaDB.Password, cfg.MariaDB.Socket), au, 7)
	if err != nil {
		log.Error("backup servisi", "error", err)
		os.Exit(1)
	}
	// M4: Separated versioned Ed25519 signing keyring for signed backups & external audit checkpoints.
	signingKeyPath := filepath.Join(cfg.Paths.DataDir, "keys", "backup-signing-keyring.json")
	signingKeyring, err := backup.LoadOrCreateSigningKeyring(signingKeyPath)
	if err != nil {
		log.Error("backup signing keyring", "error", err)
		os.Exit(1)
	}
	bkSvc.SetSigner(signingKeyring)
	bkSvc.SetStagingDir(filepath.Join(cfg.Paths.DataDir, "tmp"))
	bkSvc.SetRehearsalLimits(backup.RehearsalLimits{
		MaxFiles:      cfg.Backup.RehearsalMaxFiles,
		MaxPlainBytes: int64(cfg.Backup.RehearsalMaxPlainGB) << 30,
		Timeout:       time.Duration(cfg.Backup.RehearsalTimeoutSec) * time.Second,
	})
	checkpointMgr := audit.NewCheckpointManager(st, au, signingKeyring, func() audit.CheckpointStorage {
		if s3 := bkSvc.S3Storage(); s3 != nil {
			return s3
		}
		return nil
	})
	optimizerSvc := optimizer.NewService(st, privC, au)
	terminalSvc := terminal.NewService(st, privC, au)
	defer terminalSvc.TerminateAll()

	// S3 / Cloudflare R2 uzak depolama aktifse bağla
	s3Enabled, _, _ := st.GetSetting(ctx, "s3_enabled")
	if s3Enabled == "1" {
		endpoint, _, _ := st.GetSetting(ctx, "s3_endpoint")
		bucket, _, _ := st.GetSetting(ctx, "s3_bucket")
		region, _, _ := st.GetSetting(ctx, "s3_region")
		accessKey, _, _ := st.GetSetting(ctx, "s3_access_key")
		rawSecretKey, _, _ := st.GetSetting(ctx, "s3_secret_key")
		secretKey, _ := cipher.DecryptSetting(rawSecretKey)
		timeoutStr, _, _ := st.GetSetting(ctx, "s3_response_header_timeout_sec")
		s3TimeoutSec, _ := strconv.Atoi(timeoutStr)
		if endpoint != "" && bucket != "" && accessKey != "" {
			bkSvc.SetS3Storage(backup.NewS3Storage(backup.S3Config{
				Endpoint:                 endpoint,
				Bucket:                   bucket,
				Region:                   region,
				AccessKey:                accessKey,
				SecretKey:                secretKey,
				StagingDir:               filepath.Join(cfg.Paths.DataDir, "tmp"),
				ResponseHeaderTimeoutSec: s3TimeoutSec,
			}))
			log.Info("s3 uzak depolama aktif", "endpoint", endpoint, "bucket", bucket)
		}
	}

	dc := drift.NewPrivCollector(privC, sitesRoot, certsRoot)
	dc.SetPipeline(pipeline)
	repairer := drift.NewRepairer(st, dc, sitesRoot, certsRoot)
	repairer.SetACMEWebroot(acmeDir)
	scanner := drift.NewScanner(st, dc, sitesRoot, certsRoot, au, repairer)
	scanner.SetACMEWebroot(acmeDir)

	// Cron servisi
	cronSvc := cron.NewService(st, privC)

	// Security profile & WAF service (wired to live vhost sync so WAF toggles apply immediately).
	securitySvc := security.NewService(st, privC, sitesRoot)
	securitySvc.SetVhostSync(phpSvc.SyncSiteVhost)
	securitySvc.SetAudit(au)

	// Sağlık kontrolcüsü (decoupled from legacy :7080 WebAdmin via priv telemetry + service probe)
	healthChecker := health.NewChecker(st, mysqlDB, "http://127.0.0.1:7080")
	if privC != nil {
		healthChecker.SetOLSProbe(func(pctx context.Context) health.Status {
			return probeOLSHealth(pctx, privC)
		})
	}

	// WordPress 1-Click Installer & Toolkit (wired to Per-User Valkey/Redis + sandboxed extractor).
	wpSvc := wordpress.NewService(st, dbSvc, privC, sitesRoot, au)
	wpSvc.SetFilesExtractor(archives)
	wpSvc.SetRedisService(redisSvc)

	// Metrics collector reads per-site cgroups under the same llstack cgroup root as priv helper.
	metricsCollector := metrics.NewCollector(st, "/sys/fs/cgroup/llstack", sitesRoot, 60*time.Second)
	if privReachable {
		metricsCollector.SetSkipLocalDiskWalk(true)
	}
	go metricsCollector.Run(ctx)

	// Git deploy service (encrypted repo_url & webhook_secret at rest).
	gitSvc := git.NewService(st, privC, au)
	gitSvc.SetCipher(cipher)

	// Nodejs servisi
	nodejsSvc := nodejs.NewService(nodejs.Dependencies{
		Store: st,
		Priv:  privC,
	})

	stagingSvc := staging.NewService(staging.Dependencies{
		Store:   st,
		Priv:    privC,
		Audit:   au,
		SiteMgr: siteMgr,
	})

	cloudflareSvc := cloudflare.NewService(cloudflare.Dependencies{
		Store:  st,
		Audit:  au,
		Cipher: cipher,
	})

	// Scheduled backup & SSL auto-renewal service.
	schedSvc := scheduler.New(st, bkSvc, log)
	schedSvc.SetSSL(sslSvc)
	schedSvc.Start()
	defer schedSvc.Stop()

	srv := api.New(api.Deps{
		Store: st, Audit: au, Sessions: sessions, Cipher: cipher, Cfg: cfg, Log: log,
		Priv:  privC,
		Web:   webui.Handler(),
		Sites: siteMgr, SiteLocks: siteLocks, Files: files, Uploads: uploads, Archive: archives, Trash: trash,
		PHP: phpSvc, DB: dbSvc, SSL: sslSvc, Backups: bkSvc, SFTP: sftpSvc,
		DriftScan: scanner, DriftFix: repairer,
		Cron: cronSvc, Security: securitySvc, Health: healthChecker,
		Wordpress: wpSvc, Git: gitSvc, Nodejs: nodejsSvc, Staging: stagingSvc, Cloudflare: cloudflareSvc,
		LiteHTTPD: litehttpdSvc, Jobs: jobQueue, Redis: redisSvc,
		Optimizer: optimizerSvc, Checkpoints: checkpointMgr, Terminal: terminalSvc,
		Version: version, Commit: commit, SourceURL: sourceURL,
	})

	httpSrv := &http.Server{
		Addr:              cfg.Listen.Address,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Info("panel dinliyor", "addr", cfg.Listen.Address, "mode", cfg.Listen.Mode)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("http sunucusu", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("kapatılıyor")
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpSrv.Shutdown(shCtx)
}

// bootstrapAdmin creates the initial admin user once on a fresh database.
// On interactive terminals it prints credentials once to stderr; under systemd/non-TTY
// it writes a 0600 one-time credentials file under dataDir so the plaintext password
// never lands in systemd journald.
func bootstrapAdmin(ctx context.Context, st *store.Store, au *audit.Service, log *slog.Logger, privC *privclient.Client, dataDir string) error {
	n, err := st.CountUsers(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	roleID, err := st.GetRoleIDByName(ctx, "admin")
	if err != nil {
		return err
	}
	uidHex, err := auth.RandHex(4)
	if err != nil {
		return fmt.Errorf("generate initial admin username: %w", err)
	}
	pwHex, err := auth.RandHex(24)
	if err != nil {
		return fmt.Errorf("generate initial admin password: %w", err)
	}
	username := "admin-" + uidHex
	password := pwHex
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	isTTY := false
	if fi, statErr := os.Stderr.Stat(); statErr == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		isTTY = true
	}

	// For non-TTY boots, persist the 0600 credentials file BEFORE inserting the admin user into SQLite
	// so any disk/permission failure keeps bootstrap fully recoverable on the next startup.
	credPath := filepath.Join(dataDir, ".initial-admin-credentials")
	wroteCredFile := false
	if !isTTY {
		body := fmt.Sprintf("username=%s\npassword=%s\n# Remove this file after first login and password change.\n", username, password)
		if err := os.MkdirAll(dataDir, 0o750); err != nil {
			return fmt.Errorf("prepare data dir for initial admin credentials: %w", err)
		}
		tmp, err := os.CreateTemp(dataDir, ".initial-admin-credentials-*")
		if err != nil {
			return fmt.Errorf("create temp initial admin credentials file: %w", err)
		}
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("chmod initial admin credentials file: %w", err)
		}
		if _, err := tmp.WriteString(body); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("write initial admin credentials file: %w", err)
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("sync initial admin credentials file: %w", err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("close initial admin credentials file: %w", err)
		}
		if err := os.Rename(tmpName, credPath); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("install initial admin credentials file %s: %w", credPath, err)
		}
		wroteCredFile = true
	}

	if _, err := st.InsertUser(ctx, store.User{
		Username: username, PasswordHash: hash, RoleID: roleID,
		MustChangePassword: true, Status: "active",
	}); err != nil {
		if wroteCredFile {
			_ = os.Remove(credPath)
		}
		return err
	}
	au.Write(ctx, audit.Event{Action: "auth.bootstrap", Target: "panel", Result: "success"})

	if privC != nil {
		if _, err := privC.Call(ctx, "ols.webadmin_credentials", map[string]any{
			"username": username,
			"password": password,
		}); err != nil {
			log.Warn("OLS WebAdmin sync failed during bootstrap", "error", err)
		}
	}

	if isTTY {
		fmt.Fprintf(os.Stderr, "\n==============================================\n")
		fmt.Fprintf(os.Stderr, " LLStack Panel Initial Admin Credentials\n")
		fmt.Fprintf(os.Stderr, " Username: %s\n", username)
		fmt.Fprintf(os.Stderr, " Password: %s\n", password)
		fmt.Fprintf(os.Stderr, " Password change is REQUIRED on first login.\n")
		fmt.Fprintf(os.Stderr, "==============================================\n\n")
		return nil
	}
	log.Warn("LLStack Panel initial admin created; credentials written to 0600 file (delete after first login)",
		"username", username, "credentials_file", credPath)
	return nil
}

func probeOLSHealth(ctx context.Context, privC *privclient.Client) health.Status {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	services, svcErr := privC.Call(pctx, "server.services", nil)
	telemetry, telErr := privC.Call(pctx, "litehttpd.telemetry", map[string]any{})

	lshttpdState := ""
	if svcErr == nil {
		lshttpdState, _ = services["lshttpd"].(string)
	}
	lshttpdActive := svcErr == nil && lshttpdState == "active"

	rtAvail := false
	rtStatus := ""
	staleFiles := 0
	incompleteFiles := 0
	if telErr == nil {
		rtAvail, _ = telemetry["rtreport_available"].(bool)
		rtStatus, _ = telemetry["rtreport_status"].(string)
		if rtMap, ok := telemetry["rtreport"].(map[string]any); ok {
			if n, ok := rtMap["stale_files"].(float64); ok {
				staleFiles = int(n)
			}
			if n, ok := rtMap["incomplete_files"].(float64); ok {
				incompleteFiles = int(n)
			}
		}
	}
	rtFresh := telErr == nil && rtAvail && rtStatus == "ok"

	if svcErr != nil && telErr != nil {
		return health.Status{
			Name:    "ols",
			OK:      false,
			State:   health.StateUnhealthy,
			Message: fmt.Sprintf("lshttpd service probe failed (%v); telemetry probe failed (%v)", svcErr, telErr),
		}
	}
	if svcErr == nil && !lshttpdActive {
		msg := "lshttpd.service is inactive"
		if lshttpdState != "" {
			msg = "lshttpd.service is " + lshttpdState
		}
		return health.Status{
			Name:    "ols",
			OK:      false,
			State:   health.StateUnhealthy,
			Message: msg,
		}
	}
	if lshttpdActive && rtFresh {
		if staleFiles > 0 || incompleteFiles > 0 {
			return health.Status{
				Name:    "ols",
				OK:      true,
				State:   health.StateDegraded,
				Message: fmt.Sprintf("lshttpd active; .rtreport partially degraded (stale=%d incomplete=%d)", staleFiles, incompleteFiles),
			}
		}
		return health.Status{
			Name:    "ols",
			OK:      true,
			State:   health.StateHealthy,
			Message: "lshttpd active; .rtreport fresh",
		}
	}
	if lshttpdActive {
		msg := "lshttpd active; .rtreport unavailable or stale"
		if telErr != nil {
			msg = fmt.Sprintf("lshttpd active; telemetry probe failed (%v)", telErr)
		} else if rtStatus != "" {
			msg = fmt.Sprintf("lshttpd active; .rtreport status=%s", strings.TrimSpace(rtStatus))
		}
		return health.Status{
			Name:    "ols",
			OK:      true,
			State:   health.StateDegraded,
			Message: msg,
		}
	}
	if rtFresh {
		return health.Status{
			Name:    "ols",
			OK:      true,
			State:   health.StateDegraded,
			Message: fmt.Sprintf(".rtreport fresh, but server.services probe failed (%v)", svcErr),
		}
	}
	return health.Status{
		Name:    "ols",
		OK:      false,
		State:   health.StateUnhealthy,
		Message: fmt.Sprintf("server.services probe failed (%v) and .rtreport unavailable (status=%s)", svcErr, strings.TrimSpace(rtStatus)),
	}
}
