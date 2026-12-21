package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/migratev1"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/php"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

// runCtl implements `llstack ctl <subcommand>` (and `llstack-ctl <subcommand>`).
func runCtl(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printCtlUsage(stderr)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "db-backup":
		return ctlDBBackup(rest, stdout, stderr)
	case "db-restore":
		return ctlDBRestore(rest, stdout, stderr)
	case "db-check":
		return ctlDBCheck(rest, stdout, stderr)
	case "doctor":
		return ctlDoctor(rest, stdout, stderr)
	case "site-create":
		return ctlSiteCreate(rest, stdout, stderr)
	case "site-list":
		return ctlSiteList(rest, stdout, stderr)
	case "audit-verify":
		return ctlAuditVerify(rest, stdout, stderr)
	case "upgrade":
		return ctlUpgrade(rest, stdout, stderr)
	case "migrate-v1":
		return ctlMigrateV1(rest, stdout, stderr)
	case "policy-unlock":
		return ctlPolicyUnlock(rest, stdout, stderr)
	case "dr-restore":
		return ctlDRRestore(rest, stdout, stderr)
	case "mcp":
		return ctlMCP(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "llstack ctl: unknown subcommand %q\n", sub)
		printCtlUsage(stderr)
		return 2
	}
}

func printCtlUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: llstack ctl <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  db-backup    Create a verified WAL-safe SQLite snapshot (VACUUM INTO)")
	fmt.Fprintln(w, "  db-restore   Restore SQLite database from a verified backup (requires stopped service)")
	fmt.Fprintln(w, "  db-check     Run PRAGMA integrity_check and foreign_key_check")
	fmt.Fprintln(w, "  doctor       Inspect LiteHTTPD, REMI PHP, SELinux, firewalld, priv helper, and SQLite")
	fmt.Fprintln(w, "  site-create   Provision a site via llstack-priv (run as llstack user)")
	fmt.Fprintln(w, "  site-list     List sites recorded in SQLite")
	fmt.Fprintln(w, "  audit-verify   Verify SHA-256 tamper-evident audit hash chain")
	fmt.Fprintln(w, "  upgrade        Atomic RPM upgrade with local old-RPM + SQLite rollback")
	fmt.Fprintln(w, "  migrate-v1     Standalone LLStack v1 migration pipeline (inspect|dry-run|apply)")
	fmt.Fprintln(w, "  policy-unlock  Emergency CLI unlock for Ed25519 .htaccess policy signing")
	fmt.Fprintln(w, "  dr-restore     L3 cross-node encrypted backup restore with Ed25519 verification & RTO metrics")
	fmt.Fprintln(w, "  mcp            Manage native MCP Streamable HTTP server & export Agent Skill bundle")
}

func ctlDBBackup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db-backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	outPath := fs.String("out", "", "destination snapshot path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "db-backup: --out is required")
		return 2
	}

	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "db-backup: %v\n", err)
		return 1
	}
	if err := ensureRegularNoSymlink(dbPath); err != nil {
		fmt.Fprintf(stderr, "db-backup: source db %s: %v\n", dbPath, err)
		return 1
	}
	if err := rejectSymlinkSidecars(dbPath); err != nil {
		fmt.Fprintf(stderr, "db-backup: %v\n", err)
		return 1
	}
	srcAbs, err1 := filepath.Abs(dbPath)
	dstAbs, err2 := filepath.Abs(*outPath)
	if err1 == nil && err2 == nil && srcAbs == dstAbs {
		fmt.Fprintln(stderr, "db-backup: --out cannot overwrite the active source database path")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-backup: open %s: %v\n", dbPath, err)
		return 1
	}
	defer st.Close()

	if err := st.BackupTo(ctx, *outPath); err != nil {
		fmt.Fprintf(stderr, "db-backup: %v\n", err)
		return 1
	}

	// Re-open snapshot independently and verify integrity before reporting success.
	verifySt, err := store.Open(*outPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-backup: verify open %s: %v\n", *outPath, err)
		return 1
	}
	if err := verifySt.IntegrityCheck(ctx); err != nil {
		verifySt.Close()
		fmt.Fprintf(stderr, "db-backup: snapshot integrity check failed: %v\n", err)
		return 1
	}
	verifySt.Close()
	// Remove temporary WAL/SHM files created by read-only verification open.
	_ = os.Remove(*outPath + "-wal")
	_ = os.Remove(*outPath + "-shm")

	fi, err := os.Stat(*outPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-backup: stat %s: %v\n", *outPath, err)
		return 1
	}
	sum, err := fileSHA256(*outPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-backup: sha256 %s: %v\n", *outPath, err)
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":         true,
		"source":     dbPath,
		"output":     *outPath,
		"size_bytes": fi.Size(),
		"sha256":     sum,
	})
	return 0
}

func ctlDBRestore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db-restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	inPath := fs.String("in", "", "backup file path to restore (required)")
	force := fs.Bool("force", false, "skip active llstack.service check")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*inPath) == "" {
		fmt.Fprintln(stderr, "db-restore: --in is required")
		return 2
	}

	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "db-restore: %v\n", err)
		return 1
	}

	if !*force && isServiceActive(context.Background(), "llstack.service") {
		fmt.Fprintln(stderr, "db-restore: llstack.service is currently active; run `systemctl stop llstack.service` first (or pass --force)")
		return 1
	}
	if err := ensureRegularNoSymlink(*inPath); err != nil {
		fmt.Fprintf(stderr, "db-restore: invalid backup file %s: %v\n", *inPath, err)
		return 1
	}
	if err := rejectSymlinkSidecars(dbPath); err != nil {
		fmt.Fprintf(stderr, "db-restore: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// 1. Validate source backup integrity BEFORE touching production DB.
	srcSt, err := store.Open(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-restore: open backup %s: %v\n", *inPath, err)
		return 1
	}
	if err := srcSt.IntegrityCheck(ctx); err != nil {
		srcSt.Close()
		fmt.Fprintf(stderr, "db-restore: backup failed integrity check: %v\n", err)
		return 1
	}
	srcSt.Close()
	_ = os.Remove(*inPath + "-wal")
	_ = os.Remove(*inPath + "-shm")

	// 2. Snapshot current DB as pre-restore safety net if it exists.
	var preRestore string
	if fi, err := os.Lstat(dbPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			fmt.Fprintf(stderr, "db-restore: refusing symlink or non-regular db at %s\n", dbPath)
			return 1
		}
		preRestore = fmt.Sprintf("%s.pre-restore-%s", dbPath, time.Now().UTC().Format("20060102T150405Z"))
		if curSt, err := store.Open(dbPath); err == nil {
			if bErr := curSt.BackupTo(ctx, preRestore); bErr != nil {
				curSt.Close()
				fmt.Fprintf(stderr, "db-restore: pre-restore snapshot failed: %v\n", bErr)
				return 1
			}
			curSt.Close()
		} else {
			if err := copyFileAtomic(dbPath, preRestore, 0o600); err != nil {
				fmt.Fprintf(stderr, "db-restore: pre-restore raw backup failed: %v\n", err)
				return 1
			}
		}
	}

	// 3. Stage verified copy into target directory and fsync BEFORE removing WAL/SHM,
	// so a copy failure (e.g. ENOSPC) never leaves the live DB without its WAL.
	stagedPath, err := stageFileCopy(*inPath, filepath.Dir(dbPath), 0o640)
	if err != nil {
		fmt.Fprintf(stderr, "db-restore: stage backup: %v\n", err)
		return 1
	}
	defer func() {
		if stagedPath != "" {
			_ = os.Remove(stagedPath)
		}
	}()
	chownIfPanelUser(stagedPath)

	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	if err := os.Rename(stagedPath, dbPath); err != nil {
		fmt.Fprintf(stderr, "db-restore: atomic replace db: %v\n", err)
		return 1
	}
	stagedPath = ""
	syncDir(filepath.Dir(dbPath))

	// 4. Verify restored DB passes integrity check cleanly.
	restoredSt, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-restore: reopen restored db: %v\n", err)
		return 1
	}
	if err := restoredSt.IntegrityCheck(ctx); err != nil {
		restoredSt.Close()
		fmt.Fprintf(stderr, "db-restore: restored db failed integrity check: %v\n", err)
		return 1
	}
	restoredSt.Close()
	chownIfPanelUser(dbPath)
	chownIfPanelUser(dbPath + "-wal")
	chownIfPanelUser(dbPath + "-shm")

	writeJSON(stdout, map[string]any{
		"ok":          true,
		"restored":    dbPath,
		"from":        *inPath,
		"pre_restore": preRestore,
	})
	return 0
}

func ctlDBCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "db-check: %v\n", err)
		return 1
	}
	if err := ensureRegularNoSymlink(dbPath); err != nil {
		fmt.Fprintf(stderr, "db-check: %v\n", err)
		return 1
	}
	if err := rejectSymlinkSidecars(dbPath); err != nil {
		fmt.Fprintf(stderr, "db-check: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "db-check: open %s: %v\n", dbPath, err)
		return 1
	}
	defer st.Close()

	if err := st.IntegrityCheck(ctx); err != nil {
		fmt.Fprintf(stderr, "db-check: %v\n", err)
		return 1
	}
	writeJSON(stdout, map[string]any{"ok": true, "path": dbPath})
	return 0
}

type doctorCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // ok | warn | fail
	Critical bool   `json:"critical"`
	Detail   string `json:"detail"`
}

func ctlDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	socketPath := fs.String("socket", privSocket, "llstack-priv unix socket path")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: config: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var checks []doctorCheck

	// 1. LiteHTTPD binary & version
	if out, err := exec.CommandContext(ctx, "/usr/local/lsws/bin/lshttpd", "-v").CombinedOutput(); err == nil {
		line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		checks = append(checks, doctorCheck{Name: "litehttpd_binary", Status: "ok", Critical: true, Detail: line})
	} else {
		checks = append(checks, doctorCheck{Name: "litehttpd_binary", Status: "fail", Critical: true, Detail: "not found at /usr/local/lsws/bin/lshttpd"})
	}

	// 2. litehttpd_htaccess module
	if _, err := os.Stat("/usr/local/lsws/modules/litehttpd_htaccess.so"); err == nil {
		checks = append(checks, doctorCheck{Name: "litehttpd_htaccess", Status: "ok", Critical: true, Detail: "/usr/local/lsws/modules/litehttpd_htaccess.so present"})
	} else {
		checks = append(checks, doctorCheck{Name: "litehttpd_htaccess", Status: "fail", Critical: true, Detail: "missing /usr/local/lsws/modules/litehttpd_htaccess.so"})
	}

	// 3. litehttpd CLI suite & version floor (>= 2.12.2, v3.4.1 recommended)
	if out, err := exec.CommandContext(ctx, "/usr/bin/litehttpd-audit", "--version").CombinedOutput(); err == nil {
		verStr := strings.TrimSpace(string(out))
		status := "ok"
		detail := verStr
		if !semverAtLeast(verStr, 2, 12, 2) {
			status = "warn"
		} else if !semverAtLeast(verStr, 3, 4, 0) {
			detail = verStr + " — compatible (v3.4.1 recommended for Edge Auth / ESI / wp-dynamic)"
		}
		checks = append(checks, doctorCheck{Name: "litehttpd_audit", Status: status, Critical: false, Detail: detail})
	} else {
		checks = append(checks, doctorCheck{Name: "litehttpd_audit", Status: "warn", Critical: false, Detail: "litehttpd-audit not installed"})
	}

	// 3a. LiteHTTPD worker & vault configuration
	checks = append(checks, checkDoctorLiteHTTPDWorker("/usr/local/lsws/conf/httpd_config.conf"))

	// 3b. LiteHTTPD BoringSSL PQC (X25519MLKEM768) binary capability scan
	checks = append(checks, checkDoctorLiteHTTPDPQC([]string{
		"/usr/local/lsws/bin/openlitespeed",
		"/usr/local/lsws/bin/lshttpd",
	}))

	// 3c. litehttpd-admin coexistence conflict check (non-critical)
	checks = append(checks, checkDoctorLiteHTTPDAdminCoexistence(ctx))

	// 4. REMI / OLS lsphp runtimes
	phpVers := scanDoctorPHP()
	if len(phpVers) > 0 {
		checks = append(checks, doctorCheck{Name: "lsphp_runtimes", Status: "ok", Critical: true, Detail: strings.Join(phpVers, ", ")})
	} else {
		checks = append(checks, doctorCheck{Name: "lsphp_runtimes", Status: "fail", Critical: true, Detail: "no REMI (/opt/remi/phpNN/root/usr/bin/lsphp) or OLS lsphp found"})
	}

	// 5. llstack-priv socket reachability
	privC := privclient.New(*socketPath, 5*time.Second)
	if data, err := privC.Call(ctx, "priv.ping", nil); err == nil {
		checks = append(checks, doctorCheck{Name: "llstack_priv", Status: "ok", Critical: true, Detail: fmt.Sprintf("reachable (%v)", data)})
	} else {
		checks = append(checks, doctorCheck{Name: "llstack_priv", Status: "fail", Critical: true, Detail: err.Error()})
	}

	// 6. Core systemd services
	for _, svc := range []struct {
		unit     string
		critical bool
	}{
		{"lshttpd.service", true},
		{"llstack-priv.socket", true},
		{"llstack.service", false},
		{"firewalld.service", false},
		{"mariadb.service", false},
	} {
		if isServiceActive(ctx, svc.unit) {
			checks = append(checks, doctorCheck{Name: "svc:" + svc.unit, Status: "ok", Critical: svc.critical, Detail: "active"})
		} else {
			st := "warn"
			if svc.critical {
				st = "fail"
			}
			checks = append(checks, doctorCheck{Name: "svc:" + svc.unit, Status: st, Critical: svc.critical, Detail: "inactive"})
		}
	}

	// 7. SELinux enforcement
	if out, err := exec.CommandContext(ctx, "getenforce").CombinedOutput(); err == nil {
		mode := strings.TrimSpace(string(out))
		st := "ok"
		if !strings.EqualFold(mode, "Enforcing") {
			st = "warn"
		}
		checks = append(checks, doctorCheck{Name: "selinux", Status: st, Critical: false, Detail: mode})
	} else {
		checks = append(checks, doctorCheck{Name: "selinux", Status: "warn", Critical: false, Detail: "getenforce unavailable"})
	}

	// 8. SQLite metadata integrity (dedicated 30s timeout budget)
	if err := ensureRegularNoSymlink(cfg.Database.Path); err == nil {
		if scErr := rejectSymlinkSidecars(cfg.Database.Path); scErr != nil {
			checks = append(checks, doctorCheck{Name: "sqlite", Status: "fail", Critical: true, Detail: scErr.Error()})
		} else if st, err := store.Open(cfg.Database.Path); err == nil {
			dbCtx, dbCancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := st.IntegrityCheck(dbCtx); err == nil {
				checks = append(checks, doctorCheck{Name: "sqlite", Status: "ok", Critical: true, Detail: cfg.Database.Path + " (integrity ok)"})
			} else {
				checks = append(checks, doctorCheck{Name: "sqlite", Status: "fail", Critical: true, Detail: err.Error()})
			}
			dbCancel()
			st.Close()
		} else {
			checks = append(checks, doctorCheck{Name: "sqlite", Status: "fail", Critical: true, Detail: err.Error()})
		}
	} else {
		checks = append(checks, doctorCheck{Name: "sqlite", Status: "warn", Critical: false, Detail: cfg.Database.Path + " not initialized yet"})
	}

	// 9. MariaDB management grant check (when mariadb.service is active)
	if isServiceActive(ctx, "mariadb.service") && cfg.MariaDB.Socket != "" {
		mCfg := mysql.NewConfig()
		mCfg.User = cfg.MariaDB.User
		mCfg.Passwd = cfg.MariaDB.Password
		mCfg.Net = "unix"
		mCfg.Addr = cfg.MariaDB.Socket
		if mdb, err := sql.Open("mysql", mCfg.FormatDSN()); err == nil {
			pCtx, pCancel := context.WithTimeout(ctx, 3*time.Second)
			if pErr := mdb.PingContext(pCtx); pErr == nil {
				checks = append(checks, doctorCheck{Name: "mariadb_grant", Status: "ok", Critical: false, Detail: fmt.Sprintf("%s@%s reachable", cfg.MariaDB.User, cfg.MariaDB.Socket)})
			} else {
				checks = append(checks, doctorCheck{
					Name:     "mariadb_grant",
					Status:   "warn",
					Critical: false,
					Detail:   fmt.Sprintf("%v (run: mariadb -e \"CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED VIA unix_socket; GRANT ALL PRIVILEGES ON *.* TO '%s'@'localhost' WITH GRANT OPTION; FLUSH PRIVILEGES;\")", pErr, cfg.MariaDB.User, cfg.MariaDB.User),
				})
			}
			pCancel()
			_ = mdb.Close()
		}
	}

	ok := true
	for _, c := range checks {
		if c.Critical && c.Status == "fail" {
			ok = false
		}
	}

	if *asJSON {
		writeJSON(stdout, map[string]any{"ok": ok, "version": version, "checks": checks})
	} else {
		for _, c := range checks {
			tag := strings.ToUpper(c.Status)
			fmt.Fprintf(stdout, "[%-4s] %-24s %s\n", tag, c.Name, c.Detail)
		}
	}
	if !ok {
		return 1
	}
	return 0
}

func ctlSiteCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("site-create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	socketPath := fs.String("socket", privSocket, "llstack-priv unix socket path")
	domain := fs.String("domain", "", "primary domain (required)")
	phpVer := fs.String("php", "8.5", "PHP version (default: 8.5)")
	skipProbe := fs.Bool("skip-probe", false, "skip HTTP loopback probe after vhost apply")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*domain) == "" {
		fmt.Fprintln(stderr, "site-create: --domain is required")
		return 2
	}
	if err := ols.ValidateDomain(*domain); err != nil {
		fmt.Fprintf(stderr, "site-create: %v\n", err)
		return 2
	}
	if !ols.SupportedPHP[*phpVer] {
		fmt.Fprintf(stderr, "site-create: unsupported PHP version %q\n", *phpVer)
		return 2
	}
	if os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "site-create: refusing to run as root (would break llstack-priv peer UID and SQLite WAL ownership); run via `runuser -u llstack -- llstack ctl site-create ...`")
		return 1
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "site-create: config: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		fmt.Fprintf(stderr, "site-create: open db: %v\n", err)
		return 1
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		fmt.Fprintf(stderr, "site-create: migrate db: %v\n", err)
		return 1
	}

	privC := privclient.New(*socketPath, 30*time.Second)
	if _, err := privC.Call(ctx, "ols.bootstrap_include", nil); err != nil {
		fmt.Fprintf(stderr, "site-create: ols.bootstrap_include: %v\n", err)
		return 1
	}

	au := audit.New(st)
	sitesRoot := cfg.Paths.SitesRoot
	certsRoot := filepath.Join(cfg.Paths.DataDir, "state", "certs")

	var prober ols.Prober
	if !*skipProbe {
		prober = &ols.HTTPProber{Timeout: 10 * time.Second}
	}
	pipeline := ols.NewPipeline(sitesRoot, certsRoot, ols.NewPrivInstaller(privC), prober)

	phpSvc := php.NewService(st, php.NewPrivOps(privC), pipeline, au, sitesRoot, certsRoot)
	if _, err := phpSvc.SyncVersions(ctx); err != nil {
		fmt.Fprintf(stderr, "site-create: php.detect: %v\n", err)
		return 1
	}

	mgr := site.NewManager(st, site.NewPrivOps(privC), pipeline, au, sitesRoot)
	siteID, err := mgr.Create(ctx, site.CreateRequest{
		Domain:     *domain,
		PHPVersion: *phpVer,
	})
	if err != nil {
		fmt.Fprintf(stderr, "site-create: %v\n", err)
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":          true,
		"site_id":     siteID,
		"domain":      *domain,
		"php_version": *phpVer,
		"home":        filepath.Join(sitesRoot, siteID, "home"),
		"slice":       "llstack-site-" + strings.ReplaceAll(siteID, "-", "_") + ".slice",
		"service":     "llstack-lsphp@" + siteID + ".service",
	})
	return 0
}

func ctlSiteList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("site-list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "site-list: %v\n", err)
		return 1
	}
	if err := ensureRegularNoSymlink(dbPath); err != nil {
		fmt.Fprintf(stderr, "site-list: %v\n", err)
		return 1
	}
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "site-list: %v\n", err)
		return 1
	}
	defer st.Close()
	sites, err := st.ListSites(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "site-list: %v\n", err)
		return 1
	}
	writeJSON(stdout, map[string]any{"ok": true, "sites": sites})
	return 0
}

func resolveDBPath(cfgPath, dbPathFlag string) (string, error) {
	if strings.TrimSpace(dbPathFlag) != "" {
		return filepath.Clean(dbPathFlag), nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", err
	}
	return cfg.Database.Path, nil
}

func isServiceActive(ctx context.Context, unit string) bool {
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sCtx, "/usr/bin/systemctl", "is-active", "--quiet", unit)
	return cmd.Run() == nil
}

func isServiceEnabled(ctx context.Context, unit string) bool {
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(sCtx, "/usr/bin/systemctl", "is-enabled", unit).Output()
	if err != nil {
		return false
	}
	state := strings.TrimSpace(string(out))
	return state == "enabled" || state == "enabled-runtime" || state == "indirect"
}

func checkDoctorLiteHTTPDWorker(confPath string) doctorCheck {
	data, err := os.ReadFile(confPath)
	if err != nil {
		return doctorCheck{
			Name:     "litehttpd_worker",
			Status:   "warn",
			Critical: false,
			Detail:   fmt.Sprintf("unable to read %s: %v", confPath, err),
		}
	}
	workerUser, cfgUser, cfgGroup, workerVault := "", "", "", ""
	depth := 0
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")
		atTopLevel := depth == 0 && opens == 0 && closes == 0
		depth += opens - closes
		if depth < 0 {
			depth = 0
		}
		if !atTopLevel {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		switch key {
		case "workeruser":
			if workerUser == "" {
				workerUser = fields[1]
			}
		case "user":
			if cfgUser == "" {
				cfgUser = fields[1]
			}
		case "group":
			if cfgGroup == "" {
				cfgGroup = fields[1]
			}
		case "workervault":
			if workerVault == "" {
				workerVault = val
			}
		}
	}
	workerOK := strings.EqualFold(workerUser, "lswrkr")
	if workerUser == "" {
		workerUser = "unset"
	}
	if cfgUser == "" {
		cfgUser = "unset"
	}
	if cfgGroup == "" {
		cfgGroup = "unset"
	}
	if workerVault == "" {
		workerVault = "unset"
	}
	status := "ok"
	detail := fmt.Sprintf("workerUser=%s user=%s group=%s workerVault=%s", workerUser, cfgUser, cfgGroup, workerVault)
	if !workerOK {
		status = "warn"
		detail += " (lswrkr recommended)"
	}
	return doctorCheck{
		Name:     "litehttpd_worker",
		Status:   status,
		Critical: false,
		Detail:   detail,
	}
}

func checkDoctorLiteHTTPDPQC(candidates []string) doctorCheck {
	const pqcMarker = "X25519MLKEM768"
	checked := ""
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		checked = p
		found, err := fileContainsTokenStreaming(p, []byte(pqcMarker))
		if err != nil {
			return doctorCheck{
				Name:     "litehttpd_pqc",
				Status:   "warn",
				Critical: false,
				Detail:   fmt.Sprintf("failed to scan %s: %v", p, err),
			}
		}
		if found {
			return doctorCheck{
				Name:     "litehttpd_pqc",
				Status:   "ok",
				Critical: false,
				Detail:   fmt.Sprintf("%s contains %s marker", p, pqcMarker),
			}
		}
	}
	if checked == "" {
		return doctorCheck{
			Name:     "litehttpd_pqc",
			Status:   "warn",
			Critical: false,
			Detail:   "openlitespeed/lshttpd binary not found",
		}
	}
	return doctorCheck{
		Name:     "litehttpd_pqc",
		Status:   "warn",
		Critical: false,
		Detail:   fmt.Sprintf("%s does not contain %s marker", checked, pqcMarker),
	}
}

// fileContainsTokenStreaming scans a potentially large binary in fixed-size chunks
// with a sliding overlap so tokens split across read boundaries are detected without
// loading the whole file into memory.
func fileContainsTokenStreaming(path string, token []byte) (bool, error) {
	if len(token) == 0 {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	const chunkSize = 64 * 1024
	overlap := len(token) - 1
	buf := make([]byte, overlap+chunkSize)
	carry := 0

	for {
		n, readErr := f.Read(buf[carry:])
		if n > 0 {
			window := buf[:carry+n]
			if bytes.Contains(window, token) {
				return true, nil
			}
			if len(window) >= overlap {
				copy(buf[:overlap], window[len(window)-overlap:])
				carry = overlap
			} else {
				copy(buf[:len(window)], window)
				carry = len(window)
			}
		}
		if readErr == io.EOF {
			return false, nil
		}
		if readErr != nil {
			return false, readErr
		}
	}
}

func checkDoctorLiteHTTPDAdminCoexistence(ctx context.Context) doctorCheck {
	active := isServiceActive(ctx, "litehttpd-admin.service")
	enabled := isServiceEnabled(ctx, "litehttpd-admin.service")
	_, statErr := os.Stat("/usr/bin/litehttpd-admin")
	binExists := statErr == nil
	return evaluateAdminCoexistence(active, enabled, binExists)
}

func evaluateAdminCoexistence(active, enabled, binExists bool) doctorCheck {
	if active || enabled {
		states := make([]string, 0, 2)
		if active {
			states = append(states, "active")
		}
		if enabled {
			states = append(states, "enabled")
		}
		return doctorCheck{
			Name:     "litehttpd_admin_coexistence",
			Status:   "warn",
			Critical: false,
			Detail:   fmt.Sprintf("litehttpd-admin.service is %s (dual-panel coexistence risk on httpd_config.conf)", strings.Join(states, " and ")),
		}
	}
	if binExists {
		return doctorCheck{
			Name:     "litehttpd_admin_coexistence",
			Status:   "ok",
			Critical: false,
			Detail:   "/usr/bin/litehttpd-admin present but service is inactive and disabled",
		}
	}
	return doctorCheck{
		Name:     "litehttpd_admin_coexistence",
		Status:   "ok",
		Critical: false,
		Detail:   "litehttpd-admin not installed",
	}
}

func ensureRegularNoSymlink(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular file: %s", p)
	}
	return nil
}

func rejectSymlinkSidecars(dbPath string) error {
	for _, suf := range []string{"-wal", "-shm"} {
		sp := dbPath + suf
		if fi, err := os.Lstat(sp); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return fmt.Errorf("refusing symlink or non-regular sidecar: %s", sp)
			}
		}
	}
	return nil
}

func stageFileCopy(src, dstDir string, mode os.FileMode) (string, error) {
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(dstDir, ".llstack-restore-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return tmpPath, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	tmpPath, err := stageFileCopy(src, filepath.Dir(dst), mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	syncDir(filepath.Dir(dst))
	return nil
}

func chownIfPanelUser(p string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return
	}
	u, err := user.Lookup("llstack")
	if err != nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 == nil && err2 == nil {
		_ = os.Lchown(p, uid, gid)
	}
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var reSemver = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

func semverAtLeast(s string, maj, min, pat int) bool {
	m := reSemver.FindStringSubmatch(s)
	if len(m) != 4 {
		return false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	if a != maj {
		return a > maj
	}
	if b != min {
		return b > min
	}
	return c >= pat
}

func scanDoctorPHP() []string {
	var found []string
	for _, v := range []string{"8.6", "8.5", "8.4", "8.3", "8.2", "8.1", "8.0"} {
		compact := strings.ReplaceAll(v, ".", "")
		remi := filepath.Join("/opt/remi/php"+compact, "root/usr/bin/lsphp")
		olsBin := filepath.Join("/usr/local/lsws/lsphp"+compact, "bin/lsphp")
		if st, err := os.Stat(remi); err == nil && !st.IsDir() {
			found = append(found, v+"(remi)")
		} else if st, err := os.Stat(olsBin); err == nil && !st.IsDir() {
			found = append(found, v+"(ols)")
		}
	}
	return found
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func ctlMigrateV1(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stderr, "Usage: llstack ctl migrate-v1 <inspect|dry-run|apply> --source-db <v1.db> [flags]")
		fmt.Fprintln(stderr, "Flags: --target-db <v2.db> --config <yaml> --master-key <path> --secret-file <path> --snapshot-dir <dir> --skip-conflicts")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	mode := args[0]
	fs := flag.NewFlagSet("migrate-v1", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	sourceDB := fs.String("source-db", "", "LLStack v1 SQLite database path (required)")
	targetDB := fs.String("target-db", "", "target LLStack v2 SQLite database path")
	masterKeyPath := fs.String("master-key", "", "target v2 master.key path (required for apply when enc: secrets exist)")
	secretFile := fs.String("secret-file", "", "path to LLStack v1 .llstack_jwt_secret file")
	snapshotDir := fs.String("snapshot-dir", "", "directory to store WAL snapshot and rollback artifacts")
	skipConflicts := fs.Bool("skip-conflicts", false, "skip conflicting site domains during apply instead of aborting")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*sourceDB) == "" {
		fmt.Fprintln(stderr, "migrate-v1: --source-db is required")
		return 2
	}

	resolvedTarget := strings.TrimSpace(*targetDB)
	if resolvedTarget == "" {
		if p, err := resolveDBPath(*cfgPath, ""); err == nil {
			resolvedTarget = p
		}
	}

	var masterKey []byte
	mkExplicit := strings.TrimSpace(*masterKeyPath)
	mkPath := mkExplicit
	if mkPath == "" && resolvedTarget != "" {
		mkPath = filepath.Join(filepath.Dir(resolvedTarget), "keys", "master.key")
	}
	if mode == "apply" && mkPath != "" {
		if err := ensureRegularNoSymlink(mkPath); err != nil {
			if mkExplicit != "" || !os.IsNotExist(err) {
				fmt.Fprintf(stderr, "migrate-v1 apply: invalid master key %s: %v\n", mkPath, err)
				return 1
			}
		} else {
			b, err := os.ReadFile(mkPath)
			if err != nil {
				fmt.Fprintf(stderr, "migrate-v1 apply: read master key %s: %v\n", mkPath, err)
				return 1
			}
			masterKey = b
			defer clear(masterKey)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rep, err := migratev1.Run(ctx, mode, migratev1.Options{
		SourceDBPath:    *sourceDB,
		TargetDBPath:    resolvedTarget,
		TargetMasterKey: masterKey,
		V1SecretFile:    *secretFile,
		SnapshotDir:     *snapshotDir,
		SkipConflicts:   *skipConflicts,
		Actor:           "cli:migrate-v1",
	})
	if rep != nil {
		writeJSON(stdout, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "migrate-v1 %s: %v\n", mode, err)
		return 1
	}
	if !rep.Ready && mode != "inspect" {
		return 1
	}
	return 0
}

func ctlPolicyUnlock(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy-unlock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	siteID := fs.String("site", "", "site ID to emergency unlock (required)")
	confirm := fs.String("confirm", "", "confirmation token UNLOCK-POLICY-<site> (required)")
	sitesRoot := fs.String("sites-root", "/srv/llstack/sites", "sites root directory")
	etcDir := fs.String("litehttpd-etc", "/etc/litehttpd", "LiteHTTPD policy directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*siteID) == "" {
		fmt.Fprintln(stderr, "policy-unlock: --site is required")
		return 2
	}
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`).MatchString(*siteID) {
		fmt.Fprintln(stderr, "policy-unlock: invalid site id")
		return 2
	}
	expected := "UNLOCK-POLICY-" + *siteID
	if *confirm != expected {
		fmt.Fprintf(stderr, "policy-unlock: --confirm %q is required\n", expected)
		return 2
	}

	actor := fmt.Sprintf("cli:uid-%d", os.Geteuid())
	if curUser, err := user.Current(); err == nil && curUser.Username != "" {
		actor = "cli:" + curUser.Username
	}

	var unlockErrs []string
	manifestPath := filepath.Join(*etcDir, "manifests", *siteID+".manifest.txt")
	manifestRemoved := false
	if fi, err := os.Lstat(manifestPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			unlockErrs = append(unlockErrs, "refusing symlink or non-regular manifest "+manifestPath)
		} else if err := os.Remove(manifestPath); err != nil {
			unlockErrs = append(unlockErrs, fmt.Sprintf("remove manifest: %v", err))
		} else {
			manifestRemoved = true
		}
	} else if !os.IsNotExist(err) {
		unlockErrs = append(unlockErrs, fmt.Sprintf("stat manifest: %v", err))
	}

	sigRemoved := false
	siteHome := filepath.Join(*sitesRoot, *siteID, "home")
	if root, err := os.OpenRoot(siteHome); err == nil {
		if fi, sErr := root.Lstat(".htaccess.sig"); sErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				unlockErrs = append(unlockErrs, "refusing symlink or non-regular .htaccess.sig")
			} else if rErr := root.Remove(".htaccess.sig"); rErr != nil {
				unlockErrs = append(unlockErrs, fmt.Sprintf("remove .htaccess.sig: %v", rErr))
			} else {
				sigRemoved = true
			}
		} else if !os.IsNotExist(sErr) {
			unlockErrs = append(unlockErrs, fmt.Sprintf("stat .htaccess.sig: %v", sErr))
		}
		_ = root.Close()
	} else if !os.IsNotExist(err) {
		unlockErrs = append(unlockErrs, fmt.Sprintf("open site home: %v", err))
	}

	dbUpdated := false
	if dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag); err == nil {
		if st, err := store.Open(dbPath); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			prev, _ := st.GetSitePolicyIntegrity(ctx, *siteID)
			prev.SiteID = *siteID
			prev.Mode = "off"
			prev.ManifestPath = ""
			if err := st.UpsertSitePolicyIntegrity(ctx, prev); err != nil {
				unlockErrs = append(unlockErrs, fmt.Sprintf("update policy state in DB: %v", err))
			} else {
				dbUpdated = true
			}
			resStatus := "success"
			if len(unlockErrs) > 0 {
				resStatus = "failed"
			}
			au := audit.New(st)
			_ = au.Write(ctx, audit.Event{
				User:   actor,
				IP:     "127.0.0.1",
				Action: "litehttpd.policy.cli_emergency_unlock",
				Target: *siteID,
				Result: resStatus,
				Extra:  map[string]any{"errors": unlockErrs},
			})
			cancel()
			_ = st.Close()
		}
	}

	ok := len(unlockErrs) == 0
	writeJSON(stdout, map[string]any{
		"ok":               ok,
		"site":             *siteID,
		"actor":            actor,
		"manifest_removed": manifestRemoved,
		"sig_removed":      sigRemoved,
		"db_updated":       dbUpdated,
		"errors":           unlockErrs,
	})
	if !ok {
		return 1
	}
	return 0
}

func ctlDRRestore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dr-restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	targetSite := fs.String("site", "", "target site ID on this recovery host (required)")
	sourceSite := fs.String("source-site", "", "expected source site ID recorded in manifest (optional)")
	backupPath := fs.String("backup", "", "path to exported encrypted .apbk backup file (required)")
	manifestPath := fs.String("manifest", "", "path to exported .apbk.sig.json manifest (required)")
	masterKeyPath := fs.String("master-key", "", "path to source node 32-byte master.key (required)")
	signingKeysPath := fs.String("signing-keys", "", "path to source Ed25519 public signing keys JSON (required)")
	dbMapRaw := fs.String("db-map", "", "optional comma-separated source_db=target_db mappings")
	socketPath := fs.String("socket", "/run/llstack/priv.sock", "llstack-priv Unix socket path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetSite) == "" || strings.TrimSpace(*backupPath) == "" ||
		strings.TrimSpace(*manifestPath) == "" || strings.TrimSpace(*masterKeyPath) == "" ||
		strings.TrimSpace(*signingKeysPath) == "" {
		fmt.Fprintln(stderr, "dr-restore: --site, --backup, --manifest, --master-key, and --signing-keys are required")
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: load config: %v\n", err)
		return 1
	}
	masterKey, err := os.ReadFile(*masterKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: read master key: %v\n", err)
		return 1
	}
	defer clear(masterKey)
	if len(masterKey) != 32 {
		fmt.Fprintf(stderr, "dr-restore: master key must be 32 bytes (got %d)\n", len(masterKey))
		return 1
	}
	verifier, err := backup.LoadVerifyOnlyKeyring(*signingKeysPath)
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: load signing keys: %v\n", err)
		return 1
	}

	dbMap := map[string]string{}
	for _, pair := range strings.Split(*dbMapRaw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			fmt.Fprintf(stderr, "dr-restore: invalid --db-map entry %q (expected src=dst)\n", pair)
			return 2
		}
		dbMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: open store: %v\n", err)
		return 1
	}
	defer st.Close()

	au := audit.New(st)
	privC := privclient.New(*socketPath, 30*time.Second)
	privBE := fm.NewPrivBackend(privC, cfg.Paths.SitesRoot)
	privBE.SetStagingDir(filepath.Join(cfg.Paths.DataDir, "tmp"))
	filesSvc := fm.New(privBE, au, cfg.Paths.SitesRoot)
	archives := fm.NewArchiveService(filesSvc)

	dumpEngine := db.NewMariaDBDumpEngine(cfg.MariaDB.User, cfg.MariaDB.Password, cfg.MariaDB.Socket)
	bkSvc, err := backup.NewService(st, backup.NewLocalStorage(cfg.Paths.BackupDir), masterKey, archives, dumpEngine, au, 7)
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: init backup service: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	res, err := bkSvc.RestoreExternal(ctx, backup.ExternalRestoreRequest{
		TargetSiteID: strings.TrimSpace(*targetSite),
		SourceSiteID: strings.TrimSpace(*sourceSite),
		BackupPath:   *backupPath,
		ManifestPath: *manifestPath,
		MasterKey:    masterKey,
		Verifier:     verifier,
		DBMap:        dbMap,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dr-restore: %v\n", err)
		return 1
	}
	writeJSON(stdout, res)
	return 0
}
