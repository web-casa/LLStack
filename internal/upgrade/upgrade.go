// Package upgrade implements atomic, local-RPM-backed panel upgrades and
// offline rollback executed by /usr/bin/llstack-priv upgrade (llstack-upgrade.service).
package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	DefaultStateDir = "/var/lib/llstack-priv/upgrades"
	envFileMaxBytes = 16 << 10
	stateMaxBytes   = 256 << 10
)

var allowedPackageNames = map[string]bool{
	"llstack":         true,
	"llstack-selinux": true,
}

// State records the persistent upgrade state machine in root-only state.json.
type State struct {
	Phase          string   `json:"phase"` // preflight | preflight_failed | snapshot | installing | verifying | succeeded | rolling_back | rolled_back | rollback_failed
	InstalledRPMs  bool     `json:"installed_rpms"`
	AllowUnsigned  bool     `json:"allow_unsigned,omitempty"`
	StartedAt      string   `json:"started_at"`
	UpdatedAt      string   `json:"updated_at"`
	TargetRPMs     []string `json:"target_rpms"`
	PrevRPMDir     string   `json:"prev_rpm_dir"`
	PrevRPMs       []string `json:"prev_rpms"`
	PreDBSnapshot  string   `json:"pre_db_snapshot"`
	DBPath         string   `json:"db_path"`
	HealthURL      string   `json:"health_url"`
	Error          string   `json:"error,omitempty"`
	RollbackDetail string   `json:"rollback_detail,omitempty"`
}

// Run executes the CLI upgrade entrypoint (shared by `llstack-priv upgrade` and `llstack ctl upgrade`).
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	rpmDir := fs.String("rpm-dir", "", "root-owned directory containing target *.rpm packages")
	prevRPMDir := fs.String("prev-rpm-dir", filepath.Join(DefaultStateDir, "prev-rpms"), "root-owned directory retaining local previous *.rpm packages for offline rollback")
	stateDir := fs.String("state-dir", DefaultStateDir, "root-only upgrade state and snapshot directory")
	healthURL := fs.String("health-url", "http://127.0.0.1:8080/api/v1/settings/public", "post-upgrade local loopback panel health URL")
	healthTimeout := fs.Duration("health-timeout", 25*time.Second, "max wait for post-upgrade health gate")
	envFile := fs.String("env-file", "", "root-owned 0600 non-symlink KEY=VALUE file containing LLSTACK_UPGRADE_* settings")
	fromEnv := fs.Bool("from-env", false, "load default <state-dir>/pending.env when --env-file is omitted")
	recoverFlag := fs.Bool("recover", false, "recover an interrupted upgrade from state.json")
	allowUnsigned := fs.Bool("allow-unsigned", false, "allow unsigned local/CI RPM packages (use rpm -K --nosignature)")
	simulateDegraded := fs.Bool("simulate-degraded", false, "drill hook: force post-upgrade health failure to test automatic rollback")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Enforce root privilege up front for ALL modes including --recover (P1-2).
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "upgrade: must run as root (via llstack-upgrade.service / llstack-priv upgrade)")
		return 1
	}

	// Track explicitly passed CLI flags so explicit CLI always overrides --env-file (P2-1).
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	if err := verifyRootOwnedDir(*stateDir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.MkdirAll(*stateDir, 0o700); mkErr != nil {
				fmt.Fprintf(stderr, "upgrade: mkdir state dir: %v\n", mkErr)
				return 1
			}
			if vErr := verifyRootOwnedDir(*stateDir, true); vErr != nil {
				fmt.Fprintf(stderr, "upgrade: state dir: %v\n", vErr)
				return 1
			}
		} else {
			fmt.Fprintf(stderr, "upgrade: state dir: %v\n", err)
			return 1
		}
	}

	// Load root-owned 0600 --env-file via single-fd O_NOFOLLOW + fstat (zero TOCTOU, P1-5).
	// Does NOT read caller process os.Getenv to avoid sudo -E / wrapper env injection (P2-1).
	envPathToConsume := ""
	if *envFile != "" {
		envPathToConsume = *envFile
	} else if *fromEnv {
		envPathToConsume = filepath.Join(*stateDir, "pending.env")
	}
	if envPathToConsume != "" {
		parsed, err := LoadEnvFile(envPathToConsume, true)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "upgrade: env-file %s: %v\n", envPathToConsume, err)
				return 1
			}
		} else {
			// Consume one-shot pending.env immediately so stale drill flags or old target dirs
			// can never be replayed on accidental restart (Shard C P1-2).
			if rmErr := os.Remove(envPathToConsume); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				fmt.Fprintf(stderr, "upgrade: consume env-file %s: %v\n", envPathToConsume, rmErr)
				return 1
			}
			if v := parsed["LLSTACK_UPGRADE_RPM_DIR"]; v != "" && !explicit["rpm-dir"] {
				*rpmDir = v
			}
			if v := parsed["LLSTACK_UPGRADE_PREV_DIR"]; v != "" && !explicit["prev-rpm-dir"] {
				*prevRPMDir = v
			}
			if parsed["LLSTACK_UPGRADE_RECOVER"] == "1" && !explicit["recover"] {
				*recoverFlag = true
			}
			if parsed["LLSTACK_UPGRADE_ALLOW_UNSIGNED"] == "1" && !explicit["allow-unsigned"] {
				*allowUnsigned = true
			}
			if parsed["LLSTACK_UPGRADE_SIMULATE_DEGRADED"] == "1" && !explicit["simulate-degraded"] {
				*simulateDegraded = true
			}
		}
	}

	if err := validateLoopbackHealthURL(*healthURL); err != nil {
		fmt.Fprintf(stderr, "upgrade: %v\n", err)
		return 2
	}
	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: config: %v\n", err)
		return 1
	}

	stateFile := filepath.Join(*stateDir, "state.json")

	// Crash / power-cut recovery mode.
	if *recoverFlag {
		st, err := LoadState(stateFile, true)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade --recover: %v\n", err)
			return 1
		}
		if !NeedsRecovery(st) {
			writeJSON(stdout, map[string]any{"ok": true, "message": "no interrupted upgrade to recover", "state": st})
			return 0
		}
		if err := validateStateForRecovery(st, *stateDir, *prevRPMDir, dbPath); err != nil {
			fmt.Fprintf(stderr, "upgrade --recover: invalid state.json: %v\n", err)
			return 1
		}
		if err := performRollback(&st, stateFile, *healthTimeout, "recovered interrupted upgrade (phase="+st.Phase+")"); err != nil {
			fmt.Fprintf(stderr, "upgrade --recover rollback failed: %v\n", err)
			writeJSON(stdout, st)
			return 1
		}
		writeJSON(stdout, st)
		return 0
	}

	if strings.TrimSpace(*rpmDir) == "" {
		fmt.Fprintln(stderr, "upgrade: --rpm-dir is required (or pass --recover)")
		return 2
	}

	targetRPMs, err := DiscoverRPMs(*rpmDir, true)
	if err != nil || len(targetRPMs) == 0 {
		fmt.Fprintf(stderr, "upgrade: no valid *.rpm files in %s (%v)\n", *rpmDir, err)
		return 1
	}
	prevRPMs, err := DiscoverRPMs(*prevRPMDir, true)
	if err != nil || len(prevRPMs) == 0 {
		fmt.Fprintf(stderr, "upgrade: refusing upgrade without local rollback RPMs in %s (offline rollback safety gate)\n", *prevRPMDir)
		return 1
	}

	now := time.Now().UTC().Format(time.RFC3339)
	st := State{
		Phase:         "preflight",
		AllowUnsigned: *allowUnsigned,
		StartedAt:     now,
		UpdatedAt:     now,
		TargetRPMs:    targetRPMs,
		PrevRPMDir:    *prevRPMDir,
		PrevRPMs:      prevRPMs,
		DBPath:        dbPath,
		HealthURL:     *healthURL,
	}
	if err := SaveState(stateFile, st); err != nil {
		fmt.Fprintf(stderr, "upgrade: write state: %v\n", err)
		return 1
	}

	// 1. Validate RPM signatures/integrity AND package-name allowlist before mutating anything (P1-3).
	for _, pkg := range append(append([]string{}, targetRPMs...), prevRPMs...) {
		if err := verifyRPMPackage(pkg, *allowUnsigned); err != nil {
			st.Phase = "preflight_failed"
			st.Error = err.Error()
			st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			_ = SaveState(stateFile, st)
			fmt.Fprintf(stderr, "upgrade: %s\n", st.Error)
			return 1
		}
	}

	// 2. Create verified SQLite VACUUM INTO snapshot before touching RPMs.
	st.Phase = "snapshot"
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	preSnap := filepath.Join(*stateDir, fmt.Sprintf("db-pre-%s.db", time.Now().UTC().Format("20060102T150405Z")))
	if err := createVerifiedPreUpgradeSnapshot(dbPath, preSnap); err != nil {
		st.Phase = "preflight_failed"
		st.Error = fmt.Sprintf("pre-upgrade db snapshot failed: %v", err)
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, st)
		fmt.Fprintf(stderr, "upgrade: %s\n", st.Error)
		return 1
	}
	st.PreDBSnapshot = preSnap
	if err := SaveState(stateFile, st); err != nil {
		fmt.Fprintf(stderr, "upgrade: save state: %v\n", err)
		return 1
	}

	// 3. Install target RPMs and restart services strictly checking systemd return codes (P1-4).
	st.Phase = "installing"
	st.InstalledRPMs = true
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveState(stateFile, st); err != nil {
		fmt.Fprintf(stderr, "upgrade: save state before install: %v\n", err)
		return 1
	}

	installArgs := append([]string{"-Uvh", "--replacepkgs", "--"}, targetRPMs...)
	if out, err := exec.Command("/usr/bin/rpm", installArgs...).CombinedOutput(); err != nil {
		reason := fmt.Sprintf("rpm install failed: %v (%s)", err, strings.TrimSpace(string(out)))
		if rbErr := performRollback(&st, stateFile, *healthTimeout, reason); rbErr != nil {
			fmt.Fprintf(stderr, "upgrade: install failed AND rollback failed: %v\n", rbErr)
		}
		writeJSON(stdout, st)
		return 1
	}

	if err := restartPanelServices(); err != nil {
		if rbErr := performRollback(&st, stateFile, *healthTimeout, "service restart failed: "+err.Error()); rbErr != nil {
			fmt.Fprintf(stderr, "upgrade: restart failed AND rollback failed: %v\n", rbErr)
		}
		writeJSON(stdout, st)
		return 1
	}

	// 4. Health verification gate (HTTP JSON version check + DB integrity check + doctor).
	st.Phase = "verifying"
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveState(stateFile, st); err != nil {
		fmt.Fprintf(stderr, "upgrade: save verifying state: %v\n", err)
		return 1
	}

	var healthErr error
	if *simulateDegraded {
		healthErr = errors.New("simulated degraded post-upgrade health gate")
	} else {
		healthErr = verifyPostUpgradeHealth(*healthURL, dbPath, *healthTimeout)
	}
	if healthErr != nil {
		if rbErr := performRollback(&st, stateFile, *healthTimeout, healthErr.Error()); rbErr != nil {
			fmt.Fprintf(stderr, "upgrade: health gate failed AND rollback failed: %v\n", rbErr)
		}
		writeJSON(stdout, st)
		return 1
	}

	st.Phase = "succeeded"
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveState(stateFile, st); err != nil {
		fmt.Fprintf(stderr, "upgrade: CRITICAL failed to persist succeeded state: %v\n", err)
		writeJSON(stdout, st)
		return 1
	}
	writeJSON(stdout, st)
	return 0
}

// NeedsRecovery reports whether a persisted upgrade state represents an interrupted
// mutation that requires rollback (preflight_failed/succeeded/rolled_back do NOT).
func NeedsRecovery(st State) bool {
	switch st.Phase {
	case "succeeded", "rolled_back", "preflight", "preflight_failed":
		return false
	case "snapshot":
		return st.InstalledRPMs
	default:
		return true
	}
}

func validateStateForRecovery(st State, stateDir, prevRPMDir, expectedDBPath string) error {
	if err := validateLoopbackHealthURL(st.HealthURL); err != nil {
		return err
	}
	if filepath.Clean(st.DBPath) != filepath.Clean(expectedDBPath) {
		return fmt.Errorf("state db_path %q does not match configured db %q", st.DBPath, expectedDBPath)
	}
	cleanStateDir := filepath.Clean(stateDir)
	if st.PreDBSnapshot != "" {
		cleanSnap := filepath.Clean(st.PreDBSnapshot)
		if filepath.Dir(cleanSnap) != cleanStateDir {
			return fmt.Errorf("pre_db_snapshot %q is outside state_dir %q", st.PreDBSnapshot, stateDir)
		}
	}
	cleanPrevDir := filepath.Clean(prevRPMDir)
	if len(st.PrevRPMs) == 0 {
		return errors.New("state.json has no prev_rpms for rollback")
	}
	for _, pkg := range st.PrevRPMs {
		if filepath.Dir(filepath.Clean(pkg)) != cleanPrevDir {
			return fmt.Errorf("prev_rpm %q is outside prev_rpm_dir %q", pkg, prevRPMDir)
		}
		if err := verifyRPMPackage(pkg, st.AllowUnsigned); err != nil {
			return err
		}
	}
	return nil
}

func verifyRPMPackage(pkg string, allowUnsigned bool) error {
	fi, err := os.Lstat(pkg)
	if err != nil {
		return fmt.Errorf("stat rpm %s: %w", pkg, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular rpm %s", pkg)
	}
	// 1. Verify package name is strictly in allowlist (llstack | llstack-selinux).
	nameOut, err := exec.Command("/usr/bin/rpm", "-qp", "--qf", "%{NAME}\n", "--", pkg).CombinedOutput()
	if err != nil {
		return fmt.Errorf("rpm metadata query failed for %s: %v (%s)", pkg, err, strings.TrimSpace(string(nameOut)))
	}
	pkgName := strings.TrimSpace(string(nameOut))
	if !allowedPackageNames[pkgName] {
		return fmt.Errorf("refusing non-allowlisted rpm package %q (%s)", pkgName, pkg)
	}
	// 2. Verify cryptographic signature (or integrity digest only when --allow-unsigned is explicitly set).
	checkArgs := []string{"-K", "--", pkg}
	if allowUnsigned {
		checkArgs = []string{"-K", "--nosignature", "--", pkg}
	}
	if out, err := exec.Command("/usr/bin/rpm", checkArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("rpm verification failed for %s: %v (%s)", pkg, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func stopPanelServicesForDBReplace() error {
	if out, err := exec.Command("/usr/bin/systemctl", "stop", "llstack.service", "llstack-priv.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	// Assert services are truly stopped before touching SQLite WAL/SHM/main DB files.
	for _, unit := range []string{"llstack.service", "llstack-priv.service"} {
		if err := exec.Command("/usr/bin/systemctl", "is-active", "--quiet", unit).Run(); err == nil {
			return fmt.Errorf("refusing DB replace: %s is still active after stop", unit)
		}
	}
	return nil
}

func restartPanelServices() error {
	for _, args := range [][]string{
		{"daemon-reload"},
		{"stop", "llstack.service", "llstack-priv.service"},
		{"restart", "llstack-priv.socket"},
		{"start", "llstack.service"},
	} {
		if out, err := exec.Command("/usr/bin/systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func performRollback(st *State, stateFile string, healthTimeout time.Duration, reason string) error {
	st.Phase = "rolling_back"
	st.Error = reason
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = SaveState(stateFile, *st)

	if err := stopPanelServicesForDBReplace(); err != nil {
		st.Phase = "rollback_failed"
		st.RollbackDetail = err.Error()
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, *st)
		return errors.New(st.RollbackDetail)
	}

	// 1. Downgrade using locally retained previous RPMs (works 100% offline).
	rpmArgs := append([]string{"-Uvh", "--oldpackage", "--replacepkgs", "--"}, st.PrevRPMs...)
	if out, err := exec.Command("/usr/bin/rpm", rpmArgs...).CombinedOutput(); err != nil {
		st.Phase = "rollback_failed"
		st.RollbackDetail = fmt.Sprintf("rpm downgrade failed: %v (%s)", err, strings.TrimSpace(string(out)))
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, *st)
		return errors.New(st.RollbackDetail)
	}

	// Re-assert services stopped before replacing DB (RPM %postun may try-restart).
	if err := stopPanelServicesForDBReplace(); err != nil {
		st.Phase = "rollback_failed"
		st.RollbackDetail = "post-downgrade stop failed: " + err.Error()
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, *st)
		return errors.New(st.RollbackDetail)
	}

	// 2. Restore SQLite DB from pre-upgrade verified snapshot if recorded.
	if st.PreDBSnapshot != "" && st.DBPath != "" {
		staged, err := stageFileCopy(st.PreDBSnapshot, filepath.Dir(st.DBPath), 0o640)
		if err != nil {
			st.Phase = "rollback_failed"
			st.RollbackDetail = fmt.Sprintf("stage pre-upgrade db failed: %v", err)
			_ = SaveState(stateFile, *st)
			return errors.New(st.RollbackDetail)
		}
		chownIfPanelUser(staged)
		for _, suffix := range []string{"-wal", "-shm"} {
			if err := os.Remove(st.DBPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				_ = os.Remove(staged)
				st.Phase = "rollback_failed"
				st.RollbackDetail = fmt.Sprintf("remove %s sidecar failed: %v", suffix, err)
				_ = SaveState(stateFile, *st)
				return errors.New(st.RollbackDetail)
			}
		}
		if err := os.Rename(staged, st.DBPath); err != nil {
			_ = os.Remove(staged)
			st.Phase = "rollback_failed"
			st.RollbackDetail = fmt.Sprintf("replace db on rollback failed: %v", err)
			_ = SaveState(stateFile, *st)
			return errors.New(st.RollbackDetail)
		}
		syncDir(filepath.Dir(st.DBPath))
		chownIfPanelUser(st.DBPath)
		_ = exec.Command("/usr/sbin/restorecon", "-F", st.DBPath).Run()
	}

	// 3. Restart restored services and confirm recovery health.
	if err := restartPanelServices(); err != nil {
		st.Phase = "rollback_failed"
		st.RollbackDetail = "post-rollback restart failed: " + err.Error()
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, *st)
		return errors.New(st.RollbackDetail)
	}

	if err := verifyPostUpgradeHealth(st.HealthURL, st.DBPath, healthTimeout); err != nil {
		st.Phase = "rollback_failed"
		st.RollbackDetail = fmt.Sprintf("post-rollback health check failed: %v", err)
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = SaveState(stateFile, *st)
		return errors.New(st.RollbackDetail)
	}

	st.Phase = "rolled_back"
	st.RollbackDetail = "restored previous RPMs + SQLite snapshot and verified post-rollback health"
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveState(stateFile, *st); err != nil {
		return fmt.Errorf("persist rolled_back state: %w", err)
	}
	return nil
}

func createVerifiedPreUpgradeSnapshot(dbPath, snapPath string) error {
	if _, err := os.Lstat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := ensureRegularNoSymlink(dbPath); err != nil {
		return err
	}
	if err := rejectSymlinkSidecars(dbPath); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	err = st.BackupTo(ctx, snapPath)
	st.Close()
	if err != nil {
		return err
	}
	vst, err := store.Open(snapPath)
	if err != nil {
		return err
	}
	err = vst.IntegrityCheck(ctx)
	vst.Close()
	_ = os.Remove(snapPath + "-wal")
	_ = os.Remove(snapPath + "-shm")
	return err
}

func validateLoopbackHealthURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid health-url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("health-url scheme must be http or https (got %q)", u.Scheme)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("health-url host %q must be loopback (127.0.0.1 / ::1 / localhost)", host)
	}
	return nil
}

func verifyPostUpgradeHealth(healthURL, dbPath string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	deadline := time.Now().Add(timeout)
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(healthURL)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var pub struct {
					Version string `json:"version"`
					License string `json:"license"`
				}
				if jErr := json.Unmarshal(body, &pub); jErr == nil && pub.Version != "" && pub.License != "" {
					// 1. Verify systemd reports llstack.service active.
					if err := exec.Command("/usr/bin/systemctl", "is-active", "--quiet", "llstack.service").Run(); err != nil {
						lastErr = errors.New("llstack.service is not active")
					} else if err := checkDBIntegrity(dbPath); err != nil {
						lastErr = fmt.Errorf("db integrity check failed: %w", err)
					} else {
						// 2. Verify full host doctor (LiteHTTPD + REMI PHP + priv + SELinux + SQLite).
						docCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
						out, docErr := exec.CommandContext(docCtx, "/usr/bin/llstack", "ctl", "doctor", "--json").CombinedOutput()
						cancel()
						if docErr == nil {
							return nil
						}
						lastErr = fmt.Errorf("doctor degraded: %v (%s)", docErr, strings.TrimSpace(string(out)))
					}
				} else {
					lastErr = errors.New("health endpoint did not return valid LLStack public settings JSON")
				}
			} else {
				lastErr = fmt.Errorf("unexpected health HTTP %d", resp.StatusCode)
			}
		} else {
			lastErr = err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		if rem > time.Second {
			rem = time.Second
		}
		time.Sleep(rem)
	}
	if lastErr == nil {
		lastErr = errors.New("health verification timed out")
	}
	return lastErr
}

func checkDBIntegrity(dbPath string) error {
	if dbPath == "" {
		return nil
	}
	if _, err := os.Lstat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return st.IntegrityCheck(ctx)
}

// DiscoverRPMs verifies dir ownership/permissions and returns sorted regular *.rpm files (rejecting symlinks).
func DiscoverRPMs(dir string, requireRootOwner bool) ([]string, error) {
	if err := verifyRootOwnedDir(dir, requireRootOwner); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var rpms []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rpm") {
			continue
		}
		full := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing symlink or non-regular rpm %s", full)
		}
		rpms = append(rpms, full)
	}
	sort.Strings(rpms)
	return rpms, nil
}

// SaveState atomically persists state.json (0600) with file + parent directory fsync.
func SaveState(p string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, ".upgrade-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	syncDir(dir)
	return nil
}

// LoadState reads state.json safely using single-fd O_NOFOLLOW + fstat.
func LoadState(p string, requireRootOwner bool) (State, error) {
	var st State
	b, err := readRootOnlyFile(p, stateMaxBytes, requireRootOwner)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	return st, nil
}

// LoadEnvFile strictly reads allowlisted LLSTACK_UPGRADE_* keys via single-fd O_NOFOLLOW + fstat.
func LoadEnvFile(p string, requireRootOwner bool) (map[string]string, error) {
	raw, err := readRootOnlyFile(p, envFileMaxBytes, requireRootOwner)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{
		"LLSTACK_UPGRADE_RPM_DIR":           true,
		"LLSTACK_UPGRADE_PREV_DIR":          true,
		"LLSTACK_UPGRADE_RECOVER":           true,
		"LLSTACK_UPGRADE_ALLOW_UNSIGNED":    true,
		"LLSTACK_UPGRADE_SIMULATE_DEGRADED": true,
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if !allowed[k] {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out, nil
}

func resolveDBPath(cfgPath, dbFlag string) (string, error) {
	if strings.TrimSpace(dbFlag) != "" {
		return filepath.Clean(dbFlag), nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", err
	}
	return filepath.Clean(cfg.Database.Path), nil
}

func ensureRegularNoSymlink(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular or symlink path %s", p)
	}
	return nil
}

func rejectSymlinkSidecars(dbPath string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if fi, err := os.Lstat(dbPath + suffix); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink SQLite sidecar %s", dbPath+suffix)
			}
		}
	}
	return nil
}

func stageFileCopy(src, dstDir string, mode os.FileMode) (string, error) {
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
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func chownIfPanelUser(p string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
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

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
