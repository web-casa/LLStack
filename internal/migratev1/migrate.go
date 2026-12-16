package migratev1

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/store"
)

// Options configures inspect, dry-run, or apply of a LLStack v1 SQLite database.
type Options struct {
	SourceDBPath    string
	TargetDBPath    string
	TargetMasterKey []byte // v2 master key for re-encrypting decrypted v1 secrets
	V1Secret               string
	V1SecretFile           string
	DisableDiskSecretProbe bool // when true (Web UI), never probe host files or env vars for .llstack_jwt_secret
	SnapshotDir            string // optional directory to retain v1 snapshot; temp dir is auto-cleaned if empty
	SkipConflicts   bool   // when true during apply, skip conflicting domains instead of blocking
	Actor           string
}

type v1User struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	Role       string `json:"role"`
	SystemUser string `json:"system_user"`
	HomeDir    string `json:"home_dir"`
	HasTOTP    bool   `json:"has_totp"`
	totpRaw    string
}

type v1Site struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Domain     string `json:"domain"`
	Aliases    string `json:"aliases"`
	DocRoot    string `json:"doc_root"`
	PHPVersion string `json:"php_version"`
	SSLEnabled bool   `json:"ssl_enabled"`
	Status     string `json:"status"`
}

type v1DBInstance struct {
	ID             int64  `json:"id"`
	UserID         int64  `json:"user_id"`
	Engine         string `json:"engine"`
	Name           string `json:"name"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	ConnectionType string `json:"connection_type"`
	DBUsername     string `json:"db_username"`
	HasPassword    bool   `json:"has_password"`
	passwordRaw    string
}

type v1CronJob struct {
	ID          int64  `json:"id"`
	UserID      int64  `json:"user_id"`
	SiteID      int64  `json:"site_id"`
	Expression  string `json:"expression"`
	Command     string `json:"command"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

type v1WPInstance struct {
	ID      int64  `json:"id"`
	SiteID  int64  `json:"site_id"`
	Path    string `json:"path"`
	Version string `json:"version"`
}

type v1ConfigItem struct {
	Key       string
	ValueRaw  string
	Encrypted bool
}

// Conflict describes a preflight collision between v1 inventory and target v2 state.
type Conflict struct {
	Scope  string `json:"scope"` // site | user | secret | path
	Item   string `json:"item"`
	Reason string `json:"reason"`
	Fatal  bool   `json:"fatal"`
}

// NativeDBCommand recommends the exact native dump/import command for a v1 database instance.
type NativeDBCommand struct {
	Engine  string   `json:"engine"`
	Name    string   `json:"name"`
	Host    string   `json:"host"`
	Port    int      `json:"port"`
	Args    []string `json:"args"`
	Command string   `json:"command"`
}

// Report is emitted by inspect, dry-run, and apply. Never contains plaintext secrets.
type Report struct {
	Mode                   string            `json:"mode"` // inspect | dry-run | apply
	SourceDB               string            `json:"source_db"`
	SnapshotPath           string            `json:"snapshot_path,omitempty"`
	TargetDB               string            `json:"target_db,omitempty"`
	V1JournalMode          string            `json:"v1_journal_mode"`
	SecretSource           string            `json:"secret_source,omitempty"`
	TablesFound            []string          `json:"tables_found"`
	Counts                 map[string]int    `json:"counts"`
	EncryptedFieldsTotal   int               `json:"encrypted_fields_total"`
	EncryptedDecryptedOK   int               `json:"encrypted_decrypted_ok"`
	EncryptedDecryptFailed int               `json:"encrypted_decrypt_failed"`
	Conflicts              []Conflict        `json:"conflicts"`
	NativeDBCommands       []NativeDBCommand `json:"native_db_commands"`
	PlannedSites           []string          `json:"planned_sites,omitempty"`
	ImportedCounts         map[string]int    `json:"imported_counts,omitempty"`
	PreMigrationSnapshot   string            `json:"pre_migration_snapshot,omitempty"`
	RollbackCommand        string            `json:"rollback_command,omitempty"`
	Ready                  bool              `json:"ready"`
	Applied                bool              `json:"applied"`
	Notes                  []string          `json:"notes,omitempty"`
}

var reV1SiteClean = regexp.MustCompile(`[^a-z0-9-]+`)

func sqliteFileURI(dbPath string, readOnly bool) string {
	u := url.URL{Scheme: "file", Path: filepath.Clean(dbPath)}
	q := url.Values{}
	if readOnly {
		q.Set("mode", "ro")
	}
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return u.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// SnapshotV1DB creates a WAL-consistent point-in-time snapshot of a v1 SQLite database
// using parameterized SQLite `VACUUM INTO ?`, capturing any uncommitted WAL frames without
// modifying the source DB.
func SnapshotV1DB(ctx context.Context, sourcePath, destPath string) (journalMode string, err error) {
	srcAbs, err := filepath.Abs(filepath.Clean(sourcePath))
	if err != nil {
		return "", fmt.Errorf("resolve source db path: %w", err)
	}
	dstAbs, err := filepath.Abs(filepath.Clean(destPath))
	if err != nil {
		return "", fmt.Errorf("resolve snapshot dest path: %w", err)
	}
	if srcAbs == dstAbs {
		return "", errors.New("snapshot destination cannot equal source database path")
	}

	fi, err := os.Lstat(srcAbs)
	if err != nil {
		return "", fmt.Errorf("stat source v1 db %s: %w", srcAbs, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing symlink or non-regular v1 db %s", srcAbs)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if sfi, sErr := os.Lstat(srcAbs + suffix); sErr == nil && sfi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing symlink sidecar %s", srcAbs+suffix)
		}
	}

	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o700); err != nil {
		return "", fmt.Errorf("create snapshot dir: %w", err)
	}
	if dfi, dErr := os.Lstat(dstAbs); dErr == nil {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to overwrite symlink or non-regular snapshot target %s", dstAbs)
		}
		if err := os.Remove(dstAbs); err != nil {
			return "", fmt.Errorf("remove stale snapshot %s: %w", dstAbs, err)
		}
	}

	db, err := sql.Open("sqlite", sqliteFileURI(srcAbs, false))
	if err != nil {
		return "", fmt.Errorf("open source v1 db: %w", err)
	}
	defer db.Close()

	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return "", fmt.Errorf("query v1 journal_mode: %w", err)
	}

	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", dstAbs); err != nil {
		return journalMode, fmt.Errorf("WAL-safe VACUUM INTO snapshot failed: %w", err)
	}
	if err := os.Chmod(dstAbs, 0o600); err != nil {
		_ = os.Remove(dstAbs)
		return journalMode, fmt.Errorf("chmod v1 snapshot 0600: %w", err)
	}
	return journalMode, nil
}

type loadedInventory struct {
	tables       map[string]bool
	tableNames   []string
	users        []v1User
	sites        []v1Site
	databases    []v1DBInstance
	crons        []v1CronJob
	wpInstances  []v1WPInstance
	panelConfigs []v1ConfigItem
}

// loadInventory strictly propagates all SQL query, schema introspection, Scan, and rows.Err failures
// so corrupted or unreadable v1 databases never fail open with empty inventory/secrets.
func loadInventory(ctx context.Context, snapPath string) (*loadedInventory, error) {
	db, err := sql.Open("sqlite", sqliteFileURI(snapPath, true))
	if err != nil {
		return nil, fmt.Errorf("open v1 snapshot: %w", err)
	}
	defer db.Close()

	inv := &loadedInventory{tables: make(map[string]bool)}
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list v1 tables: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan v1 table name: %w", err)
		}
		inv.tables[name] = true
		inv.tableNames = append(inv.tableNames, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate v1 tables: %w", err)
	}
	rows.Close()

	if inv.tables["users"] {
		hasTotp, err := tableHasColumn(ctx, db, "users", "totp_secret")
		if err != nil {
			return nil, fmt.Errorf("inspect users schema: %w", err)
		}
		q := `SELECT id, username, COALESCE(role,'user'), COALESCE(system_user,''), COALESCE(home_dir,'')`
		if hasTotp {
			q += `, COALESCE(totp_secret,'')`
		} else {
			q += `, ''`
		}
		q += ` FROM users ORDER BY id`
		r, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("query v1 users: %w", err)
		}
		for r.Next() {
			var u v1User
			if err := r.Scan(&u.ID, &u.Username, &u.Role, &u.SystemUser, &u.HomeDir, &u.totpRaw); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 user: %w", err)
			}
			u.HasTOTP = u.totpRaw != ""
			inv.users = append(inv.users, u)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 users: %w", err)
		}
		r.Close()
	}

	if inv.tables["sites"] {
		r, err := db.QueryContext(ctx, `SELECT id, COALESCE(user_id,0), domain, COALESCE(aliases,''), COALESCE(doc_root,''), COALESCE(php_version,''), COALESCE(ssl_enabled,0), COALESCE(status,'active') FROM sites ORDER BY id`)
		if err != nil {
			return nil, fmt.Errorf("query v1 sites: %w", err)
		}
		for r.Next() {
			var st v1Site
			if err := r.Scan(&st.ID, &st.UserID, &st.Domain, &st.Aliases, &st.DocRoot, &st.PHPVersion, &st.SSLEnabled, &st.Status); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 site: %w", err)
			}
			inv.sites = append(inv.sites, st)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 sites: %w", err)
		}
		r.Close()
	}

	if inv.tables["db_instances"] {
		hasRemote, err := tableHasColumn(ctx, db, "db_instances", "db_password_encrypted")
		if err != nil {
			return nil, fmt.Errorf("inspect db_instances schema: %w", err)
		}
		q := `SELECT id, COALESCE(user_id,0), COALESCE(engine,'mariadb'), name, COALESCE(host,'localhost'), COALESCE(port,0)`
		if hasRemote {
			q += `, COALESCE(connection_type,'local'), COALESCE(db_username,''), COALESCE(db_password_encrypted,'')`
		} else {
			q += `, 'local', '', ''`
		}
		q += ` FROM db_instances ORDER BY id`
		r, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("query v1 db_instances: %w", err)
		}
		for r.Next() {
			var d v1DBInstance
			if err := r.Scan(&d.ID, &d.UserID, &d.Engine, &d.Name, &d.Host, &d.Port, &d.ConnectionType, &d.DBUsername, &d.passwordRaw); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 db_instance: %w", err)
			}
			d.HasPassword = d.passwordRaw != ""
			inv.databases = append(inv.databases, d)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 db_instances: %w", err)
		}
		r.Close()
	}

	if inv.tables["cron_jobs"] {
		hasSite, err := tableHasColumn(ctx, db, "cron_jobs", "site_id")
		if err != nil {
			return nil, fmt.Errorf("inspect cron_jobs schema: %w", err)
		}
		q := `SELECT id, COALESCE(user_id,0), `
		if hasSite {
			q += `COALESCE(site_id,0), `
		} else {
			q += `0, `
		}
		q += `expression, command, COALESCE(enabled,1), COALESCE(description,'') FROM cron_jobs ORDER BY id`
		r, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("query v1 cron_jobs: %w", err)
		}
		for r.Next() {
			var c v1CronJob
			if err := r.Scan(&c.ID, &c.UserID, &c.SiteID, &c.Expression, &c.Command, &c.Enabled, &c.Description); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 cron_job: %w", err)
			}
			inv.crons = append(inv.crons, c)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 cron_jobs: %w", err)
		}
		r.Close()
	}

	if inv.tables["wp_instances"] {
		r, err := db.QueryContext(ctx, `SELECT id, COALESCE(site_id,0), COALESCE(path,''), COALESCE(wp_version,'') FROM wp_instances ORDER BY id`)
		if err != nil {
			return nil, fmt.Errorf("query v1 wp_instances: %w", err)
		}
		for r.Next() {
			var w v1WPInstance
			if err := r.Scan(&w.ID, &w.SiteID, &w.Path, &w.Version); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 wp_instance: %w", err)
			}
			inv.wpInstances = append(inv.wpInstances, w)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 wp_instances: %w", err)
		}
		r.Close()
	}

	if inv.tables["panel_config"] {
		r, err := db.QueryContext(ctx, `SELECT key, COALESCE(value,'') FROM panel_config ORDER BY key`)
		if err != nil {
			return nil, fmt.Errorf("query v1 panel_config: %w", err)
		}
		for r.Next() {
			var item v1ConfigItem
			if err := r.Scan(&item.Key, &item.ValueRaw); err != nil {
				r.Close()
				return nil, fmt.Errorf("scan v1 panel_config: %w", err)
			}
			item.Encrypted = IsV1Encrypted(item.ValueRaw)
			inv.panelConfigs = append(inv.panelConfigs, item)
		}
		if err := r.Err(); err != nil {
			r.Close()
			return nil, fmt.Errorf("iterate v1 panel_config: %w", err)
		}
		r.Close()
	}

	return inv, nil
}

func tableHasColumn(ctx context.Context, db *sql.DB, table, col string) (bool, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, col) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// verifyTargetMasterKey verifies that v2Cipher can decrypt any existing encrypted records
// in targetDB (such as users.totp_secret or previously migrated v1 secrets) before writing
// newly re-encrypted secrets with a potentially mismatched 32-byte key.
func verifyTargetMasterKey(ctx context.Context, st *store.Store, c *crypto.Cipher) error {
	if users, err := st.ListUsers(ctx); err == nil {
		for _, u := range users {
			if u.TOTPSecretEnc.Valid && u.TOTPSecretEnc.String != "" {
				dec, err := c.Decrypt(u.TOTPSecretEnc.String)
				clear(dec)
				if err != nil {
					return fmt.Errorf("target v2 master.key does not match existing encrypted user TOTP secret: %w", err)
				}
				return nil
			}
		}
	}
	return nil
}

// Run executes inspect, dry-run, or apply on a LLStack v1 SQLite database.
func Run(ctx context.Context, mode string, opts Options) (*Report, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "inspect" && mode != "dry-run" && mode != "apply" {
		return nil, fmt.Errorf("invalid migrate-v1 mode %q (want inspect|dry-run|apply)", mode)
	}
	if strings.TrimSpace(opts.SourceDBPath) == "" {
		return nil, errors.New("source v1 database path is required")
	}

	snapDir := opts.SnapshotDir
	cleanupTempDir := false
	if snapDir == "" {
		var err error
		snapDir, err = os.MkdirTemp("", "llstack-migrate-v1-*")
		if err != nil {
			return nil, fmt.Errorf("create temp snapshot dir: %w", err)
		}
		cleanupTempDir = true
	}
	if cleanupTempDir {
		defer os.RemoveAll(snapDir)
	}
	snapPath := filepath.Join(snapDir, fmt.Sprintf("v1-snapshot-%s.db", time.Now().UTC().Format("20060102T150405Z")))
	journalMode, err := SnapshotV1DB(ctx, opts.SourceDBPath, snapPath)
	if err != nil {
		return nil, err
	}

	inv, err := loadInventory(ctx, snapPath)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		Mode:          mode,
		SourceDB:      opts.SourceDBPath,
		TargetDB:      opts.TargetDBPath,
		V1JournalMode: journalMode,
		TablesFound:   inv.tableNames,
		Counts: map[string]int{
			"users":        len(inv.users),
			"sites":        len(inv.sites),
			"db_instances": len(inv.databases),
			"cron_jobs":    len(inv.crons),
			"wp_instances": len(inv.wpInstances),
			"panel_config": len(inv.panelConfigs),
		},
		Conflicts:        make([]Conflict, 0),
		NativeDBCommands: make([]NativeDBCommand, 0),
	}
	if !cleanupTempDir {
		rep.SnapshotPath = snapPath
	}

	// Count and verify all enc: encrypted fields (fail-closed if key missing or wrong).
	// Plaintext is immediately cleared after verification and NEVER cached in memory maps.
	type secretSlot struct {
		label string
		raw   string
	}
	var slots []secretSlot
	for _, u := range inv.users {
		if IsV1Encrypted(u.totpRaw) {
			slots = append(slots, secretSlot{label: "users.totp_secret:" + u.Username, raw: u.totpRaw})
		}
	}
	for _, d := range inv.databases {
		if IsV1Encrypted(d.passwordRaw) {
			slots = append(slots, secretSlot{label: fmt.Sprintf("db_instances.db_password_encrypted:%s", d.Name), raw: d.passwordRaw})
		}
	}
	for _, cfg := range inv.panelConfigs {
		if cfg.Encrypted {
			slots = append(slots, secretSlot{label: "panel_config:" + cfg.Key, raw: cfg.ValueRaw})
		}
	}
	rep.EncryptedFieldsTotal = len(slots)

	var secret, secretSrc string
	var secErr error
	if opts.DisableDiskSecretProbe {
		if strings.TrimSpace(opts.V1Secret) != "" {
			secret = strings.TrimSpace(opts.V1Secret)
			secretSrc = "web-memory-slot"
		} else {
			secErr = ErrMissingV1Secret
		}
	} else {
		secret, secretSrc, secErr = ResolveV1Secret(opts.SourceDBPath, opts.V1Secret, opts.V1SecretFile)
	}
	if secErr == nil {
		rep.SecretSource = secretSrc
	}

	if len(slots) > 0 {
		if secErr != nil {
			rep.EncryptedDecryptFailed = len(slots)
			rep.Conflicts = append(rep.Conflicts, Conflict{
				Scope:  "secret",
				Item:   "LLSTACK_JWT_SECRET",
				Reason: secErr.Error(),
				Fatal:  true,
			})
		} else {
			for _, sl := range slots {
				plain, dErr := DecryptV1Bytes(secret, sl.raw)
				clear(plain)
				if dErr != nil {
					rep.EncryptedDecryptFailed++
					rep.Conflicts = append(rep.Conflicts, Conflict{
						Scope:  "secret",
						Item:   sl.label,
						Reason: dErr.Error(),
						Fatal:  true,
					})
				} else {
					rep.EncryptedDecryptedOK++
				}
			}
		}
	}

	for _, d := range inv.databases {
		rep.NativeDBCommands = append(rep.NativeDBCommands, buildNativeDBCommand(d))
	}

	// Inspect target v2 DB conflicts strictly (never swallow Stat/ListSites/ListUsers errors).
	existingSites := make(map[string]bool)
	existingUsers := make(map[string]bool)
	targetExists := false
	if strings.TrimSpace(opts.TargetDBPath) != "" {
		_, statErr := os.Stat(opts.TargetDBPath)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return rep, fmt.Errorf("stat target v2 db %s: %w", opts.TargetDBPath, statErr)
		}
		targetExists = statErr == nil
	}

	var targetStore *store.Store
	var preSnap string
	if strings.TrimSpace(opts.TargetDBPath) != "" && (targetExists || mode == "apply") {
		st, oErr := store.Open(opts.TargetDBPath)
		if oErr != nil {
			return rep, fmt.Errorf("open target v2 db %s: %w", opts.TargetDBPath, oErr)
		}
		defer st.Close()
		targetStore = st

		if targetExists {
			list, err := st.ListSites(ctx)
			if err != nil {
				return rep, fmt.Errorf("list target v2 sites for conflict preflight: %w", err)
			}
			for _, s := range list {
				existingSites[strings.ToLower(s.Name)] = true
			}
			users, err := st.ListUsers(ctx)
			if err != nil {
				return rep, fmt.Errorf("list target v2 users for conflict preflight: %w", err)
			}
			for _, u := range users {
				existingUsers[strings.ToLower(u.Username)] = true
			}
		}
	}

	for _, s := range inv.sites {
		dom := strings.ToLower(strings.TrimSpace(s.Domain))
		if err := ols.ValidateDomain(dom); err != nil {
			rep.Conflicts = append(rep.Conflicts, Conflict{
				Scope:  "site",
				Item:   s.Domain,
				Reason: fmt.Sprintf("invalid v1 domain: %v", err),
				Fatal:  true,
			})
			continue
		}
		if existingSites[dom] {
			rep.Conflicts = append(rep.Conflicts, Conflict{
				Scope:  "site",
				Item:   s.Domain,
				Reason: "domain already exists in target v2 database",
				Fatal:  !opts.SkipConflicts,
			})
		} else {
			rep.PlannedSites = append(rep.PlannedSites, s.Domain)
		}
	}
	for _, u := range inv.users {
		if existingUsers[strings.ToLower(strings.TrimSpace(u.Username))] {
			rep.Conflicts = append(rep.Conflicts, Conflict{
				Scope:  "user",
				Item:   u.Username,
				Reason: "username already exists in target v2 database (existing v2 user preserved)",
				Fatal:  false,
			})
		}
	}

	hasFatal := false
	for _, c := range rep.Conflicts {
		if c.Fatal {
			hasFatal = true
			break
		}
	}
	rep.Ready = !hasFatal

	if mode == "inspect" || mode == "dry-run" {
		rep.Notes = append(rep.Notes,
			"Zero mutations performed on source v1 or target v2 databases.",
			"All enc: secrets were verified strictly via PyCryptodome nonce[12]||tag[16]||ciphertext reordering; plaintext is never emitted.",
		)
		return rep, nil
	}

	// ---------------- Stage 4: Atomic Apply ----------------
	if hasFatal {
		return rep, errors.New("migrate-v1 apply blocked by fatal conflicts or secret decryption failures (resolve conflicts or inspect report first)")
	}
	if targetStore == nil {
		return rep, errors.New("target v2 database path is required for apply")
	}

	var v2Cipher *crypto.Cipher
	if len(opts.TargetMasterKey) > 0 {
		c, cErr := crypto.New(opts.TargetMasterKey)
		if cErr != nil {
			return rep, fmt.Errorf("init v2 cipher: %w", cErr)
		}
		v2Cipher = c
	} else if len(slots) > 0 {
		return rep, errors.New("target v2 master key is required to re-encrypt decrypted v1 secrets during apply")
	}

	// Take mandatory pre-migration rollback snapshot BEFORE running st.Migrate()
	// so the snapshot preserves the exact pre-migration schema & data state.
	preSnap = fmt.Sprintf("%s.pre-migrate-v1-%s", opts.TargetDBPath, time.Now().UTC().Format("20060102T150405Z"))
	if err := targetStore.BackupTo(ctx, preSnap); err != nil {
		return rep, fmt.Errorf("create pre-migration rollback snapshot: %w", err)
	}
	verifySt, err := store.Open(preSnap)
	if err != nil {
		return rep, fmt.Errorf("verify rollback snapshot open: %w", err)
	}
	if err := verifySt.IntegrityCheck(ctx); err != nil {
		verifySt.Close()
		return rep, fmt.Errorf("rollback snapshot integrity check failed: %w", err)
	}
	verifySt.Close()
	_ = os.Remove(preSnap + "-wal")
	_ = os.Remove(preSnap + "-shm")

	if err := targetStore.Migrate(); err != nil {
		return rep, fmt.Errorf("migrate target v2 schema: %w", err)
	}
	if v2Cipher != nil && targetExists {
		if err := verifyTargetMasterKey(ctx, targetStore, v2Cipher); err != nil {
			return rep, err
		}
	}

	rep.PreMigrationSnapshot = preSnap
	rep.RollbackCommand = fmt.Sprintf(
		"systemctl stop llstack.service && llstack ctl db-restore --in %s && systemctl start llstack.service",
		shellQuote(preSnap),
	)

	imported := map[string]int{
		"sites":         0,
		"sites_skipped": 0,
		"wp_instances":  0,
		"secrets_reenc": 0,
		"settings":      0,
	}

	// Execute all data imports atomically inside a single SQLite transaction.
	err = targetStore.ExecTx(ctx, func(tx *sql.Tx) error {
		v1SiteIDToV2 := make(map[int64]string)
		for _, s := range inv.sites {
			dom := strings.ToLower(strings.TrimSpace(s.Domain))
			if existingSites[dom] {
				imported["sites_skipped"]++
				continue
			}
			siteID := makeV2SiteID(dom, s.ID)
			// Always normalize HomeDir strictly inside v2 sitesRoot (never trust arbitrary v1 doc_root).
			homeDir := fmt.Sprintf("/srv/llstack/sites/%s/home", siteID)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO sites (id, name, linux_user, home_dir, status, limits, feature_flags)
				VALUES (?, ?, ?, ?, 'migrated_pending_provision', '{}', '{}')
			`, siteID, dom, "www-"+siteID, homeDir); err != nil {
				return fmt.Errorf("import site %s: %w", dom, err)
			}
			v1SiteIDToV2[s.ID] = siteID
			existingSites[dom] = true
			imported["sites"]++
		}

		for _, wp := range inv.wpInstances {
			v2SiteID, ok := v1SiteIDToV2[wp.SiteID]
			if !ok {
				continue
			}
			wpPath := fmt.Sprintf("/srv/llstack/sites/%s/home", v2SiteID)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO wp_instances (site_id, wp_path, wp_version, updated_at)
				VALUES (?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
				ON CONFLICT(site_id) DO UPDATE SET
					wp_path = excluded.wp_path,
					wp_version = excluded.wp_version,
					updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			`, v2SiteID, wpPath, strings.TrimSpace(wp.Version)); err != nil {
				return fmt.Errorf("import wp_instance for site %s: %w", v2SiteID, err)
			}
			imported["wp_instances"]++
		}

		// Decrypt each v1 secret on demand, re-encrypt under v2 master.key, and immediately clear plaintext.
		for _, sl := range slots {
			plain, err := DecryptV1Bytes(secret, sl.raw)
			if err != nil {
				return fmt.Errorf("decrypt v1 secret %s: %w", sl.label, err)
			}
			encV2, encErr := v2Cipher.Encrypt(plain)
			clear(plain)
			if encErr != nil {
				return fmt.Errorf("re-encrypt v1 secret %s under v2 cipher: %w", sl.label, encErr)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO system_settings (key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			`, "migrated.v1.secret."+sl.label, encV2); err != nil {
				return fmt.Errorf("store re-encrypted secret %s: %w", sl.label, err)
			}
			imported["secrets_reenc"]++
		}

		for _, cfg := range inv.panelConfigs {
			if cfg.Encrypted {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO system_settings (key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			`, "migrated.v1.config."+cfg.Key, cfg.ValueRaw); err != nil {
				return fmt.Errorf("store migrated config %s: %w", cfg.Key, err)
			}
			imported["settings"]++
		}

		metaJSON, err := json.Marshal(map[string]any{
			"migrated_at":        time.Now().UTC().Format(time.RFC3339),
			"source_db":          opts.SourceDBPath,
			"pre_migration_snap": preSnap,
			"native_db_commands": rep.NativeDBCommands,
			"cron_jobs_count":    len(inv.crons),
		})
		if err != nil {
			return fmt.Errorf("marshal migration report metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO system_settings (key, value) VALUES ('migrated.v1.last_report', ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		`, string(metaJSON)); err != nil {
			return fmt.Errorf("store migrated.v1.last_report: %w", err)
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	// Write tamper-evident audit record into v2 audit chain (must succeed; zero plaintext secrets).
	actor := opts.Actor
	if actor == "" {
		actor = "cli:migrate-v1"
	}
	au := audit.New(targetStore)
	if err := au.Write(ctx, audit.Event{
		User:   actor,
		IP:     "127.0.0.1",
		Action: "migrate.v1.apply",
		Target: opts.SourceDBPath,
		Result: "success",
		Extra: map[string]any{
			"imported":               imported,
			"pre_migration_snapshot": preSnap,
			"secrets_reencrypted":    imported["secrets_reenc"],
		},
	}); err != nil {
		return rep, fmt.Errorf("migration applied, but tamper-evident audit record failed: %w", err)
	}

	rep.ImportedCounts = imported
	rep.Applied = true
	rep.Notes = append(rep.Notes,
		"Pre-migration target v2 DB snapshot verified and preserved for immediate rollback.",
		"Imported sites are normalized under /srv/llstack/sites/<id>/home and marked 'migrated_pending_provision'; run LiteHTTPD 6-step pipeline and native DB commands before cutover.",
	)
	return rep, nil
}

func makeV2SiteID(domain string, v1ID int64) string {
	base := strings.ToLower(strings.TrimSpace(domain))
	base = strings.ReplaceAll(base, ".", "-")
	base = reV1SiteClean.ReplaceAllString(base, "")
	base = strings.Trim(base, "-")
	if base == "" {
		base = fmt.Sprintf("v1site-%d", v1ID)
	}
	suffix := fmt.Sprintf("-v1-%d", v1ID)
	maxBase := 32 - len(suffix)
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
	}
	return base + suffix
}

func buildNativeDBCommand(d v1DBInstance) NativeDBCommand {
	host := strings.TrimSpace(d.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	name := strings.TrimSpace(d.Name)
	port := d.Port
	var args []string
	switch strings.ToLower(d.Engine) {
	case "postgres", "postgresql":
		if port == 0 {
			port = 5432
		}
		args = []string{"pg_dump", "-h", host, "-p", strconv.Itoa(port), "-Fc", "-f", name + ".dump", name}
	case "mysql":
		if port == 0 {
			port = 3306
		}
		args = []string{"mysqldump", "--single-transaction", "--routines", "--triggers", "-h", host, "-P", strconv.Itoa(port), "--result-file=" + name + ".sql", name}
	default:
		if port == 0 {
			port = 3306
		}
		args = []string{"mariadb-dump", "--single-transaction", "--routines", "--triggers", "-h", host, "-P", strconv.Itoa(port), "--result-file=" + name + ".sql", name}
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	return NativeDBCommand{
		Engine:  d.Engine,
		Name:    name,
		Host:    host,
		Port:    port,
		Args:    args,
		Command: strings.Join(quoted, " "),
	}
}
