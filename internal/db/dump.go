package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
)

// MariaDBDumpEngine implements backup.DumpEngine using the mysqldump CLI.
// Credentials are passed via a temporary 0600 --defaults-extra-file rather than
// argv (-p...) so passwords are never exposed via /proc/<pid>/cmdline.
type MariaDBDumpEngine struct {
	user     string
	password string
	socket   string
}

// NewMariaDBDumpEngine creates a new MariaDBDumpEngine.
func NewMariaDBDumpEngine(user, password, socket string) *MariaDBDumpEngine {
	return &MariaDBDumpEngine{
		user:     user,
		password: password,
		socket:   socket,
	}
}

func quoteMyCnfValue(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", "", "\r", "")
	return `"` + r.Replace(v) + `"`
}

func writeTempDefaultsFile(user, password, socket string) (string, error) {
	f, err := os.CreateTemp("", ".llstack-my-*.cnf")
	if err != nil {
		return "", fmt.Errorf("mysqldump defaults file: %w", err)
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		_ = os.Remove(name)
		return "", fmt.Errorf("mysqldump defaults chmod: %w", err)
	}
	var sb strings.Builder
	sb.WriteString("[client]\n")
	if user != "" {
		fmt.Fprintf(&sb, "user=%s\n", quoteMyCnfValue(user))
	}
	if password != "" {
		fmt.Fprintf(&sb, "password=%s\n", quoteMyCnfValue(password))
	}
	if socket != "" {
		fmt.Fprintf(&sb, "socket=%s\n", quoteMyCnfValue(socket))
	}
	if _, err := f.WriteString(sb.String()); err != nil {
		f.Close()
		_ = os.Remove(name)
		return "", fmt.Errorf("mysqldump defaults write: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("mysqldump defaults close: %w", err)
	}
	return name, nil
}

func resolveMySQLBin(preferred []string, fallback string) string {
	for _, p := range preferred {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(fallback); err == nil {
		return p
	}
	return fallback
}

// DumpDatabase streams a mysqldump of the specified dbName to the given io.Writer.
// Uses --defaults-file (first arg) so mysqldump reads ONLY our private 0600 file and never probes /etc/my.cnf.
func (e *MariaDBDumpEngine) DumpDatabase(ctx context.Context, dbName string, w io.Writer) error {
	if !validIdent.MatchString(dbName) {
		return fmt.Errorf("invalid database identifier: %q", dbName)
	}
	defaultsFile, err := writeTempDefaultsFile(e.user, e.password, e.socket)
	if err != nil {
		return err
	}
	defer os.Remove(defaultsFile)

	bin := resolveMySQLBin([]string{"/usr/bin/mysqldump", "/usr/bin/mariadb-dump"}, "mysqldump")
	args := []string{
		"--defaults-file=" + defaultsFile,
		"--single-transaction",
		"--",
		dbName,
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("mysqldump failed: %w: %s", err, msg)
		}
		return fmt.Errorf("mysqldump failed: %w", err)
	}
	return nil
}

// RestoreDatabase replays a SQL dump stream into dbName using an ephemeral database-scoped
// MariaDB principal (strictly restricted to dbName.* with no FILE/SUPER/global privileges)
// and non-interactive hardened client flags (--batch --local-infile=0 --binary-mode).
func (e *MariaDBDumpEngine) RestoreDatabase(ctx context.Context, dbName string, r io.Reader) error {
	if !validIdent.MatchString(dbName) {
		return fmt.Errorf("invalid database identifier: %q", dbName)
	}

	ephemUser, ephemPass, cleanupUser, err := e.createScopedRestorePrincipal(ctx, dbName)
	if err != nil {
		return fmt.Errorf("prepare scoped restore principal: %w", err)
	}
	defer cleanupUser()

	defaultsFile, err := writeTempDefaultsFile(ephemUser, ephemPass, e.socket)
	if err != nil {
		return err
	}
	defer os.Remove(defaultsFile)

	bin := resolveMySQLBin([]string{"/usr/bin/mysql", "/usr/bin/mariadb"}, "mysql")
	args := []string{
		"--defaults-file=" + defaultsFile,
		"--batch",
		"--local-infile=0",
		"--binary-mode",
		"--",
		dbName,
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = r
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("mysql restore failed: %w: %s", err, msg)
		}
		return fmt.Errorf("mysql restore failed: %w", err)
	}
	return nil
}

func (e *MariaDBDumpEngine) createScopedRestorePrincipal(ctx context.Context, dbName string) (user, pass string, cleanup func(), err error) {
	var uRnd [6]byte
	var pRnd [16]byte
	if _, err := rand.Read(uRnd[:]); err != nil {
		return "", "", nil, fmt.Errorf("entropy: %w", err)
	}
	if _, err := rand.Read(pRnd[:]); err != nil {
		return "", "", nil, fmt.Errorf("entropy: %w", err)
	}
	user = "llstack_r_" + hex.EncodeToString(uRnd[:])
	pass = hex.EncodeToString(pRnd[:])

	cfg := mysql.NewConfig()
	cfg.User = e.user
	cfg.Passwd = e.password
	cfg.Net = "unix"
	cfg.Addr = e.socket
	cfg.InterpolateParams = true

	adminDB, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return "", "", nil, err
	}
	adminDB.SetMaxOpenConns(1)
	adminDB.SetMaxIdleConns(1)

	dropSQL := fmt.Sprintf("DROP USER IF EXISTS %s@%s", quoteIdent(user), quoteIdent("localhost"))
	cleanup = func() {
		dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = adminDB.ExecContext(dropCtx, dropSQL)
		_ = adminDB.Close()
	}

	setupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	createSQL := fmt.Sprintf("CREATE USER %s@%s IDENTIFIED BY ?", quoteIdent(user), quoteIdent("localhost"))
	if _, err := adminDB.ExecContext(setupCtx, createSQL, pass); err != nil {
		_ = adminDB.Close()
		return "", "", nil, fmt.Errorf("create restore principal: %w", err)
	}
	// Grant strictly database-scoped privileges on dbName.* (no FILE, SUPER, GRANT OPTION, or cross-DB access).
	grantSQL := fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s@%s", quoteIdent(dbName), quoteIdent(user), quoteIdent("localhost"))
	if _, err := adminDB.ExecContext(setupCtx, grantSQL); err != nil {
		cleanup()
		return "", "", nil, fmt.Errorf("grant scoped restore privileges: %w", err)
	}
	return user, pass, cleanup, nil
}
