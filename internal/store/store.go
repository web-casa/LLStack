// Package store manages the SQLite metadata layer for LLStack Panel.
//
// Single-writer discipline: only the LLStack backend writes to SQLite.
// Uses pure-Go modernc.org/sqlite (CGO_ENABLED=0) with WAL mode, synchronous=NORMAL,
// foreign keys verified on open, busy_timeout, integrity checks, and VACUUM INTO backups.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite" // pure-Go driver; CGO is forbidden
)

var ErrNotFound = errors.New("record not found")

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store, panelin SQLite erişim katmanı.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens the SQLite database with WAL, synchronous=NORMAL, busy_timeout,
// and foreign_keys=1, verifying foreign key enforcement immediately on open.
// Connection pool is capped at 1 to uphold the single-writer invariant.
func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if dir := filepath.Dir(path); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("db dizini oluşturulamadı %s: %w", dir, err)
			}
		}
	}
	dsn := fmt.Sprintf("file:%s?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("db açılamadı: %w", err)
	}
	db.SetMaxOpenConns(1)

	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		db.Close()
		return nil, fmt.Errorf("pragma foreign_keys check failed: %w", err)
	}
	if fk != 1 {
		db.Close()
		return nil, fmt.Errorf("SQLite foreign_keys pragma is not enabled (got %d)", fk)
	}

	return &Store{db: db, path: path}, nil
}

// IntegrityCheck runs PRAGMA integrity_check and PRAGMA foreign_key_check.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("integrity_check: %w", err)
	}
	defer rows.Close()

	var issues []string
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return fmt.Errorf("integrity_check scan: %w", err)
		}
		if msg != "ok" {
			issues = append(issues, msg)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("integrity_check rows: %w", err)
	}
	if len(issues) > 0 {
		return fmt.Errorf("integrity_check failed: %s", strings.Join(issues, "; "))
	}

	fkRows, err := s.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	defer fkRows.Close()

	var fkIssues []string
	for fkRows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := fkRows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return fmt.Errorf("foreign_key_check scan: %w", err)
		}
		fkIssues = append(fkIssues, fmt.Sprintf("%s(rowid=%v)->%s#%d", table, rowid.Int64, parent, fkid))
	}
	if err := fkRows.Err(); err != nil {
		return fmt.Errorf("foreign_key_check rows: %w", err)
	}
	if len(fkIssues) > 0 {
		return fmt.Errorf("foreign_key_check violations: %s", strings.Join(fkIssues, "; "))
	}
	return nil
}

// BackupTo creates a transactionally consistent, WAL-safe snapshot at dstPath
// using SQLite VACUUM INTO with atomic temp-file rename and 0600 permissions.
func (s *Store) BackupTo(ctx context.Context, dstPath string) error {
	cleanDst := filepath.Clean(dstPath)
	if cleanDst == "" || cleanDst == "." || cleanDst == "/" {
		return errors.New("backup destination path is invalid")
	}
	if s.path != "" && s.path != ":memory:" {
		srcAbs, err1 := filepath.Abs(s.path)
		dstAbs, err2 := filepath.Abs(cleanDst)
		if err1 == nil && err2 == nil && srcAbs == dstAbs {
			return errors.New("backup destination cannot overwrite the active source database")
		}
	}
	dir := filepath.Dir(cleanDst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("backup dir create: %w", err)
	}

	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("backup temp token: %w", err)
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.vacuum-%s.tmp", filepath.Base(cleanDst), hex.EncodeToString(randBuf[:])))
	_ = os.Remove(tmpPath)

	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("vacuum into: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup chmod: %w", err)
	}
	if err := os.Rename(tmpPath, cleanDst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup rename: %w", err)
	}
	return nil
}

// Close, veritabanını kapatır.
func (s *Store) Close() error { return s.db.Close() }

// Ping, bağlantıyı doğrular.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Migrate, gömülü migration'ları sürüm sırasıyla uygular.
// Her migration tek transaction içinde çalışır; tekrar çalıştırma güvenlidir.
func (s *Store) Migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
	)`); err != nil {
		return fmt.Errorf("schema_migrations: %w", err)
	}

	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("migration dizini okunamadı: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		var version int
		if _, err := fmt.Sscanf(name, "%d_", &version); err != nil {
			return fmt.Errorf("migration adı geçersiz: %s", name)
		}
		var applied int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
			return fmt.Errorf("migration durumu %s: %w", name, err)
		}
		if applied > 0 {
			continue
		}
		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("migration okunamadı %s: %w", name, err)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("migration tx %s: %w", name, err)
		}
		if _, err := tx.Exec(string(sqlBytes)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, version, name); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration kaydı %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration commit %s: %w", name, err)
		}
	}
	return nil
}
