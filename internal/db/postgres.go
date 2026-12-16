package db

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/web-casa/llstack-panel/internal/config"
)

const pgMaxIdentLen = 63

// PostgresEngine implements Engine for PostgreSQL 16-19 using pure-Go pgx/v5/stdlib.
// Security invariants:
//   - All identifiers are strictly validated against validIdent (^[a-z0-9_]{1,63}$) and double-quoted.
//   - Passwords are pre-hashed locally using PostgreSQL's native SCRAM-SHA-256 verifier format
//     so plaintext passwords NEVER appear in SQL statements or PostgreSQL server logs.
//   - Created databases revoke PUBLIC CONNECT/TEMPORARY privileges for tenant isolation.
type PostgresEngine struct {
	db sqlExec
}

// NewPostgresEngine wraps an open *sql.DB (or test recorder) as a PostgreSQL Engine.
func NewPostgresEngine(db sqlExec) *PostgresEngine {
	return &PostgresEngine{db: db}
}

func quotePGIdent(s string) string { return `"` + s + `"` }

func (e *PostgresEngine) mustIdent(name string) error {
	if !validIdent.MatchString(name) || len(name) > pgMaxIdentLen {
		return fmt.Errorf("invalid PostgreSQL identifier: %q (max %d chars)", name, pgMaxIdentLen)
	}
	return nil
}

// scramSHA256Verifier computes a PostgreSQL-native SCRAM-SHA-256 password verifier:
// SCRAM-SHA-256$4096:<base64(salt)>$<base64(StoredKey)>:<base64(ServerKey)>
func scramSHA256Verifier(password string) (string, error) {
	if strings.ContainsRune(password, '\x00') {
		return "", fmt.Errorf("password must not contain NUL bytes")
	}
	const iterations = 4096
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("scram salt: %w", err)
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", fmt.Errorf("scram pbkdf2: %w", err)
	}
	clientMAC := hmac.New(sha256.New, salted)
	clientMAC.Write([]byte("Client Key"))
	clientKey := clientMAC.Sum(nil)

	storedKey := sha256.Sum256(clientKey)

	serverMAC := hmac.New(sha256.New, salted)
	serverMAC.Write([]byte("Server Key"))
	serverKey := serverMAC.Sum(nil)

	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s",
		iterations,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(storedKey[:]),
		base64.StdEncoding.EncodeToString(serverKey),
	), nil
}

func (e *PostgresEngine) CreateDatabase(ctx context.Context, name string) error {
	if err := e.mustIdent(name); err != nil {
		return err
	}
	if _, err := e.db.ExecContext(ctx,
		fmt.Sprintf("CREATE DATABASE %s ENCODING 'UTF8'", quotePGIdent(name))); err != nil {
		return err
	}
	// Defense-in-depth: revoke PUBLIC connect/temp so other tenant roles cannot connect to this database.
	_, _ = e.db.ExecContext(ctx,
		fmt.Sprintf("REVOKE CONNECT, TEMPORARY ON DATABASE %s FROM PUBLIC", quotePGIdent(name)))
	return nil
}

func (e *PostgresEngine) DropDatabase(ctx context.Context, name string) error {
	if err := e.mustIdent(name); err != nil {
		return err
	}
	// Terminate active sessions on the target database before dropping (best-effort).
	_, _ = e.db.ExecContext(ctx,
		`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
		name)
	_, err := e.db.ExecContext(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s", quotePGIdent(name)))
	return err
}

func (e *PostgresEngine) CreateUser(ctx context.Context, username, _ string, password string) error {
	if err := e.mustIdent(username); err != nil {
		return err
	}
	verifier, err := scramSHA256Verifier(password)
	if err != nil {
		return err
	}
	// Verifier contains only [A-Za-z0-9+/=$:-] — never plaintext password, never SQL metacharacters.
	_, err = e.db.ExecContext(ctx,
		fmt.Sprintf("CREATE ROLE %s LOGIN CONNECTION LIMIT 20 PASSWORD '%s'", quotePGIdent(username), verifier))
	return err
}

func (e *PostgresEngine) DropUser(ctx context.Context, username, _ string) error {
	if err := e.mustIdent(username); err != nil {
		return err
	}
	// Reassign any databases owned by this role back to the management user and drop owned
	// privileges in the current database so DROP ROLE succeeds cleanly after GrantAll.
	reassign := fmt.Sprintf(
		`DO $$ DECLARE r record; BEGIN FOR r IN SELECT datname FROM pg_database WHERE datdba = (SELECT oid FROM pg_roles WHERE rolname = '%s') LOOP EXECUTE format('ALTER DATABASE %%I OWNER TO %%I', r.datname, current_user); END LOOP; END $$;`,
		username,
	)
	_, _ = e.db.ExecContext(ctx, reassign)
	_, _ = e.db.ExecContext(ctx, fmt.Sprintf("DROP OWNED BY %s", quotePGIdent(username)))
	_, err := e.db.ExecContext(ctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", quotePGIdent(username)))
	return err
}

func (e *PostgresEngine) SetUserPassword(ctx context.Context, username, _ string, password string) error {
	if err := e.mustIdent(username); err != nil {
		return err
	}
	verifier, err := scramSHA256Verifier(password)
	if err != nil {
		return err
	}
	_, err = e.db.ExecContext(ctx,
		fmt.Sprintf("ALTER ROLE %s WITH PASSWORD '%s'", quotePGIdent(username), verifier))
	return err
}

func (e *PostgresEngine) GrantAll(ctx context.Context, username, _, database string) error {
	if err := e.mustIdent(username); err != nil {
		return err
	}
	if err := e.mustIdent(database); err != nil {
		return err
	}
	// Transfer ownership so the site user also has full CREATE/USAGE rights on PG 15+ public schema.
	if _, err := e.db.ExecContext(ctx,
		fmt.Sprintf("ALTER DATABASE %s OWNER TO %s", quotePGIdent(database), quotePGIdent(username))); err != nil {
		return err
	}
	_, err := e.db.ExecContext(ctx,
		fmt.Sprintf("GRANT ALL PRIVILEGES ON DATABASE %s TO %s", quotePGIdent(database), quotePGIdent(username)))
	return err
}

func (e *PostgresEngine) Ping(ctx context.Context) error { return e.db.PingContext(ctx) }

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// BuildPostgresDSN constructs a pgx-compatible DSN targeting a specific database (default "postgres").
// When cfg.DSN is configured as a postgres:// URL, host/port/TLS parameters are preserved even when
// overriding user/password/dbname for tenant-scoped read-only SQL queries.
// Remote TCP connections default to sslmode=require; Unix sockets and loopback use sslmode=disable.
func BuildPostgresDSN(cfg config.Postgres, user, password, dbname string) string {
	if dbname == "" {
		dbname = "postgres"
	}
	if cfg.DSN != "" {
		if u, err := url.Parse(cfg.DSN); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			if user != "" {
				if password != "" {
					u.User = url.UserPassword(user, password)
				} else {
					u.User = url.User(user)
				}
			}
			if dbname != "" {
				u.Path = "/" + dbname
			}
			return u.String()
		}
		if user == "" && password == "" {
			return cfg.DSN
		}
	}
	host := cfg.Host
	if host == "" {
		host = "/run/postgresql"
	}
	port := cfg.Port
	if port <= 0 {
		port = 5432
	}
	if user == "" {
		user = cfg.User
		if user == "" {
			user = "postgres"
		}
	}
	if password == "" {
		password = cfg.Password
	}
	if strings.HasPrefix(host, "/") {
		// Unix socket directory format for pgx/stdlib.
		q := url.Values{}
		q.Set("host", host)
		q.Set("port", strconv.Itoa(port))
		q.Set("sslmode", "disable")
		u := &url.URL{
			Scheme:   "postgres",
			Path:     "/" + dbname,
			RawQuery: q.Encode(),
		}
		if password != "" {
			u.User = url.UserPassword(user, password)
		} else {
			u.User = url.User(user)
		}
		return u.String()
	}
	sslMode := "require"
	if isLoopbackHost(host) {
		sslMode = "disable"
	}
	u := &url.URL{
		Scheme:   "postgres",
		Host:     fmt.Sprintf("%s:%d", host, port),
		Path:     "/" + dbname,
		RawQuery: "sslmode=" + sslMode,
	}
	if password != "" {
		u.User = url.UserPassword(user, password)
	} else {
		u.User = url.User(user)
	}
	return u.String()
}

// OpenPostgresDB opens a lazy *sql.DB pool to PostgreSQL using pure-Go pgx/v5/stdlib.
func OpenPostgresDB(cfg config.Postgres) (*sql.DB, error) {
	dsn := BuildPostgresDSN(cfg, "", "", "postgres")
	return sql.Open("pgx", dsn)
}
