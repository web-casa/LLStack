package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	mysqldrv "github.com/go-sql-driver/mysql"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

// QueryRunnerFunc executes a validated read-only SQL statement scoped to one tenant database
// using a tenant-owned database user credential.
type QueryRunnerFunc func(ctx context.Context, engine, dbName, user, password, query string) (*QueryResult, error)

// Service manages site databases, database users, read-only SQL execution, and Adminer gates.
// All names are prefixed with siteID (site001_wp) so collisions are impossible and ownership
// is strictly enforced via store records.
type Service struct {
	store       *store.Store
	engine      Engine
	engines     map[string]Engine
	cipher      *crypto.Cipher
	audit       *audit.Service
	mariaCfg    config.MariaDB
	pgCfg       config.Postgres
	queryRunner QueryRunnerFunc

	queryMu     sync.Mutex
	globalSem   chan struct{}
	siteSem     map[string]chan struct{}
}

const (
	maxGlobalReadOnlyQueries  = 8
	maxPerSiteReadOnlyQueries = 2
)

// NewService constructs a Service with a primary (MariaDB/MySQL-family) engine.
func NewService(st *store.Store, eng Engine, cipher *crypto.Cipher, au *audit.Service) *Service {
	engines := map[string]Engine{}
	if eng != nil {
		engines[EngineMariaDB] = eng
	}
	s := &Service{
		store:     st,
		engine:    eng,
		engines:   engines,
		cipher:    cipher,
		audit:     au,
		globalSem: make(chan struct{}, maxGlobalReadOnlyQueries),
		siteSem:   map[string]chan struct{}{},
	}
	s.queryRunner = s.defaultQueryRunner
	return s
}

func (s *Service) acquireQuerySlot(siteID string) (func(), error) {
	select {
	case s.globalSem <- struct{}{}:
	default:
		return nil, errors.New("server read-only SQL concurrency limit reached; retry shortly")
	}
	s.queryMu.Lock()
	ch, ok := s.siteSem[siteID]
	if !ok {
		ch = make(chan struct{}, maxPerSiteReadOnlyQueries)
		s.siteSem[siteID] = ch
	}
	s.queryMu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
		<-s.globalSem
		return nil, errors.New("too many concurrent read-only SQL queries for this site; retry shortly")
	}
	return func() {
		<-ch
		<-s.globalSem
	}, nil
}

// SetEngine registers an engine implementation for a specific engine ID (mariadb|mysql|percona|postgresql).
func (s *Service) SetEngine(engineID string, eng Engine) {
	if s.engines == nil {
		s.engines = map[string]Engine{}
	}
	norm, err := NormalizeEngine(engineID)
	if err != nil {
		return
	}
	if eng == nil {
		delete(s.engines, norm)
		return
	}
	s.engines[norm] = eng
	if norm == EngineMariaDB {
		s.engine = eng
	}
}

// SetConnectionConfigs configures socket/host details used when opening tenant-scoped
// read-only SQL console connections.
func (s *Service) SetConnectionConfigs(mariaCfg config.MariaDB, pgCfg config.Postgres) {
	s.mariaCfg = mariaCfg
	s.pgCfg = pgCfg
}

// SetQueryRunner overrides the read-only query executor (used in tests).
func (s *Service) SetQueryRunner(fn QueryRunnerFunc) {
	if fn == nil {
		s.queryRunner = s.defaultQueryRunner
		return
	}
	s.queryRunner = fn
}

func (s *Service) engineFor(engineID string) Engine {
	norm, err := NormalizeEngine(engineID)
	if err != nil {
		return nil
	}
	if eng, ok := s.engines[norm]; ok && eng != nil {
		return eng
	}
	// MySQL and Percona share the MariaDB/MySQL protocol engine if no dedicated engine was registered.
	if EngineFamily(norm) == "mysql" {
		if eng, ok := s.engines[EngineMariaDB]; ok && eng != nil {
			return eng
		}
		return s.engine
	}
	return nil
}

func (s *Service) requireEngine(engineID string) (Engine, string, error) {
	norm, err := NormalizeEngine(engineID)
	if err != nil {
		return nil, "", err
	}
	eng := s.engineFor(norm)
	if eng == nil {
		return nil, "", fmt.Errorf("database engine %q is not configured or unavailable on this server", norm)
	}
	return eng, norm, nil
}

// Identifier validation regexes: combined with siteID_ prefix, always stays under
// MariaDB's 64-byte and PostgreSQL's 63-byte identifier limits.
var (
	reDBName   = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)
	reUserName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

const (
	defaultHost   = "localhost"
	minPassLength = 16
	maxPassLength = 128
	gateTTL       = 15 * time.Minute
)

// fullName generates a site-prefixed identifier.
func fullName(siteID, name string) string { return siteID + "_" + name }

func (s *Service) resolveDatabase(ctx context.Context, siteID, name string) (*store.Database, error) {
	d, err := s.store.GetDatabaseByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if d == nil && !strings.HasPrefix(name, siteID+"_") {
		d, err = s.store.GetDatabaseByName(ctx, fullName(siteID, name))
		if err != nil {
			return nil, err
		}
	}
	if d == nil || d.SiteID != siteID {
		return nil, fmt.Errorf("database not found or unauthorized: %s", name)
	}
	return d, nil
}

func (s *Service) resolveDatabaseUser(ctx context.Context, siteID, username string) (*store.DatabaseUser, error) {
	u, err := s.store.GetDatabaseUserByName(ctx, username)
	if err != nil {
		return nil, err
	}
	if u == nil && !strings.HasPrefix(username, siteID+"_") {
		u, err = s.store.GetDatabaseUserByName(ctx, fullName(siteID, username))
		if err != nil {
			return nil, err
		}
	}
	if u == nil || u.SiteID != siteID {
		return nil, fmt.Errorf("database user not found or unauthorized: %s", username)
	}
	return u, nil
}

// --- Databases ---

// CreateDatabase creates a site database on the default (MariaDB) engine.
func (s *Service) CreateDatabase(ctx context.Context, siteID, name string) error {
	return s.CreateDatabaseOn(ctx, siteID, name, EngineMariaDB)
}

// CreateDatabaseOn creates a site database on the specified engine (mariadb|mysql|percona|postgresql).
func (s *Service) CreateDatabaseOn(ctx context.Context, siteID, name, engineID string) error {
	if err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if !reDBName.MatchString(name) {
		return fmt.Errorf("db adı geçersiz: %q (küçük harf/rakam/_, max 48)", name)
	}
	eng, normEngine, err := s.requireEngine(engineID)
	if err != nil {
		return err
	}
	full := fullName(siteID, name)
	maxLen := 64
	if EngineFamily(normEngine) == EnginePostgreSQL {
		maxLen = pgMaxIdentLen
	}
	if len(full) > maxLen {
		return fmt.Errorf("full database name %q exceeds %d-char limit for %s", full, maxLen, normEngine)
	}
	if err := eng.CreateDatabase(ctx, full); err != nil {
		return fmt.Errorf("motor: %w", err)
	}
	charset := "utf8mb4"
	if EngineFamily(normEngine) == EnginePostgreSQL {
		charset = "UTF8"
	}
	if _, err := s.store.InsertDatabase(ctx, store.Database{
		SiteID:  siteID,
		Name:    full,
		Charset: charset,
		Engine:  normEngine,
	}); err != nil {
		return err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.create", Target: siteID, Extra: map[string]any{"database": full, "engine": normEngine}})
	return nil
}

// DropDatabase removes a site-owned database from its owning engine and store.
func (s *Service) DropDatabase(ctx context.Context, siteID, name string) error {
	d, err := s.resolveDatabase(ctx, siteID, name)
	if err != nil {
		return err
	}
	eng, normEngine, err := s.requireEngine(d.Engine)
	if err != nil {
		return err
	}
	if err := eng.DropDatabase(ctx, d.Name); err != nil {
		return fmt.Errorf("motor: %w", err)
	}
	if err := s.store.DeleteDatabase(ctx, d.ID); err != nil {
		return err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.drop", Target: siteID, Extra: map[string]any{"database": d.Name, "engine": normEngine}})
	return nil
}

// ListDatabases returns the site's databases.
func (s *Service) ListDatabases(ctx context.Context, siteID string) ([]store.Database, error) {
	return s.store.ListDatabasesBySite(ctx, siteID)
}

// --- Users ---

// CreateUser creates a database user on the default (MariaDB) engine.
func (s *Service) CreateUser(ctx context.Context, siteID, username, password string) (string, error) {
	return s.CreateUserOn(ctx, siteID, username, password, EngineMariaDB)
}

// CreateUserOn creates a site database user on the specified engine.
// When password is empty a cryptographically random 24-char password is generated;
// it is returned ONCE, stored encrypted-at-rest, and NEVER logged to audit.
func (s *Service) CreateUserOn(ctx context.Context, siteID, username, password, engineID string) (string, error) {
	if err := s.requireSite(ctx, siteID); err != nil {
		return "", err
	}
	if !reUserName.MatchString(username) {
		return "", fmt.Errorf("kullanıcı adı geçersiz: %q (küçük harf/rakam/_, max 32)", username)
	}
	if password == "" {
		password = randPassword(24)
	}
	if len(password) < minPassLength || len(password) > maxPassLength {
		return "", fmt.Errorf("parola %d..%d karakter olmalı", minPassLength, maxPassLength)
	}
	eng, normEngine, err := s.requireEngine(engineID)
	if err != nil {
		return "", err
	}
	full := fullName(siteID, username)
	maxLen := 64
	if EngineFamily(normEngine) == EnginePostgreSQL {
		maxLen = pgMaxIdentLen
	}
	if len(full) > maxLen {
		return "", fmt.Errorf("full username %q exceeds %d-char limit for %s", full, maxLen, normEngine)
	}
	if err := eng.CreateUser(ctx, full, defaultHost, password); err != nil {
		return "", fmt.Errorf("motor: %w", err)
	}
	enc, err := s.cipher.Encrypt([]byte(password))
	if err != nil {
		return "", err
	}
	if _, err := s.store.InsertDatabaseUser(ctx, store.DatabaseUser{
		SiteID:      siteID,
		Username:    full,
		PasswordEnc: enc,
		Host:        defaultHost,
		Engine:      normEngine,
	}); err != nil {
		return "", err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.user.create", Target: siteID, Extra: map[string]any{"username": full, "engine": normEngine}})
	return password, nil
}

// DropUser removes a site-owned database user.
func (s *Service) DropUser(ctx context.Context, siteID, username string) error {
	u, err := s.resolveDatabaseUser(ctx, siteID, username)
	if err != nil {
		return err
	}
	eng, normEngine, err := s.requireEngine(u.Engine)
	if err != nil {
		return err
	}
	if err := eng.DropUser(ctx, u.Username, u.Host); err != nil {
		return fmt.Errorf("motor: %w", err)
	}
	if err := s.store.DeleteDatabaseUser(ctx, u.ID); err != nil {
		return err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.user.drop", Target: siteID, Extra: map[string]any{"username": u.Username, "engine": normEngine}})
	return nil
}

// ResetPassword rotates a site database user's password and returns the new value once.
func (s *Service) ResetPassword(ctx context.Context, siteID, username, newPassword string) (string, error) {
	u, err := s.resolveDatabaseUser(ctx, siteID, username)
	if err != nil {
		return "", err
	}
	if newPassword == "" {
		newPassword = randPassword(24)
	}
	if len(newPassword) < minPassLength || len(newPassword) > maxPassLength {
		return "", fmt.Errorf("parola %d..%d karakter olmalı", minPassLength, maxPassLength)
	}
	eng, normEngine, err := s.requireEngine(u.Engine)
	if err != nil {
		return "", err
	}
	if err := eng.SetUserPassword(ctx, u.Username, u.Host, newPassword); err != nil {
		return "", fmt.Errorf("motor: %w", err)
	}
	enc, err := s.cipher.Encrypt([]byte(newPassword))
	if err != nil {
		return "", err
	}
	if err := s.store.UpdateDatabaseUserPassword(ctx, u.ID, enc); err != nil {
		return "", err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.user.password", Target: siteID, Extra: map[string]any{"username": u.Username, "engine": normEngine}})
	return newPassword, nil
}

// RevealPassword decrypts and returns a stored database user password (audited).
func (s *Service) RevealPassword(ctx context.Context, siteID, username string) (string, error) {
	u, err := s.resolveDatabaseUser(ctx, siteID, username)
	if err != nil {
		return "", err
	}
	plain, err := s.cipher.Decrypt(u.PasswordEnc)
	if err != nil {
		return "", err
	}
	s.audit.Write(ctx, audit.Event{Action: "db.user.reveal", Target: siteID, Extra: map[string]any{"username": u.Username, "engine": u.Engine}})
	return string(plain), nil
}

// ListUsers returns the site's database users (never exposing encrypted passwords).
func (s *Service) ListUsers(ctx context.Context, siteID string) ([]store.DatabaseUser, error) {
	users, err := s.store.ListDatabaseUsersBySite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	for i := range users {
		users[i].PasswordEnc = ""
	}
	return users, nil
}

// Grant grants full privileges on a site database to a site user on the SAME engine family.
func (s *Service) Grant(ctx context.Context, siteID, username, database string) error {
	u, err := s.resolveDatabaseUser(ctx, siteID, username)
	if err != nil {
		return err
	}
	d, err := s.resolveDatabase(ctx, siteID, database)
	if err != nil {
		return err
	}
	if EngineFamily(u.Engine) != EngineFamily(d.Engine) {
		return fmt.Errorf("engine mismatch: user %q (%s) cannot be granted access to database %q (%s)", u.Username, u.Engine, d.Name, d.Engine)
	}
	eng, normEngine, err := s.requireEngine(d.Engine)
	if err != nil {
		return err
	}
	if err := eng.GrantAll(ctx, u.Username, u.Host, d.Name); err != nil {
		return fmt.Errorf("motor: %w", err)
	}
	s.audit.Write(ctx, audit.Event{Action: "db.grant", Target: siteID,
		Extra: map[string]any{"username": u.Username, "database": d.Name, "engine": normEngine}})
	return nil
}

// --- Read-Only SQL Console ---

// ExecuteReadOnlySQL executes a validated single-statement read-only SQL query against
// a site-owned database using a tenant-owned database user credential (never the global
// admin connection, ensuring strict cross-tenant isolation at the DB server level).
func (s *Service) ExecuteReadOnlySQL(ctx context.Context, siteID, dbName, query string) (*QueryResult, error) {
	cleaned, err := ValidateReadOnlySQL(query)
	if err != nil {
		if s.audit != nil {
			s.audit.Write(ctx, audit.Event{
				Action: "db.query.readonly.denied",
				Target: siteID,
				Result: "denied",
				Extra:  map[string]any{"database": dbName, "reason": "validation_rejected"},
			})
		}
		return nil, err
	}
	d, err := s.resolveDatabase(ctx, siteID, dbName)
	if err != nil {
		return nil, err
	}
	if !validIdent.MatchString(d.Name) {
		return nil, fmt.Errorf("invalid database identifier: %q", d.Name)
	}
	release, err := s.acquireQuerySlot(siteID)
	if err != nil {
		return nil, err
	}
	defer release()

	users, err := s.store.ListDatabaseUsersBySite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	wantFamily := EngineFamily(d.Engine)
	var candidates []store.DatabaseUser
	for _, u := range users {
		if EngineFamily(u.Engine) == wantFamily {
			candidates = append(candidates, u)
		}
	}
	if len(candidates) == 0 {
		return nil, errors.New("no database user configured for this site and engine; create and grant a database user first")
	}

	var errs []error
	for _, u := range candidates {
		plain, decErr := s.cipher.Decrypt(u.PasswordEnc)
		if decErr != nil {
			errs = append(errs, decErr)
			continue
		}
		res, runErr := s.queryRunner(ctx, d.Engine, d.Name, u.Username, string(plain), cleaned)
		if runErr == nil {
			s.audit.Write(ctx, audit.Event{
				Action: "db.query.readonly",
				Target: siteID,
				Extra: map[string]any{
					"database":    d.Name,
					"engine":      d.Engine,
					"row_count":   res.RowCount,
					"truncated":   res.Truncated,
					"duration_ms": res.DurationMS,
				},
			})
			return res, nil
		}
		errs = append(errs, runErr)
	}
	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "db.query.readonly.failed",
			Target: siteID,
			Result: "failed",
			Extra:  map[string]any{"database": d.Name, "engine": d.Engine, "attempts": len(errs)},
		})
	}
	return nil, fmt.Errorf("read-only query failed: %w", errors.Join(errs...))
}

func (s *Service) defaultQueryRunner(ctx context.Context, engine, dbName, user, password, query string) (*QueryResult, error) {
	var (
		driver string
		dsn    string
	)
	if EngineFamily(engine) == EnginePostgreSQL {
		driver = "pgx"
		dsn = BuildPostgresDSN(s.pgCfg, user, password, dbName)
	} else {
		driver = "mysql"
		sock := s.mariaCfg.Socket
		if sock == "" {
			sock = "/var/lib/mysql/mysql.sock"
		}
		mcfg := mysqldrv.NewConfig()
		mcfg.User = user
		mcfg.Passwd = password
		mcfg.Net = "unix"
		mcfg.Addr = sock
		mcfg.DBName = dbName
		mcfg.ParseTime = true
		mcfg.Timeout = 3 * time.Second
		mcfg.ReadTimeout = ReadOnlyQueryTimeout
		dsn = mcfg.FormatDSN()
	}

	sqlDB, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s connection: %w", engine, err)
	}
	defer sqlDB.Close()
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(0)

	return runReadOnlyQueryOnDB(ctx, sqlDB, engine, dbName, query)
}

// --- Adminer gate ---

// OpenAdminer opens a scoped 15-minute Adminer gate token for one site database.
func (s *Service) OpenAdminer(ctx context.Context, siteID string, databaseID int64) (string, error) {
	d, err := s.store.GetDatabaseByID(ctx, databaseID)
	if err != nil {
		return "", err
	}
	if d == nil || d.SiteID != siteID {
		return "", fmt.Errorf("database not found or unauthorized: id=%d", databaseID)
	}
	token := randToken()
	sum := sha256.Sum256([]byte(token))
	if _, err := s.store.InsertAdminerGate(ctx, store.AdminerGate{
		SiteID:     siteID,
		DatabaseID: nullInt64(databaseID),
		TokenHash:  hex.EncodeToString(sum[:]),
		ExpiresAt:  time.Now().UTC().Add(gateTTL).Format(time.RFC3339),
	}); err != nil {
		return "", err
	}
	s.store.DeleteExpiredAdminerGates(ctx, time.Now().UTC().Format(time.RFC3339))

	s.audit.Write(ctx, audit.Event{Action: "adminer.open", Target: siteID,
		Extra: map[string]any{"database": d.Name}})
	return token, nil
}

// ValidateAdminer verifies a gate token and returns the scoped database name.
func (s *Service) ValidateAdminer(ctx context.Context, token string) (string, error) {
	sum := sha256.Sum256([]byte(token))
	g, err := s.store.GetAdminerGateByHash(ctx, hex.EncodeToString(sum[:]))
	if err != nil {
		return "", err
	}
	if g == nil {
		return "", fmt.Errorf("gate geçersiz")
	}
	if g.ExpiresAt < time.Now().UTC().Format(time.RFC3339) {
		s.store.DeleteAdminerGate(ctx, g.ID)
		return "", fmt.Errorf("gate süresi doldu")
	}
	if !g.DatabaseID.Valid {
		return "", fmt.Errorf("gate kapsamı bozuk")
	}
	d, err := s.store.GetDatabaseByID(ctx, g.DatabaseID.Int64)
	if err != nil {
		return "", err
	}
	if d == nil {
		return "", fmt.Errorf("gate kapsamındaki db yok")
	}
	return d.Name, nil
}

// CloseAdminer revokes a gate token (idempotent).
func (s *Service) CloseAdminer(ctx context.Context, token string) error {
	sum := sha256.Sum256([]byte(token))
	g, err := s.store.GetAdminerGateByHash(ctx, hex.EncodeToString(sum[:]))
	if err != nil {
		return err
	}
	if g == nil {
		return nil
	}
	return s.store.DeleteAdminerGate(ctx, g.ID)
}

// --- Helpers ---

func (s *Service) requireSite(ctx context.Context, siteID string) error {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	return nil
}

func randPassword(n int) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("p%016x", time.Now().UnixNano())
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("t%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func nullInt64(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }
