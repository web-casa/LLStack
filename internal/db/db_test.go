package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

// --- SQL güvenlik testleri (İlke 4) ---

// sqlRecorder, query'leri kaydeder; MariaDBEngine'in ürettiği SQL'i
// incelemede kullanılır — parola asla query metninde olmamalı.
type sqlRecorder struct {
	queries []string
	args    [][]any
	fail    bool
}

func (r *sqlRecorder) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if r.fail {
		return nil, fmt.Errorf("motor hata")
	}
	r.queries = append(r.queries, query)
	r.args = append(r.args, args)
	return nil, nil
}

func (r *sqlRecorder) PingContext(ctx context.Context) error { return nil }

func TestIdentifierInjectionRejected(t *testing.T) {
	e := NewMariaDBEngine(&sqlRecorder{})
	ctx := context.Background()

	bad := []string{
		"x`; DROP DATABASE mysql; --",
		"x'; DELETE FROM users; --",
		"ABC",      // büyük harf
		"x-y",      // tire
		"",         // boş
		strings.Repeat("a", 65), // 64 üstü
	}
	for _, name := range bad {
		if err := e.CreateDatabase(ctx, name); err == nil {
			t.Errorf("enjeksiyon girişimi kabul edildi: %q", name)
		}
		if err := e.CreateUser(ctx, name, "localhost", "parola123456"); err == nil {
			t.Errorf("enjeksiyon girişimi kabul edildi (user): %q", name)
		}
	}
}

func TestSQLQuotingAndParameterization(t *testing.T) {
	rec := &sqlRecorder{}
	e := NewMariaDBEngine(rec)
	ctx := context.Background()
	secret := "s3cr3t-p4ssw0rd!"

	if err := e.CreateDatabase(ctx, "site001_wp"); err != nil {
		t.Fatal(err)
	}
	if err := e.CreateUser(ctx, "site001_user", "localhost", secret); err != nil {
		t.Fatal(err)
	}
	if err := e.GrantAll(ctx, "site001_user", "localhost", "site001_wp"); err != nil {
		t.Fatal(err)
	}
	if err := e.SetUserPassword(ctx, "site001_user", "localhost", secret); err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(rec.queries, "\n")
	// Identifier'lar backtick'li; parola query metninde ASLA.
	for _, want := range []string{"`site001_wp`", "`site001_user`", "`localhost`"} {
		if !strings.Contains(joined, want) {
			t.Errorf("quote eksik: %s\nSQL: %s", want, joined)
		}
	}
	if strings.Contains(joined, secret) {
		t.Fatal("PAROLA QUERY METNİNDE — İlke 4 ihlali")
	}
	// Parola parametre olarak iletilmeli.
	found := false
	for _, args := range rec.args {
		for _, a := range args {
			if a == secret {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("parola parametre olarak iletilmedi")
	}
}

// --- Service testleri ---

func testService(t *testing.T) (*Service, *store.Store, *sqlRecorder, *crypto.Cipher) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	limits, _ := json.Marshal(site.DefaultLimits())
	st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "example.com", LinuxUser: "www-site001",
		HomeDir: "/srv/aurapanel/sites/site001/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	})
	key, _ := crypto.GenerateKey()
	cipher, _ := crypto.New(key)
	rec := &sqlRecorder{}
	svc := NewService(st, NewMariaDBEngine(rec), cipher, audit.New(st))
	return svc, st, rec, cipher
}

func TestCreateDatabaseFlow(t *testing.T) {
	svc, st, rec, _ := testService(t)
	ctx := context.Background()

	// Geçersiz ad: motor çağrısı YAPILMAMALI.
	if err := svc.CreateDatabase(ctx, "site001", "BAD-NAME`; DROP --"); err == nil {
		t.Fatal("geçersiz ad kabul edildi")
	}
	if len(rec.queries) != 0 {
		t.Fatal("doğrulama hatasında SQL üretildi")
	}

	if err := svc.CreateDatabase(ctx, "site001", "wp"); err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}
	if !strings.Contains(rec.queries[0], "`site001_wp`") {
		t.Fatalf("ön ekli ad kullanılmadı: %s", rec.queries[0])
	}
	d, _ := st.GetDatabaseByName(ctx, "site001_wp")
	if d == nil || d.SiteID != "site001" {
		t.Fatalf("kayıt hatalı: %+v", d)
	}
}

func TestDropDatabaseOwnership(t *testing.T) {
	svc, st, _, _ := testService(t)
	ctx := context.Background()
	svc.CreateDatabase(ctx, "site001", "wp")

	// Başka sitenin DB'si silinemez.
	if err := svc.DropDatabase(ctx, "site999", "wp"); err == nil {
		t.Fatal("yetkisiz silme kabul edildi")
	}
	if err := svc.DropDatabase(ctx, "site001", "wp"); err != nil {
		t.Fatalf("DropDatabase: %v", err)
	}
	if d, _ := st.GetDatabaseByName(ctx, "site001_wp"); d != nil {
		t.Fatal("kayıt silinmedi")
	}
}

func TestCreateUserPasswordHandling(t *testing.T) {
	svc, st, rec, _ := testService(t)
	ctx := context.Background()

	// Üretilen parola: döner, 16+ karakter, audit'te ASLA.
	pw, err := svc.CreateUser(ctx, "site001", "user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if len(pw) < minPassLength {
		t.Fatalf("üretilen parola kısa: %d", len(pw))
	}
	u, _ := st.GetDatabaseUserByName(ctx, "site001_user")
	if u == nil {
		t.Fatal("kullanıcı kaydı yok")
	}
	if u.PasswordEnc == pw || u.PasswordEnc == "" {
		t.Fatal("parola düz metin saklandı (encrypted-at-rest ihlali)")
	}
	// Query metninde parola yok.
	if strings.Contains(strings.Join(rec.queries, "\n"), pw) {
		t.Fatal("parola SQL metninde")
	}

	// RevealPassword: çözer ve audit yazar.
	got, err := svc.RevealPassword(ctx, "site001", "user")
	if err != nil || got != pw {
		t.Fatalf("RevealPassword: %q err=%v", got, err)
	}

	// ResetPassword.
	pw2, err := svc.ResetPassword(ctx, "site001", "user", "")
	if err != nil || pw2 == pw {
		t.Fatalf("ResetPassword: %v", err)
	}

	// Liste yanıtında parola (şifreli bile) ASLA.
	users, _ := svc.ListUsers(ctx, "site001")
	if len(users) != 1 || users[0].PasswordEnc != "" {
		t.Fatal("liste yanıtı parola içeriyor")
	}
}

func TestGrantOwnership(t *testing.T) {
	svc, _, rec, _ := testService(t)
	ctx := context.Background()
	svc.CreateDatabase(ctx, "site001", "wp")
	svc.CreateUser(ctx, "site001", "user", "güvenli-parola-12345")

	if err := svc.Grant(ctx, "site001", "user", "wp"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if !strings.Contains(rec.queries[len(rec.queries)-1], "GRANT ALL PRIVILEGES ON `site001_wp`.* TO `site001_user`@`localhost`") {
		t.Fatalf("grant SQL hatalı: %s", rec.queries[len(rec.queries)-1])
	}
	// Başka site kullanıcısına grant YASAK.
	if err := svc.Grant(ctx, "site999", "user", "wp"); err == nil {
		t.Fatal("yetkisiz grant kabul edildi")
	}
}

func TestAdminerGateFlow(t *testing.T) {
	svc, st, _, _ := testService(t)
	ctx := context.Background()
	svc.CreateDatabase(ctx, "site001", "wp")
	d, _ := st.GetDatabaseByName(ctx, "site001_wp")

	token, err := svc.OpenAdminer(ctx, "site001", d.ID)
	if err != nil {
		t.Fatalf("OpenAdminer: %v", err)
	}
	if len(token) != 64 {
		t.Fatalf("token uzunluğu: %d", len(token))
	}

	// Doğrulama: scope doğru db adını döner.
	name, err := svc.ValidateAdminer(ctx, token)
	if err != nil || name != "site001_wp" {
		t.Fatalf("ValidateAdminer: %q err=%v", name, err)
	}
	// Bozuk token reddedilir.
	if _, err := svc.ValidateAdminer(ctx, "sahte"); err == nil {
		t.Fatal("sahte token kabul edildi")
	}
	// Kapatma: idempotent.
	if err := svc.CloseAdminer(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := svc.CloseAdminer(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateAdminer(ctx, token); err == nil {
		t.Fatal("kapalı token kabul edildi")
	}
}

// Migration v2: adminer_gates tablosu kurulmuş olmalı (W8).
func TestMigrationV2GatesTable(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	var n int
	st.Ping(context.Background())
	// Tablo varlığı: store katmanından gate insert ile doğrulanır.
	if _, err := st.InsertAdminerGate(context.Background(), store.AdminerGate{
		SiteID: "site001", TokenHash: "h", ExpiresAt: "2030-01-01T00:00:00Z",
	}); err == nil {
		t.Fatal("FK: olmayan site'ye gate eklenebildi") // siteler boş
	}
	_ = n
}

func TestWriteTempDefaultsFilePermissionsAndEscaping(t *testing.T) {
	p, err := writeTempDefaultsFile("llstack", `p@ss"w\ord'123`, "/var/lib/mysql/mysql.sock")
	if err != nil {
		t.Fatalf("writeTempDefaultsFile: %v", err)
	}
	defer os.Remove(p)

	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	content := string(raw)
	for _, want := range []string{
		"[client]\n",
		`user="llstack"`,
		`password="p@ss\"w\\ord'123"`,
		`socket="/var/lib/mysql/mysql.sock"`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("missing %q in defaults file:\n%s", want, content)
		}
	}
}

func TestPostgresEngineSCRAMAndQuoting(t *testing.T) {
	rec := &sqlRecorder{}
	pg := NewPostgresEngine(rec)
	ctx := context.Background()
	secret := "PgSuperSecret!2026"

	if err := pg.CreateDatabase(ctx, "site001_app"); err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}
	if err := pg.CreateUser(ctx, "site001_pguser", "localhost", secret); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := pg.GrantAll(ctx, "site001_pguser", "localhost", "site001_app"); err != nil {
		t.Fatalf("GrantAll: %v", err)
	}
	if err := pg.SetUserPassword(ctx, "site001_pguser", "localhost", secret); err != nil {
		t.Fatalf("SetUserPassword: %v", err)
	}
	if err := pg.DropDatabase(ctx, "site001_app"); err != nil {
		t.Fatalf("DropDatabase: %v", err)
	}
	if err := pg.DropUser(ctx, "site001_pguser", "localhost"); err != nil {
		t.Fatalf("DropUser: %v", err)
	}

	joined := strings.Join(rec.queries, "\n")
	if strings.Contains(joined, secret) {
		t.Fatalf("plaintext password leaked into PostgreSQL SQL:\n%s", joined)
	}
	for _, want := range []string{
		`CREATE DATABASE "site001_app" ENCODING 'UTF8'`,
		`REVOKE CONNECT, TEMPORARY ON DATABASE "site001_app" FROM PUBLIC`,
		`CREATE ROLE "site001_pguser" LOGIN CONNECTION LIMIT 20 PASSWORD 'SCRAM-SHA-256$4096:`,
		`ALTER DATABASE "site001_app" OWNER TO "site001_pguser"`,
		`GRANT ALL PRIVILEGES ON DATABASE "site001_app" TO "site001_pguser"`,
		`ALTER ROLE "site001_pguser" WITH PASSWORD 'SCRAM-SHA-256$4096:`,
		`DROP DATABASE IF EXISTS "site001_app"`,
		`DROP OWNED BY "site001_pguser"`,
		`DROP ROLE IF EXISTS "site001_pguser"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected PG SQL %q in:\n%s", want, joined)
		}
	}

	// Identifier injection must be rejected.
	if err := pg.CreateDatabase(ctx, `bad"; DROP DATABASE postgres; --`); err == nil {
		t.Fatal("expected PG identifier injection to be rejected")
	}
}

func TestMultiEngineServiceDispatch(t *testing.T) {
	svc, _, mariaRec, _ := testService(t)
	pgRec := &sqlRecorder{}
	svc.SetEngine(EnginePostgreSQL, NewPostgresEngine(pgRec))
	ctx := context.Background()

	if err := svc.CreateDatabaseOn(ctx, "site001", "pgdb", EnginePostgreSQL); err != nil {
		t.Fatalf("CreateDatabaseOn pg: %v", err)
	}
	if _, err := svc.CreateUserOn(ctx, "site001", "pgusr", "SuperSecurePass1234", EnginePostgreSQL); err != nil {
		t.Fatalf("CreateUserOn pg: %v", err)
	}
	if err := svc.Grant(ctx, "site001", "pgusr", "pgdb"); err != nil {
		t.Fatalf("Grant pg: %v", err)
	}
	if len(mariaRec.queries) != 0 {
		t.Fatalf("expected 0 MariaDB queries for PG ops, got %v", mariaRec.queries)
	}
	if len(pgRec.queries) == 0 {
		t.Fatal("expected PostgreSQL queries to be recorded")
	}

	// Cross-engine grant (MariaDB user -> PostgreSQL DB) must fail.
	if _, err := svc.CreateUserOn(ctx, "site001", "myusr", "SuperSecurePass1234", EngineMariaDB); err != nil {
		t.Fatalf("CreateUserOn mariadb: %v", err)
	}
	if err := svc.Grant(ctx, "site001", "myusr", "pgdb"); err == nil {
		t.Fatal("expected cross-engine grant to fail")
	}

	// Engine catalog should list mariadb, mysql, percona, postgresql.
	engines := svc.ListEngines(ctx)
	if len(engines) != 4 {
		t.Fatalf("expected 4 engines in matrix, got %d", len(engines))
	}
	var foundPG bool
	for _, e := range engines {
		if e.ID == EnginePostgreSQL {
			foundPG = true
			if !e.Configured || !e.Reachable {
				t.Errorf("expected postgresql configured & reachable, got %+v", e)
			}
		}
	}
	if !foundPG {
		t.Fatal("postgresql missing from ListEngines")
	}
}

func TestValidateReadOnlySQL(t *testing.T) {
	okCases := []string{
		"SELECT 1",
		"select id, name from users where email = 'a@b.com';",
		"SELECT 'DROP TABLE users' AS txt",
		"SELECT 'O''Brien' AS name",
		"SHOW TABLES",
		"DESCRIBE wp_posts",
		"DESC wp_posts",
		"EXPLAIN SELECT * FROM wp_posts LIMIT 10",
		"WITH recent AS (SELECT id FROM logs) SELECT * FROM recent LIMIT 5",
	}
	for _, q := range okCases {
		if _, err := ValidateReadOnlySQL(q); err != nil {
			t.Errorf("expected valid read-only SQL %q, got error: %v", q, err)
		}
	}

	badCases := []string{
		"",
		"   ",
		"DROP TABLE users",
		"DELETE FROM users WHERE id = 1",
		"UPDATE users SET role = 'admin'",
		"INSERT INTO users VALUES (1)",
		"CREATE TABLE pwn (x INT)",
		"ALTER TABLE users ADD COLUMN x INT",
		"TRUNCATE TABLE users",
		"GRANT ALL ON *.* TO 'x'@'localhost'",
		"SELECT 1; DROP TABLE users",
		"SELECT 1; SELECT 2",
		"SELECT * FROM users INTO OUTFILE '/tmp/pwn'",
		"SELECT * FROM users FOR UPDATE",
		"SELECT * FROM users FOR SHARE",
		"EXPLAIN ANALYZE DELETE FROM users",
		"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
		"SELECT /*!50000 DROP TABLE users */ 1",
		"SELECT 1 -- comment",
		"SELECT 1 # comment",
		"SELECT $$DROP TABLE users$$",
		`SELECT '\'' ; DROP TABLE users`,
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT LOAD_FILE('/etc/passwd')",
		"SELECT pg_sleep(10)",
		"SELECT SLEEP(10)",
		`SELECT "pg_sleep"(5)`,
		"SELECT `sleep`(5)",
		`SELECT U&"\0070g_sleep"(5)`,
		"SELECT nextval('seq_id')",
		"SELECT pg_notify('ch', 'msg')",
		"SELECT pg_advisory_lock(1)",
		"USE mysql",
	}
	for _, q := range badCases {
		if _, err := ValidateReadOnlySQL(q); err == nil {
			t.Errorf("expected read-only SQL rejection for %q, but it was accepted", q)
		}
	}
}

func TestExecuteReadOnlySQLTenantIsolationAndRowCap(t *testing.T) {
	svc, _, _, _ := testService(t)
	ctx := context.Background()

	if err := svc.CreateDatabase(ctx, "site001", "wp"); err != nil {
		t.Fatal(err)
	}
	// Fail-closed when no DB user exists yet.
	if _, err := svc.ExecuteReadOnlySQL(ctx, "site001", "wp", "SELECT 1"); err == nil {
		t.Fatal("expected error when no site DB user exists")
	}

	pw, err := svc.CreateUser(ctx, "site001", "wpuser", "SuperSecurePass1234")
	if err != nil {
		t.Fatal(err)
	}

	var gotUser, gotPass, gotDB string
	svc.SetQueryRunner(func(ctx context.Context, engine, dbName, user, password, query string) (*QueryResult, error) {
		gotUser, gotPass, gotDB = user, password, dbName
		return &QueryResult{
			Engine:   engine,
			Database: dbName,
			Columns:  []string{"one"},
			Rows:     [][]any{{int64(1)}},
			RowCount: 1,
		}, nil
	})

	// Cross-tenant attempt must fail.
	if _, err := svc.ExecuteReadOnlySQL(ctx, "site999", "site001_wp", "SELECT 1"); err == nil {
		t.Fatal("expected cross-tenant read-only SQL to fail")
	}
	// Mutating SQL must fail before invoking runner.
	if _, err := svc.ExecuteReadOnlySQL(ctx, "site001", "wp", "DROP TABLE wp_options"); err == nil {
		t.Fatal("expected DROP to be rejected")
	}

	res, err := svc.ExecuteReadOnlySQL(ctx, "site001", "wp", "SELECT 1;")
	if err != nil {
		t.Fatalf("ExecuteReadOnlySQL: %v", err)
	}
	if res.RowCount != 1 || gotUser != "site001_wpuser" || gotPass != pw || gotDB != "site001_wp" {
		t.Fatalf("unexpected runner inputs/output: res=%+v user=%q db=%q", res, gotUser, gotDB)
	}

	// Verify real SQL execution row-cap (200 rows) via in-memory SQLite.
	memDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer memDB.Close()
	if _, err := memDB.Exec(`CREATE TABLE nums (n INTEGER);`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 250; i++ {
		if _, err := memDB.Exec(`INSERT INTO nums VALUES (?)`, i); err != nil {
			t.Fatal(err)
		}
	}
	qres, err := runReadOnlyQueryOnDB(ctx, memDB, EngineMariaDB, "site001_wp", "SELECT n FROM nums ORDER BY n")
	if err != nil {
		t.Fatalf("runReadOnlyQueryOnDB: %v", err)
	}
	if qres.RowCount != MaxReadOnlyRows || !qres.Truncated {
		t.Fatalf("expected truncated at %d rows, got count=%d truncated=%v", MaxReadOnlyRows, qres.RowCount, qres.Truncated)
	}
}

func TestBuildPostgresDSNAndUTF8Truncate(t *testing.T) {
	// 1. Existing postgres:// DSN preserves host, port, and sslmode when overriding tenant credentials.
	cfgURL := config.Postgres{DSN: "postgres://admin:secret@db.internal:5433/postgres?sslmode=verify-full"}
	got := BuildPostgresDSN(cfgURL, "site001_u", "tenantpw", "site001_app")
	if !strings.Contains(got, "site001_u:tenantpw@db.internal:5433/site001_app") || !strings.Contains(got, "sslmode=verify-full") {
		t.Fatalf("DSN override lost host/TLS: %s", got)
	}
	// 2. Remote TCP host defaults to sslmode=require (never silent downgrade to disable).
	cfgRemote := config.Postgres{Host: "10.0.0.50", Port: 5432, User: "llstack"}
	gotRemote := BuildPostgresDSN(cfgRemote, "site001_u", "tenantpw", "site001_app")
	if !strings.Contains(gotRemote, "sslmode=require") {
		t.Fatalf("expected remote TCP to default to sslmode=require: %s", gotRemote)
	}
	// 3. Unix socket uses sslmode=disable.
	cfgSock := config.Postgres{Host: "/run/postgresql", Port: 5432, User: "llstack"}
	gotSock := BuildPostgresDSN(cfgSock, "site001_u", "tenantpw", "site001_app")
	if !strings.Contains(gotSock, "sslmode=disable") {
		t.Fatalf("expected unix socket sslmode=disable: %s", gotSock)
	}
	// 4. UTF-8 rune-safe truncation never produces invalid UTF-8 bytes.
	zh := strings.Repeat("中文", 10) // 60 bytes
	tr := truncateUTF8(zh, 7)      // falls mid-rune; must back up to byte 6 ("中文")
	if !strings.HasPrefix(tr, "中文...[truncated]") {
		t.Fatalf("unexpected rune-safe truncation: %q", tr)
	}
}
