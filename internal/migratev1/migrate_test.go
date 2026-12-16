package migratev1

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestDecryptV1PyCryptodomeByteOrderAndFailClosed(t *testing.T) {
	secret := "llstack-v1-prod-jwt-secret-2026"
	plain := "r3m0te_DB!p@ssw0rd#99"

	enc, err := EncryptV1Format(secret, plain)
	if err != nil {
		t.Fatalf("EncryptV1Format: %v", err)
	}
	if !strings.HasPrefix(enc, "enc:") {
		t.Fatalf("expected enc: prefix, got %q", enc)
	}

	// Exact roundtrip via nonce[12]||tag[16]||ciphertext -> ciphertext||tag[16].
	got, err := DecryptV1(secret, enc)
	if err != nil {
		t.Fatalf("DecryptV1 valid: %v", err)
	}
	if got != plain {
		t.Fatalf("DecryptV1 mismatch: got %q, want %q", got, plain)
	}

	// Cross-language golden vector generated independently by Python AES-256-GCM (nonce[12]||tag[16]||ciphertext).
	const pyGolden = "enc:AQIDBAUGBwgJCgsMvbvrcC0pQ3qV6L95VmNECmV0vwPJ0+RSi+G8DtpzmL04QbR9Z5buyg=="
	pyGot, err := DecryptV1("v1-lab-jwt-secret-2026", pyGolden)
	if err != nil || pyGot != "v1-remote-db-secret-pass" {
		t.Fatalf("Python cross-language vector failed: got=%q err=%v", pyGot, err)
	}

	// Wrong secret MUST fail closed.
	if _, err := DecryptV1("wrong-secret", enc); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong secret, got %v", err)
	}

	// Empty secret MUST fail closed with ErrMissingV1Secret.
	if _, err := DecryptV1("", enc); !errors.Is(err, ErrMissingV1Secret) {
		t.Fatalf("expected ErrMissingV1Secret on empty secret, got %v", err)
	}

	// Tampering with GCM tag byte (bytes 12..27 in PyCryptodome wire format) MUST fail closed.
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "enc:"))
	if err != nil {
		t.Fatal(err)
	}
	raw[15] ^= 0xff // flip a bit inside tag[16]
	tampered := "enc:" + base64.StdEncoding.EncodeToString(raw)
	if _, err := DecryptV1(secret, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered tag, got %v", err)
	}
}

func buildTestV1WALDatabase(t *testing.T, dir, secret string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "llstack-v1.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open v1 fixture: %v", err)
	}
	defer db.Close()

	schema := `
PRAGMA journal_mode=WAL;
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT, system_user TEXT, home_dir TEXT, totp_secret TEXT);
CREATE TABLE sites (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, domain TEXT UNIQUE NOT NULL, aliases TEXT, doc_root TEXT NOT NULL, php_version TEXT, ssl_enabled BOOLEAN DEFAULT 0, status TEXT DEFAULT 'active');
CREATE TABLE db_instances (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, engine TEXT NOT NULL, name TEXT NOT NULL, host TEXT, port INTEGER, connection_type TEXT DEFAULT 'local', db_username TEXT, db_password_encrypted TEXT);
CREATE TABLE cron_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, site_id INTEGER, expression TEXT NOT NULL, command TEXT NOT NULL, enabled BOOLEAN DEFAULT 1, description TEXT);
CREATE TABLE wp_instances (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER, path TEXT, wp_version TEXT);
CREATE TABLE panel_config (key TEXT PRIMARY KEY, value TEXT);
`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create v1 schema: %v", err)
	}

	encDBPass, err := EncryptV1Format(secret, "db-secret-pass-42")
	if err != nil {
		t.Fatal(err)
	}
	encAPIKey, err := EncryptV1Format(secret, "wf-api-token-xyz")
	if err != nil {
		t.Fatal(err)
	}

	// Keep WAL frames active by inserting without full truncate checkpoint.
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, role, system_user, home_dir) VALUES ('admin', 'scrypt:abc', 'admin', 'www-admin', '/srv/www')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sites (user_id, domain, doc_root, php_version, ssl_enabled, status) VALUES (1, 'shop.example.com', '/srv/www/shop', '8.4', 1, 'active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO db_instances (user_id, engine, name, host, port, connection_type, db_username, db_password_encrypted) VALUES (1, 'mariadb', 'shop_db', '10.0.0.5', 3306, 'remote', 'shop_u', ?)`, encDBPass); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO wp_instances (site_id, path, wp_version) VALUES (1, '/srv/www/shop', '6.7.2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO panel_config (key, value) VALUES ('wordfence_key', ?), ('panel_title', 'MyV1Panel')`, encAPIKey); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func TestMigrateV1InspectDryRunApplyAndRollbackSnapshot(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	v1Secret := "super-secret-v1-jwt-key"
	v1DB := buildTestV1WALDatabase(t, tmp, v1Secret)

	// Write .llstack_jwt_secret next to source DB to verify auto-discovery.
	secretFile := filepath.Join(tmp, ".llstack_jwt_secret")
	if err := os.WriteFile(secretFile, []byte(v1Secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	targetDB := filepath.Join(tmp, "v2.db")
	st, err := store.Open(targetDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. Inspect with wrong secret MUST report fatal failure and Ready=false.
	repBad, err := Run(ctx, "inspect", Options{
		SourceDBPath: v1DB,
		TargetDBPath: targetDB,
		V1Secret:     "incorrect-key",
	})
	if err != nil {
		t.Fatalf("inspect err: %v", err)
	}
	if repBad.Ready || repBad.EncryptedDecryptFailed != 2 {
		t.Fatalf("expected Ready=false and 2 decrypt failures, got ready=%v failed=%d", repBad.Ready, repBad.EncryptedDecryptFailed)
	}

	// 2. Dry-run with auto-discovered secret succeeds and does NOT mutate target v2 DB.
	repDry, err := Run(ctx, "dry-run", Options{
		SourceDBPath: v1DB,
		TargetDBPath: targetDB,
	})
	if err != nil {
		t.Fatalf("dry-run err: %v", err)
	}
	if !repDry.Ready || repDry.EncryptedFieldsTotal != 2 || repDry.EncryptedDecryptedOK != 2 {
		t.Fatalf("unexpected dry-run report: %+v", repDry)
	}
	if len(repDry.PlannedSites) != 1 || repDry.PlannedSites[0] != "shop.example.com" {
		t.Fatalf("unexpected planned sites: %+v", repDry.PlannedSites)
	}
	// Confirm target DB still has 0 sites.
	stCheck, _ := store.Open(targetDB)
	sitesBefore, _ := stCheck.ListSites(ctx)
	_ = stCheck.Close()
	if len(sitesBefore) != 0 {
		t.Fatalf("dry-run must NOT mutate target DB, found %d sites", len(sitesBefore))
	}

	// 3. Apply with v2 master key: imports site, WP instance, re-encrypts 2 secrets under v2 cipher, preserves rollback snapshot.
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	repApply, err := Run(ctx, "apply", Options{
		SourceDBPath:    v1DB,
		TargetDBPath:    targetDB,
		TargetMasterKey: masterKey,
		SnapshotDir:     filepath.Join(tmp, "snaps"),
	})
	if err != nil {
		t.Fatalf("apply err: %v", err)
	}
	if !repApply.Applied || repApply.ImportedCounts["sites"] != 1 || repApply.ImportedCounts["secrets_reenc"] != 2 {
		t.Fatalf("unexpected apply report: %+v", repApply)
	}
	if _, err := os.Stat(repApply.PreMigrationSnapshot); err != nil {
		t.Fatalf("pre-migration rollback snapshot missing: %v", err)
	}

	// Verify decrypted v1 secrets were re-encrypted with v2 master.key (NOT plaintext!).
	stAfter, err := store.Open(targetDB)
	if err != nil {
		t.Fatal(err)
	}
	defer stAfter.Close()
	rawEnc, ok, err := stAfter.GetSetting(ctx, "migrated.v1.secret.db_instances.db_password_encrypted:shop_db")
	if err != nil || !ok {
		t.Fatalf("missing re-encrypted secret in v2 settings: ok=%v err=%v", ok, err)
	}
	if strings.Contains(rawEnc, "db-secret-pass-42") {
		t.Fatal("SECURITY FAILURE: re-encrypted secret stored in plaintext!")
	}
	c, _ := crypto.New(masterKey)
	decBytes, err := c.Decrypt(rawEnc)
	if err != nil || string(decBytes) != "db-secret-pass-42" {
		t.Fatalf("v2 decrypt mismatch: got %q err=%v", string(decBytes), err)
	}

	// 4. Running inspect again detects site conflict against target v2 DB.
	repConflict, err := Run(ctx, "inspect", Options{
		SourceDBPath: v1DB,
		TargetDBPath: targetDB,
	})
	if err != nil {
		t.Fatalf("re-inspect err: %v", err)
	}
	if repConflict.Ready {
		t.Fatalf("expected conflict on duplicate domain shop.example.com, got Ready=true")
	}
}
