package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testStore, geçici dizinde migration uygulanmış bir Store döndürür.
func testStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st
}

// Migration idempotent olmalı: ikinci kez çalıştırmak hata vermemeli.
func TestMigrateIdempotent(t *testing.T) {
	st := testStore(t)
	if err := st.Migrate(); err != nil {
		t.Fatalf("ikinci Migrate: %v", err)
	}
}

// Şema v1'deki tüm tablolar kurulmuş olmalı (ARCHITECTURE §4.1).
func TestSchemaTablesExist(t *testing.T) {
	st := testStore(t)
	want := []string{
		"users", "roles", "sessions", "sites", "domains", "ssl_certificates",
		"php_versions", "php_pools", "databases", "database_users", "sftp_accounts",
		"cron_jobs", "backups", "audit_logs", "security_profiles", "system_settings",
		"drift_events", "metrics",
	}
	for _, table := range want {
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("tablo %q kurulmamış", table)
		}
	}
}

// Seed veriler: roller ve güvenlik profilleri.
func TestSeedData(t *testing.T) {
	st := testStore(t)
	for _, q := range []string{
		`SELECT COUNT(*) FROM roles WHERE name IN ('admin','user')`,
		`SELECT COUNT(*) FROM security_profiles WHERE name IN ('compatibility','balanced','hardened')`,
	} {
		var n int
		if err := st.db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Errorf("seed eksik: %s", q)
		}
	}
}

// Audit log append-only: UPDATE ve DELETE trigger'larla reddedilmeli (İlke 13).
func TestAuditAppendOnly(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	id, err := st.InsertAuditLog(ctx, AuditLog{
		Timestamp: "2026-08-14T00:00:00Z",
		User:      "tester",
		Action:    "test.write",
		Result:    "success",
		RequestID: "r1",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	if _, err := st.db.ExecContext(ctx, `UPDATE audit_logs SET action='hack' WHERE id=?`, id); err == nil {
		t.Fatal("UPDATE yapılabildi; append-only ihlali")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM audit_logs WHERE id=?`, id); err == nil {
		t.Fatal("DELETE yapılabildi; append-only ihlali")
	}
}

// Yazma + listeleme akışı: en yeni kayıt önce gelir, limit uygulanır.
func TestInsertAndListAudit(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	for i := 0; i < 3; i++ {
		action := "test.write." + string(rune('0'+i))
		if _, err := st.InsertAuditLog(ctx, AuditLog{
			Timestamp: "2026-08-14T00:00:0" + string(rune('0'+i)) + "Z",
			User:      "tester",
			Action:    action,
			Result:    "success",
			RequestID: "r" + string(rune('0'+i)),
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}

	got, err := st.ListAuditLogs(ctx, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("limit=2 bekleniyordu, %d kayıt geldi", len(got))
	}
	if got[0].Action != "test.write.2" {
		t.Errorf("en yeni kayıt önce gelmeli, ilk kayıt %q", got[0].Action)
	}
}

// Foreign key zorunluluğu aktif olmalı.
func TestForeignKeyEnforced(t *testing.T) {
	st := testStore(t)

	if _, err := st.db.Exec(`INSERT INTO sites (id, name, linux_user, home_dir)
		VALUES ('site001', 'example.com', 'www-site001', '/srv/llstack/sites/example.com/home')`); err != nil {
		t.Fatalf("site insert: %v", err)
	}
	if _, err := st.db.Exec(`INSERT INTO domains (site_id, domain) VALUES ('yok', 'a.com')`); err == nil {
		t.Fatal("olmayan site_id'ye domain eklendi; FK ihlali yakalanmadı")
	}
}

func TestWALAndPragmas(t *testing.T) {
	st := testStore(t)

	var mode string
	if err := st.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", mode)
	}

	var syncMode int
	if err := st.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("synchronous: %v", err)
	}
	if syncMode != 1 {
		t.Fatalf("expected synchronous=NORMAL(1), got %d", syncMode)
	}

	var fk int
	if err := st.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatalf("foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}
}

func TestIntegrityCheckAndWALBackup(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	if err := st.InsertSite(ctx, Site{
		ID:           "site001",
		Name:         "example.com",
		LinuxUser:    "www-site001",
		HomeDir:      "/srv/llstack/sites/site001/home",
		Status:       "active",
		AppType:      "php",
		FeatureFlags: `{}`,
		Limits:       `{}`,
	}); err != nil {
		t.Fatalf("InsertSite: %v", err)
	}

	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}

	dst := filepath.Join(t.TempDir(), "backups", "llstack-snapshot.db")
	if err := st.BackupTo(ctx, dst); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}

	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat backup: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup mode 0600, got %o", fi.Mode().Perm())
	}

	reopened, err := Open(dst)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer reopened.Close()

	if err := reopened.IntegrityCheck(ctx); err != nil {
		t.Fatalf("backup IntegrityCheck: %v", err)
	}
	got, err := reopened.GetSite(ctx, "site001")
	if err != nil {
		t.Fatalf("GetSite from backup: %v", err)
	}
	if got == nil || got.Name != "example.com" {
		t.Fatalf("expected site001 in WAL snapshot backup, got %+v", got)
	}
}

func TestMetricsSchemaAndCDNCascadeAndTenantScoping(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	for _, id := range []string{"site001", "site002"} {
		if err := st.InsertSite(ctx, Site{
			ID: id, Name: id + ".example.com", LinuxUser: "www-" + id,
			HomeDir: "/srv/llstack/sites/" + id + "/home", Status: "active",
			AppType: "php", FeatureFlags: `{}`, Limits: `{}`,
		}); err != nil {
			t.Fatalf("InsertSite %s: %v", id, err)
		}
	}

	// 1. Metrics schema must accept InsertMetric and ListMetrics.
	if err := st.InsertMetric(ctx, Metric{
		SiteID: "site001", CPUPct: 12.5, MemMB: 128.0, DiskMB: 512.0, DiskInodes: 4200, PIDs: 7,
	}); err != nil {
		t.Fatalf("InsertMetric: %v", err)
	}
	metrics, err := st.ListMetrics(ctx, "site001", 24)
	if err != nil || len(metrics) != 1 || metrics[0].CPUPct != 12.5 || metrics[0].PIDs != 7 {
		t.Fatalf("ListMetrics failed: len=%d err=%v data=%+v", len(metrics), err, metrics)
	}

	// 2. Cron job update/delete must be strictly scoped to site_id.
	job2, err := st.InsertCronJob(ctx, CronJob{
		SiteID: "site002", Schedule: "*/5 * * * *", Command: "/usr/bin/true", Label: "s2", Enabled: true,
	})
	if err != nil {
		t.Fatalf("InsertCronJob: %v", err)
	}
	if err := st.UpdateCronJob(ctx, "site001", job2, "* * * * *", "/bin/evil", "pwn", true); err != ErrNotFound {
		t.Fatalf("cross-tenant UpdateCronJob expected ErrNotFound, got %v", err)
	}
	if err := st.DeleteCronJob(ctx, "site001", job2); err != ErrNotFound {
		t.Fatalf("cross-tenant DeleteCronJob expected ErrNotFound, got %v", err)
	}
	if err := st.UpdateCronJob(ctx, "site002", job2, "0 * * * *", "/usr/bin/true", "updated", true); err != nil {
		t.Fatalf("owner UpdateCronJob failed: %v", err)
	}

	// 3. NodeApp lookup/delete must be strictly scoped to site_id.
	if err := st.InsertNodeApp(ctx, &NodeApp{
		ID: "app2", SiteID: "site002", AppName: "api", AppPath: "/", StartupScript: "npm start",
		Port: 3000, NodeVersion: "24", EnvVars: "{}", Status: "active",
	}); err != nil {
		t.Fatalf("InsertNodeApp: %v", err)
	}
	if got, err := st.GetNodeApp(ctx, "site001", "app2"); err != nil || got != nil {
		t.Fatalf("cross-tenant GetNodeApp expected nil, got %+v err=%v", got, err)
	}
	if err := st.DeleteNodeApp(ctx, "site001", "app2"); err != ErrNotFound {
		t.Fatalf("cross-tenant DeleteNodeApp expected ErrNotFound, got %v", err)
	}

	// 4. CDN stats & cache rules must cascade-delete when site is deleted.
	if err := st.InsertCDNStat(ctx, CDNStat{SiteID: "site001", Source: "ols", Hits: 10, Misses: 2}); err != nil {
		t.Fatalf("InsertCDNStat: %v", err)
	}
	if _, err := st.InsertCDNCacheRule(ctx, CDNCacheRule{SiteID: "site001", Pattern: "/*", CacheLevel: "standard", TTL: 60, Enabled: true}); err != nil {
		t.Fatalf("InsertCDNCacheRule: %v", err)
	}
	if err := st.DeleteSite(ctx, "site001"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	stats, _ := st.ListCDNStats(ctx, "site001", 10)
	rules, _ := st.ListCDNCacheRules(ctx, "site001")
	if len(stats) != 0 || len(rules) != 0 {
		t.Fatalf("CDN rows survived site deletion: stats=%d rules=%d", len(stats), len(rules))
	}
	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck after cascade: %v", err)
	}
}

func TestSetSettingCAS(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cas.db")
	st1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open st1: %v", err)
	}
	defer st1.Close()
	if err := st1.Migrate(); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open st2: %v", err)
	}
	defer st2.Close()

	// Insert when absent succeeds once, second absent-CAS conflicts.
	ok, err := st1.SetSettingCAS(ctx, "k1", "", false, "v1")
	if err != nil || !ok {
		t.Fatalf("initial absent CAS want (true,nil), got (%v,%v)", ok, err)
	}
	ok, err = st2.SetSettingCAS(ctx, "k1", "", false, "v2")
	if err != nil || ok {
		t.Fatalf("conflicting absent CAS want (false,nil), got (%v,%v)", ok, err)
	}

	// Update with stale expectedPrev conflicts; matching expectedPrev succeeds.
	ok, err = st1.SetSettingCAS(ctx, "k1", "stale", true, "v3")
	if err != nil || ok {
		t.Fatalf("stale update CAS want (false,nil), got (%v,%v)", ok, err)
	}
	ok, err = st2.SetSettingCAS(ctx, "k1", "v1", true, "v2")
	if err != nil || !ok {
		t.Fatalf("matching update CAS on st2 want (true,nil), got (%v,%v)", ok, err)
	}
	// st1 holding old snapshot "v1" must lose to st2's committed "v2".
	ok, err = st1.SetSettingCAS(ctx, "k1", "v1", true, "resurrected")
	if err != nil || ok {
		t.Fatalf("cross-handle stale CAS want (false,nil), got (%v,%v)", ok, err)
	}
	got, exists, err := st1.GetSetting(ctx, "k1")
	if err != nil || !exists || got != "v2" {
		t.Fatalf("expected v2 preserved, got (%q,%v,%v)", got, exists, err)
	}
}
