package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

// fakeFiles, tar.gz streamini taklit eder (deterministik içerik).
type fakeFiles struct{ content string }

func (f *fakeFiles) StreamTarGz(ctx context.Context, siteID string, rels, abses []string, w io.Writer) error {
	_, err := io.WriteString(w, "TARGZ-"+f.content+"-"+siteID)
	return err
}

// fakeDumps, db dökümlerini kaydeder ve geri yükler.
type fakeDumps struct {
	dumped   []string
	restored map[string]string
}

func (f *fakeDumps) DumpDatabase(ctx context.Context, dbName string, w io.Writer) error {
	f.dumped = append(f.dumped, dbName)
	_, err := io.WriteString(w, "SQLDUMP-"+dbName+"\n")
	return err
}

func (f *fakeDumps) RestoreDatabase(ctx context.Context, dbName string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if f.restored == nil {
		f.restored = make(map[string]string)
	}
	f.restored[dbName] = string(b)
	return nil
}

func testBackupService(t *testing.T) (*Service, *store.Store, *fakeDumps, string) {
	return newTestService(t, &fakeFiles{content: "VERI"})
}

func newTestService(t *testing.T, files FilesSource) (*Service, *store.Store, *fakeDumps, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "backup.db"))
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
	st.InsertDatabase(ctx, store.Database{SiteID: "site001", Name: "site001_wp", Charset: "utf8mb4"})

	key := make([]byte, 32)
	rand.Read(key)
	dir := filepath.Join(t.TempDir(), "storage")
	dumps := &fakeDumps{}
	svc, err := NewService(st, NewLocalStorage(dir), key, files, dumps, audit.New(st), 2)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st, dumps, dir
}

func TestBackupFullRoundtrip(t *testing.T) {
	svc, st, dumps, dir := testBackupService(t)
	ctx := context.Background()

	name, err := svc.Run(ctx, "site001", "full")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(dumps.dumped) != 1 || dumps.dumped[0] != "site001_wp" {
		t.Fatalf("db dökümü alınmadı: %v", dumps.dumped)
	}

	// Depoda şifreli dosya var; düz metin İÇERMEMELİ (encrypt-then-upload).
	rc, err := NewLocalStorage(dir).Open(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rc)
	rc.Close()
	if bytes.Contains(raw, []byte("VERI")) {
		t.Fatal("depodaki dosya DÜZ METİN içeriyor (şifreleme yok)")
	}
	if string(raw[:5]) != string(magic) {
		t.Fatal("yedek imzası yok")
	}

	// Restore: çözülmüş içerik doğrulanır.
	rc2, _ := NewLocalStorage(dir).Open(ctx, name)
	dr, err := DecryptReader(svc.key, rc2)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(dr)
	rc2.Close()
	if !bytes.Contains(plain, []byte("VERI")) && !bytes.Contains(plain, []byte("SQLDUMP")) {
		t.Fatalf("çözülmüş içerik bozuk: %q", plain)
	}

	// DB kaydı success.
	backups, _ := st.ListBackupsBySite(ctx, "site001")
	if len(backups) != 1 || backups[0].Status != "success" || backups[0].Encrypted != 1 {
		t.Fatalf("kayıt hatalı: %+v", backups)
	}
}

func TestBackupRetention(t *testing.T) {
	svc, st, _, dir := testBackupService(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if _, err := svc.Run(ctx, "site001", "files"); err != nil {
			t.Fatal(err)
		}
	}
	backups, _ := st.ListBackupsBySite(ctx, "site001")
	if len(backups) != 2 {
		t.Fatalf("retention=2 bekleniyordu, %d kaldı", len(backups))
	}
	// Depodaki dosya sayısı da 2 olmalı.
	list, _ := NewLocalStorage(dir).List(ctx)
	if len(list) != 2 {
		t.Fatalf("depo %d dosya içeriyor", len(list))
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	svc, _, _, dir := testBackupService(t)
	ctx := context.Background()
	name, err := svc.Run(ctx, "site001", "files")
	if err != nil {
		t.Fatal(err)
	}

	// Dosyanın ortasındaki bir baytı boz → çözme BAŞARISIZ.
	path := filepath.Join(dir, name)
	b, _ := os.ReadFile(path)
	b[len(b)/2] ^= 0xFF
	os.WriteFile(path, b, 0o600)

	rc, _ := NewLocalStorage(dir).Open(ctx, name)
	dr, err := DecryptReader(svc.key, rc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(dr)
	rc.Close()
	if err == nil {
		t.Fatal("kurcalanmış yedek çözüldü")
	}
}

func TestBackupBadKindRejected(t *testing.T) {
	svc, _, _, _ := testBackupService(t)
	if _, err := svc.Run(context.Background(), "site001", "sistem"); err == nil {
		t.Fatal("geçersiz tür kabul edildi")
	}
}

// blockingFiles, StreamTarGz'ı release kapatılana kadar bloklar — eşzamanlılık
// testleri için deterministik asma sağlar.
type blockingFiles struct {
	started chan struct{}
	release chan struct{}
}

func (f *blockingFiles) StreamTarGz(ctx context.Context, siteID string, rels, abses []string, w io.Writer) error {
	close(f.started)
	<-f.release
	_, err := io.WriteString(w, "BLOCKED-"+siteID)
	return err
}

// waitForBackup, sitenin son yedek kaydı running dışında bir duruma geçene
// kadar bekler (5 sn tavan).
func waitForBackup(t *testing.T, st *store.Store, siteID string) store.Backup {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, err := st.ListBackupsBySite(ctx, siteID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) > 0 && list[len(list)-1].Status != "running" {
			return list[len(list)-1]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("yedek zamanında tamamlanmadı")
	return store.Backup{}
}

// TestBackupRunAsyncCompletes, arka plan yedeğinin kayda gerçek boyutla
// success olarak işlendiğini doğrular.
func TestBackupRunAsyncCompletes(t *testing.T) {
	svc, st, dumps, _ := testBackupService(t)
	ctx := context.Background()

	id, name, err := svc.RunAsync(ctx, "site001", "full", "local")
	if err != nil {
		t.Fatalf("RunAsync: %v", err)
	}
	if id <= 0 || name == "" {
		t.Fatalf("RunAsync geçersiz kayıt döndü: %d %q", id, name)
	}
	b := waitForBackup(t, st, "site001")
	if b.Status != "success" {
		t.Fatalf("durum success bekleniyordu: %s", b.Status)
	}
	if b.SizeBytes <= 0 {
		t.Fatalf("gerçek depo boyutu kaydedilmedi: %d", b.SizeBytes)
	}
	if len(dumps.dumped) != 1 || dumps.dumped[0] != "site001_wp" {
		t.Fatalf("db dökümü alınmadı: %v", dumps.dumped)
	}
}

// TestBackupRejectsConcurrent, aynı site için ikinci yedeğin reddedildiğini
// (hem senkron hem async yoldan) doğrular.
func TestBackupRejectsConcurrent(t *testing.T) {
	bf := &blockingFiles{started: make(chan struct{}), release: make(chan struct{})}
	svc, st, _, _ := newTestService(t, bf)
	ctx := context.Background()

	if _, _, err := svc.RunAsync(ctx, "site001", "files", "local"); err != nil {
		t.Fatalf("RunAsync: %v", err)
	}
	<-bf.started // pipeline gerçekten çalışıyor (kayıt running)

	if _, err := svc.Run(ctx, "site001", "files"); !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("senkron eşzamanlı yedek reddedilmedi: %v", err)
	}
	if _, _, err := svc.RunAsync(ctx, "site001", "files", "local"); !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("async eşzamanlı yedek reddedilmedi: %v", err)
	}

	close(bf.release)
	if b := waitForBackup(t, st, "site001"); b.Status != "success" {
		t.Fatalf("ilk yedek başarıyla bitmedi: %s", b.Status)
	}
}

func TestBackupRealEncryptedRestoreRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	sitesRoot := filepath.Join(tmp, "sites")
	siteHome := filepath.Join(sitesRoot, "site001", "home")
	if err := os.MkdirAll(filepath.Join(siteHome, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteHome, "index.php"), []byte("<?php echo 'v1-original';"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteHome, "sub", "data.txt"), []byte("nested-original"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(tmp, "restore.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	limits, _ := json.Marshal(site.DefaultLimits())
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "example.com", LinuxUser: "www-site001",
		HomeDir: siteHome, Status: "active", FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}
	dbID, err := st.InsertDatabase(ctx, store.Database{SiteID: "site001", Name: "site001_wp", Charset: "utf8mb4"})
	if err != nil {
		t.Fatal(err)
	}

	au := audit.New(st)
	fileSvc := fm.New(fm.NewLocalBackend(), au, sitesRoot)
	arcSvc := fm.NewArchiveService(fileSvc)
	dumps := &fakeDumps{}
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	storageDir := filepath.Join(tmp, "backups")
	svc, err := NewService(st, NewLocalStorage(storageDir), key, arcSvc, dumps, au, 5)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := LoadOrCreateSigningKeyring(filepath.Join(tmp, "signing_keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSigner(kr)

	name, err := svc.Run(ctx, "site001", "full")
	if err != nil {
		t.Fatalf("Run full backup: %v", err)
	}

	// Corrupt/delete live files before restore.
	_ = os.WriteFile(filepath.Join(siteHome, "index.php"), []byte("CORRUPTED"), 0o644)
	_ = os.Remove(filepath.Join(siteHome, "sub", "data.txt"))

	res, err := svc.Restore(ctx, "site001", name)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !res.FilesRestored || res.FilesCount < 2 || len(res.DBsRestored) != 1 || res.DBsRestored[0] != "site001_wp" {
		t.Fatalf("unexpected RestoreResult: %+v", res)
	}
	gotIndex, err := os.ReadFile(filepath.Join(siteHome, "index.php"))
	if err != nil || string(gotIndex) != "<?php echo 'v1-original';" {
		t.Fatalf("index.php not restored: %q err=%v", string(gotIndex), err)
	}
	gotSub, err := os.ReadFile(filepath.Join(siteHome, "sub", "data.txt"))
	if err != nil || string(gotSub) != "nested-original" {
		t.Fatalf("sub/data.txt not restored: %q err=%v", string(gotSub), err)
	}
	if !bytes.Contains([]byte(dumps.restored["site001_wp"]), []byte("SQLDUMP-site001_wp")) {
		t.Fatalf("SQL dump not replayed into site001_wp: %+v", dumps.restored)
	}

	// Tampering the stored encrypted backup must fail closed BEFORE overwriting live files.
	_ = os.WriteFile(filepath.Join(siteHome, "index.php"), []byte("STABLE_LIVE"), 0o644)
	bkPath := filepath.Join(storageDir, name)
	rawBk, _ := os.ReadFile(bkPath)
	rawBk[len(rawBk)-1] ^= 0xff
	_ = os.WriteFile(bkPath, rawBk, 0o600)
	if _, err := svc.Restore(ctx, "site001", name); err == nil {
		t.Fatal("expected Restore to fail closed on tampered ciphertext")
	}
	afterTamper, _ := os.ReadFile(filepath.Join(siteHome, "index.php"))
	if string(afterTamper) != "STABLE_LIVE" {
		t.Fatalf("tampered restore mutated live file: %q", string(afterTamper))
	}

	// Codex P1: if a DB inside a valid full backup is no longer registered to site001,
	// Restore MUST fail closed BEFORE modifying live site files!
	rawBk[len(rawBk)-1] ^= 0xff // restore valid ciphertext
	_ = os.WriteFile(bkPath, rawBk, 0o600)
	_ = os.WriteFile(filepath.Join(siteHome, "index.php"), []byte("PRE_DELETED_DB_LIVE"), 0o644)
	if err := st.DeleteDatabase(ctx, dbID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Restore(ctx, "site001", name); err == nil {
		t.Fatal("expected Restore to fail when backup references a DB removed from site")
	}
	afterDeletedDB, _ := os.ReadFile(filepath.Join(siteHome, "index.php"))
	if string(afterDeletedDB) != "PRE_DELETED_DB_LIVE" {
		t.Fatalf("restore with missing DB target mutated live file before failing: %q", string(afterDeletedDB))
	}
}

func TestParseSQLDumpSectionsLargeLine(t *testing.T) {
	// Verify SQL dumps with single INSERT lines > 16 MiB parse without bufio.Scanner token overflow.
	bigVal := strings.Repeat("A", 17<<20)
	dump := "-- database: site001_big\nINSERT INTO t VALUES ('" + bigVal + "');\n"
	sections, err := parseSQLDumpSections([]byte(dump), []store.Database{{SiteID: "site001", Name: "site001_big"}})
	if err != nil {
		t.Fatalf("parseSQLDumpSections failed on >16 MiB line: %v", err)
	}
	if len(sections) != 1 || sections[0].dbName != "site001_big" {
		t.Fatalf("unexpected sections: %d", len(sections))
	}
	if !bytes.Contains(sections[0].sql, []byte(bigVal[:1024])) || len(sections[0].sql) < 17<<20 {
		t.Fatalf("parsed SQL truncated: len=%d", len(sections[0].sql))
	}
}

func TestValidateTarEntryPathRejectsSymlinksAndHardlinks(t *testing.T) {
	if err := validateTarEntryPath(&tar.Header{Name: "safe/file.txt", Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("expected regular file accepted, got %v", err)
	}
	if err := validateTarEntryPath(&tar.Header{Name: "evil_sym", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}); err == nil {
		t.Fatal("expected symlink to be rejected")
	}
	if err := validateTarEntryPath(&tar.Header{Name: "evil_hard", Typeflag: tar.TypeLink, Linkname: "safe/file.txt"}); err == nil {
		t.Fatal("expected hardlink to be rejected")
	}
}
