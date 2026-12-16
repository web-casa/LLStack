package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

type drFakeFiles struct {
	entries  map[string]string
	restored map[string]string
}

func (f *drFakeFiles) StreamTarGz(_ context.Context, _ string, _, _ []string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for name, body := range f.entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func (f *drFakeFiles) ExtractTarStream(_ context.Context, _ string, r io.Reader) (int, int64, error) {
	if f.restored == nil {
		f.restored = map[string]string{}
	}
	tr := tar.NewReader(r)
	count := 0
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, total, err
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				return count, total, err
			}
			f.restored[hdr.Name] = string(b)
			total += int64(len(b))
			count++
		}
	}
	return count, total, nil
}

func TestRestoreExternalCrossNodeSuccessAndSecurityGuards(t *testing.T) {
	ctx := context.Background()

	// --- Source Node (Node A) ---
	srcStore, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer srcStore.Close()
	if err := srcStore.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := srcStore.InsertSite(ctx, store.Site{
		ID: "src01", Name: "src.example.test", LinuxUser: "www-src01",
		HomeDir: "/srv/llstack/sites/src01/home", Status: "active", AppType: "php",
		FeatureFlags: "{}", Limits: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srcStore.InsertDatabase(ctx, store.Database{SiteID: "src01", Name: "src01_wp", Charset: "utf8mb4"}); err != nil {
		t.Fatal(err)
	}

	srcKey := make([]byte, 32)
	_, _ = rand.Read(srcKey)
	srcBackupDir := t.TempDir()
	srcKeyringPath := filepath.Join(t.TempDir(), "backup-signing-keyring.json")
	srcKeyring, err := LoadOrCreateSigningKeyring(srcKeyringPath)
	if err != nil {
		t.Fatal(err)
	}

	srcFiles := &drFakeFiles{entries: map[string]string{
		"index.php":     "<?php echo 'L3-OK'; ?>",
		"wp-config.php": "define('DB_NAME', 'src01_wp');",
	}}
	srcDumps := &fakeDumps{}

	srcSvc, err := NewService(srcStore, NewLocalStorage(srcBackupDir), srcKey, srcFiles, srcDumps, audit.New(srcStore), 5)
	if err != nil {
		t.Fatal(err)
	}
	srcSvc.SetSigner(srcKeyring)

	if _, err := srcSvc.Run(ctx, "src01", "full"); err != nil {
		t.Fatalf("source backup failed: %v", err)
	}
	list, err := srcStore.ListBackupsBySite(ctx, "src01")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 backup, got %v err=%v", list, err)
	}
	bkPath := filepath.Join(srcBackupDir, list[0].Location)
	manifestPath := filepath.Join(srcBackupDir, ManifestFileName(list[0].Location))

	// Export PUBLIC-ONLY signing keys (simulating offline DR bundle without private key).
	pubOnlyPath := filepath.Join(t.TempDir(), "signing-keys-public.json")
	pubJSON, err := json.Marshal(srcKeyring.ExportPublicKeys())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubOnlyPath, pubJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadVerifyOnlyKeyring(pubOnlyPath)
	if err != nil {
		t.Fatalf("LoadVerifyOnlyKeyring: %v", err)
	}

	// --- Target Node (Node B: completely separate SQLite + separate master key) ---
	dstStore, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer dstStore.Close()
	if err := dstStore.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := dstStore.InsertSite(ctx, store.Site{
		ID: "dst99", Name: "dst.example.test", LinuxUser: "www-dst99",
		HomeDir: "/srv/llstack/sites/dst99/home", Status: "active", AppType: "php",
		FeatureFlags: "{}", Limits: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := dstStore.InsertDatabase(ctx, store.Database{SiteID: "dst99", Name: "dst99_wp", Charset: "utf8mb4"}); err != nil {
		t.Fatal(err)
	}
	// Another tenant's site + DB to verify cross-tenant DB mapping is blocked.
	_ = dstStore.InsertSite(ctx, store.Site{
		ID: "other1", Name: "other.example.test", LinuxUser: "www-other1",
		HomeDir: "/srv/llstack/sites/other1/home", Status: "active", AppType: "php",
		FeatureFlags: "{}", Limits: "{}",
	})
	_, _ = dstStore.InsertDatabase(ctx, store.Database{SiteID: "other1", Name: "other1_db", Charset: "utf8mb4"})

	dstKey := make([]byte, 32)
	_, _ = rand.Read(dstKey)
	dstFiles := &drFakeFiles{}
	dstDumps := &fakeDumps{}
	dstSvc, err := NewService(dstStore, NewLocalStorage(t.TempDir()), dstKey, dstFiles, dstDumps, audit.New(dstStore), 5)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cross-tenant DB mapping MUST be rejected BEFORE mutating files!
	if _, err := dstSvc.RestoreExternal(ctx, ExternalRestoreRequest{
		TargetSiteID: "dst99",
		SourceSiteID: "src01",
		BackupPath:   bkPath,
		ManifestPath: manifestPath,
		MasterKey:    srcKey,
		Verifier:     verifier,
		DBMap:        map[string]string{"src01_wp": "other1_db"},
	}); err == nil || !strings.Contains(err.Error(), "not owned by target site") {
		t.Fatalf("expected cross-tenant DB block, got: %v", err)
	}
	if len(dstFiles.restored) != 0 {
		t.Fatalf("files should NOT be touched when preflight DB ownership fails: %+v", dstFiles.restored)
	}

	// 2. Wrong signing verifier key MUST fail closed!
	wrongKeyring, err := LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "wrong.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dstSvc.RestoreExternal(ctx, ExternalRestoreRequest{
		TargetSiteID: "dst99",
		SourceSiteID: "src01",
		BackupPath:   bkPath,
		ManifestPath: manifestPath,
		MasterKey:    srcKey,
		Verifier:     wrongKeyring,
		DBMap:        map[string]string{"src01_wp": "dst99_wp"},
	}); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("expected Ed25519 signature rejection, got: %v", err)
	}

	// 3. Valid cross-node L3 restore succeeds with exact file + SQL replay and L3 metrics!
	res, err := dstSvc.RestoreExternal(ctx, ExternalRestoreRequest{
		TargetSiteID: "dst99",
		SourceSiteID: "src01",
		BackupPath:   bkPath,
		ManifestPath: manifestPath,
		MasterKey:    srcKey,
		Verifier:     verifier,
		DBMap:        map[string]string{"src01_wp": "dst99_wp"},
	})
	if err != nil {
		t.Fatalf("valid RestoreExternal failed: %v", err)
	}
	if res.Tier != "L3_disaster_recovery" || res.TotalRTOMS < 1 || res.FilesCount != 2 {
		t.Fatalf("unexpected DRRestoreResult: %+v", res)
	}
	if dstFiles.restored["index.php"] != "<?php echo 'L3-OK'; ?>" {
		t.Fatalf("missing restored file on target node: %+v", dstFiles.restored)
	}
	if !strings.Contains(dstDumps.restored["dst99_wp"], "SQLDUMP-src01_wp") {
		t.Fatalf("missing restored SQL on target node: %+v", dstDumps.restored)
	}
}
