package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type realTarGzFiles struct {
	entries map[string]string
}

func (f *realTarGzFiles) StreamTarGz(ctx context.Context, siteID string, rels, abses []string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for name, body := range f.entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := io.WriteString(tw, body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func TestSignedBackupAndRehearsalRoundtrip(t *testing.T) {
	files := &realTarGzFiles{entries: map[string]string{
		"index.php":           "<?php echo 'hello llstack';",
		"wp-content/test.txt": "backup verification payload",
	}}
	svc, st, _, dir := newTestService(t, files)
	ctx := context.Background()

	krPath := filepath.Join(t.TempDir(), "keys", "backup-signing-keyring.json")
	kr, err := LoadOrCreateSigningKeyring(krPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSigningKeyring: %v", err)
	}
	if kr.ActiveKeyVersion() != "v1" {
		t.Fatalf("expected v1, got %q", kr.ActiveKeyVersion())
	}
	svc.SetSigner(kr)

	name, err := svc.Run(ctx, "site001", "full")
	if err != nil {
		t.Fatalf("Run signed backup: %v", err)
	}

	// Sidecar manifest must exist alongside backup.
	if _, err := os.Stat(filepath.Join(dir, ManifestFileName(name))); err != nil {
		t.Fatalf("expected sidecar manifest: %v", err)
	}

	list, err := st.ListBackupsBySite(ctx, "site001")
	if err != nil || len(list) != 1 {
		t.Fatalf("unexpected backups list: %+v err=%v", list, err)
	}
	bID := list[0].ID

	// Rehearsal succeeds with valid signature, decryption, and tar.gz + SQL stream.
	rep, err := svc.RehearseRestore(ctx, "site001", bID)
	if err != nil {
		t.Fatalf("RehearseRestore failed: %v", err)
	}
	if rep.Status != "passed" || !rep.SignatureValid || !rep.DecryptValid || !rep.ArchiveValid {
		t.Fatalf("unexpected rehearsal report: %+v", rep)
	}
	if rep.FilesVerified != 2 || rep.BytesVerified <= 0 || rep.KeyVersion != "v1" || rep.RTOMS < 1 {
		t.Fatalf("unexpected metrics in rehearsal report: %+v", rep)
	}

	// Rotate signing key to v2 -> historical v1 backup must STILL verify!
	newPub, err := kr.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newPub.Version != "v2" || !newPub.Active {
		t.Fatalf("unexpected rotated key: %+v", newPub)
	}
	// Reload keyring from disk to confirm atomic persistence & private key stripping.
	kr2, err := LoadOrCreateSigningKeyring(krPath)
	if err != nil {
		t.Fatalf("reload keyring: %v", err)
	}
	svc.SetSigner(kr2)
	repAfterRotate, err := svc.RehearseRestore(ctx, "site001", bID)
	if err != nil || repAfterRotate.Status != "passed" || !repAfterRotate.SignatureValid {
		t.Fatalf("historical backup failed after key rotation: rep=%+v err=%v", repAfterRotate, err)
	}

	// Cross-tenant rehearsal must be denied (ErrNotFound).
	limits, _ := json.Marshal(site.DefaultLimits())
	_ = st.InsertSite(ctx, store.Site{
		ID: "site002", Name: "other.com", LinuxUser: "www-site002",
		HomeDir: "/srv/llstack/sites/site002/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	})
	if _, err := svc.RehearseRestore(ctx, "site002", bID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant rehearsal, got %v", err)
	}

	// Tamper backup blob -> signature check MUST fail closed!
	blobPath := filepath.Join(dir, name)
	origBlob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), origBlob...)
	tampered[len(tampered)-1] ^= 0x55
	if err := os.WriteFile(blobPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	badRep, err := svc.RehearseRestore(ctx, "site001", bID)
	if err == nil || badRep == nil || badRep.Status != "failed" || badRep.SignatureValid {
		t.Fatalf("expected signature failure on tampered blob, got rep=%+v err=%v", badRep, err)
	}

	// Restore original blob, tamper sidecar signature -> must fail closed!
	if err := os.WriteFile(blobPath, origBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, ManifestFileName(name))
	rawSig, _ := os.ReadFile(sigPath)
	var m SignedManifest
	_ = json.Unmarshal(rawSig, &m)
	m.SignatureB64 = strings.Repeat("A", len(m.SignatureB64))
	tamperedSig, _ := json.Marshal(m)
	_ = os.WriteFile(sigPath, tamperedSig, 0o600)

	badSigRep, err := svc.RehearseRestore(ctx, "site001", bID)
	if err == nil || badSigRep == nil || badSigRep.Status != "failed" || badSigRep.SignatureValid {
		t.Fatalf("expected signature failure on tampered manifest, got rep=%+v err=%v", badSigRep, err)
	}

	// Rehearsal history persisted in DB.
	hist, err := svc.ListRehearsals(ctx, "site001", 10)
	if err != nil || len(hist) != 4 {
		t.Fatalf("expected 4 rehearsal records, got %d err=%v", len(hist), err)
	}
}

func TestRehearsalRejectsPathTraversalTar(t *testing.T) {
	files := &realTarGzFiles{entries: map[string]string{
		"../../etc/evil": "nope",
	}}
	svc, st, _, _ := newTestService(t, files)
	ctx := context.Background()

	kr, err := LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSigner(kr)

	if _, err := svc.Run(ctx, "site001", "files"); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListBackupsBySite(ctx, "site001")
	rep, err := svc.RehearseRestore(ctx, "site001", list[0].ID)
	if err == nil || rep == nil || !rep.SignatureValid || !rep.DecryptValid || rep.ArchiveValid || rep.Status != "failed" {
		t.Fatalf("expected archive traversal failure, got rep=%+v err=%v", rep, err)
	}
}

func TestRehearsalLimitsAndL1Semantics(t *testing.T) {
	files := &realTarGzFiles{entries: map[string]string{
		"a.txt": "hello",
		"b.txt": "world",
	}}
	svc, st, _, _ := newTestService(t, files)
	ctx := context.Background()

	kr, err := LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSigner(kr)

	if _, err := svc.Run(ctx, "site001", "files"); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListBackupsBySite(ctx, "site001")

	// Verify L1 semantics (tier + verify_ms) on pass.
	rep, err := svc.RehearseRestore(ctx, "site001", list[0].ID)
	if err != nil || rep == nil || rep.Status != "passed" {
		t.Fatalf("expected pass, got rep=%+v err=%v", rep, err)
	}
	if rep.Tier != "L1_integrity" || rep.VerifyMS < 1 {
		t.Fatalf("expected Tier=L1_integrity and VerifyMS>=1, got tier=%q verify_ms=%d", rep.Tier, rep.VerifyMS)
	}

	// Verify configurable MaxFiles limit is enforced.
	svc.SetRehearsalLimits(RehearsalLimits{MaxFiles: 1, MaxPlainBytes: 1 << 20, Timeout: 30_000_000_000})
	rep2, err := svc.RehearseRestore(ctx, "site001", list[0].ID)
	if err == nil || rep2 == nil || rep2.Status != "failed" {
		t.Fatalf("expected MaxFiles=1 rejection, got rep=%+v err=%v", rep2, err)
	}
}
