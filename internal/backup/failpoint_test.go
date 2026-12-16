//go:build failpoint

package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/failpoint"
)

func TestBackupCreateFailpointsNeverMarkPartialAsSuccess(t *testing.T) {
	for _, fpName := range []string{"backup.create.before_upload", "backup.create.after_upload"} {
		t.Run(fpName, func(t *testing.T) {
			failpoint.Reset()
			t.Cleanup(failpoint.Reset)

			svc, st, _, dir := newTestService(t, &drFakeFiles{entries: map[string]string{"a.txt": "hello"}})
			kr, err := LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "kr.json"))
			if err != nil {
				t.Fatal(err)
			}
			svc.SetSigner(kr)

			failpoint.EnableOnceError(fpName, errors.New("simulated-storage-drop"))
			if _, err := svc.Run(context.Background(), "site001", "full"); err == nil {
				t.Fatalf("expected error from failpoint %s", fpName)
			}

			recs, err := st.ListBackupsBySite(context.Background(), "site001")
			if err != nil || len(recs) != 1 {
				t.Fatalf("expected 1 backup record, got %v err=%v", recs, err)
			}
			if recs[0].Status != "failed" {
				t.Fatalf("partial backup MUST be marked failed (not %q)", recs[0].Status)
			}
			// Verify no partial/orphan blob left in storage directory!
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Fatalf("expected 0 orphan blobs in storage after %s, found %d", fpName, len(entries))
			}
		})
	}
}

func TestRestoreFailpointAfterFilesBeforeDBSurfacesError(t *testing.T) {
	failpoint.Reset()
	t.Cleanup(failpoint.Reset)

	files := &drFakeFiles{entries: map[string]string{"index.php": "ok"}}
	svc, st, dumps, _ := newTestService(t, files)
	kr, err := LoadOrCreateSigningKeyring(filepath.Join(t.TempDir(), "kr.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSigner(kr)

	ctx := context.Background()
	if _, err := svc.Run(ctx, "site001", "full"); err != nil {
		t.Fatalf("Run backup: %v", err)
	}
	recs, _ := st.ListBackupsBySite(ctx, "site001")
	bkName := recs[0].Location

	failpoint.EnableOnceError("backup.restore.after_files_before_db", errors.New("simulated-db-disconnect"))
	if _, err := svc.Restore(ctx, "site001", bkName); err == nil {
		t.Fatal("expected restore failure when failpoint injected before DB replay")
	}
	if len(dumps.restored) != 0 {
		t.Fatalf("DB should not have been restored when failpoint fired: %+v", dumps.restored)
	}

	// Retry succeeds cleanly and replays both files and DB.
	res, err := svc.Restore(ctx, "site001", bkName)
	if err != nil {
		t.Fatalf("retry Restore failed: %v", err)
	}
	if !res.FilesRestored || len(res.DBsRestored) != 1 {
		t.Fatalf("unexpected retry RestoreResult: %+v", res)
	}
}
