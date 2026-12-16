package fm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/privclient"
)

type recordedFileOp struct {
	Verb   string
	Paths  []string
	Offset int64
	Size   int
}

func startMockPrivFileSocket(t *testing.T, failSecondWrite bool) (string, *[]recordedFileOp, *sync.Mutex) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	var (
		mu         sync.Mutex
		ops        []recordedFileOp
		writeCount int
	)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					Op        string          `json:"op"`
					Args      json.RawMessage `json:"args"`
					RequestID string          `json:"request_id"`
				}
				_ = json.Unmarshal(line, &req)
				var args struct {
					Site       string   `json:"site"`
					Verb       string   `json:"verb"`
					Paths      []string `json:"paths"`
					ContentB64 string   `json:"content_b64"`
					Offset     int64    `json:"offset"`
				}
				_ = json.Unmarshal(req.Args, &args)

				raw, _ := base64.StdEncoding.DecodeString(args.ContentB64)
				mu.Lock()
				ops = append(ops, recordedFileOp{Verb: args.Verb, Paths: args.Paths, Offset: args.Offset, Size: len(raw)})
				failNow := false
				if args.Verb == "write" {
					writeCount++
					if failSecondWrite && writeCount == 2 {
						failNow = true
					}
				}
				mu.Unlock()

				resp := map[string]any{"ok": true, "data": map[string]any{"size": len(raw)}, "request_id": req.RequestID}
				if failNow {
					resp = map[string]any{"ok": false, "error": "simulated chunk 2 disk full", "request_id": req.RequestID}
				}
				b, _ := json.Marshal(resp)
				_, _ = conn.Write(append(b, '\n'))
			}(c)
		}
	}()
	return sock, &ops, &mu
}

// TestPrivBackendCreateFileAtomicCommitAndRollback verifies Z-P0-1:
// 1. Multi-chunk writes stage exclusively into a sibling .llstack-part-* temp file and promote via rename ONLY on clean Close().
// 2. A mid-stream chunk error cleans up the temp file via verb "remove" and NEVER writes or renames onto the target path.
func TestPrivBackendCreateFileAtomicCommitAndRollback(t *testing.T) {
	ctx := context.Background()

	// Case 1: clean multi-chunk write (> 4 MiB) -> staged writes + final atomic rename.
	sockOK, opsOK, muOK := startMockPrivFileSocket(t, false)
	pbOK := NewPrivBackend(privclient.New(sockOK, 5*time.Second), "/srv/llstack/sites")
	w, err := pbOK.CreateFile(ctx, "/srv/llstack/sites/site01/home/app/target.bin", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("X"), (4<<20)+128)
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	muOK.Lock()
	gotOK := append([]recordedFileOp(nil), (*opsOK)...)
	muOK.Unlock()
	if len(gotOK) != 3 {
		t.Fatalf("expected 2 staged writes + 1 atomic rename, got %+v", gotOK)
	}
	if gotOK[0].Verb != "write" || !strings.Contains(gotOK[0].Paths[0], ".llstack-part-") || gotOK[0].Offset != 0 || gotOK[0].Size != 4<<20 {
		t.Fatalf("unexpected chunk 0 op: %+v", gotOK[0])
	}
	if gotOK[1].Verb != "write" || gotOK[1].Paths[0] != gotOK[0].Paths[0] || gotOK[1].Offset != 4<<20 || gotOK[1].Size != 128 {
		t.Fatalf("unexpected chunk 1 op: %+v", gotOK[1])
	}
	if gotOK[2].Verb != "rename" || gotOK[2].Paths[0] != gotOK[0].Paths[0] || gotOK[2].Paths[1] != "app/target.bin" {
		t.Fatalf("expected atomic rename onto app/target.bin, got %+v", gotOK[2])
	}

	// Case 2: chunk 2 fails -> temp file removed via verb "remove", target NEVER touched or renamed.
	sockFail, opsFail, muFail := startMockPrivFileSocket(t, true)
	pbFail := NewPrivBackend(privclient.New(sockFail, 5*time.Second), "/srv/llstack/sites")
	w2, err := pbFail.CreateFile(ctx, "/srv/llstack/sites/site01/home/app/target.bin", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(bytes.Repeat([]byte("Y"), (4<<20)+64)); err != nil {
		t.Fatalf("Write chunk 1 should succeed: %v", err)
	}
	if err := w2.Close(); err == nil {
		t.Fatal("expected Close to fail on simulated chunk 2 error")
	}

	muFail.Lock()
	gotFail := append([]recordedFileOp(nil), (*opsFail)...)
	muFail.Unlock()
	removedTmp := false
	for _, op := range gotFail {
		if op.Verb == "rename" {
			t.Fatalf("failed write must NEVER rename onto target: %+v", op)
		}
		for _, p := range op.Paths {
			if p == "app/target.bin" {
				t.Fatalf("failed write must NEVER touch target path directly: %+v", op)
			}
		}
		if op.Verb == "remove" && len(op.Paths) == 1 && strings.Contains(op.Paths[0], ".llstack-part-") {
			removedTmp = true
		}
	}
	if !removedTmp {
		t.Fatalf("expected temp cleanup via verb=remove, got %+v", gotFail)
	}
}

func TestUploadServiceCleanupStale(t *testing.T) {
	tmp := t.TempDir()
	sitesRoot := filepath.Join(tmp, "sites")
	if err := os.MkdirAll(filepath.Join(sitesRoot, "site01", "home"), 0o755); err != nil {
		t.Fatal(err)
	}
	stagingDir := filepath.Join(tmp, "uploads")
	fs := New(NewLocalBackend(), nil, sitesRoot)
	up := NewUploadService(fs, stagingDir)

	oldID, err := up.Init("site01", ".", "old.txt", 10)
	if err != nil {
		t.Fatal(err)
	}
	freshID, err := up.Init("site01", ".", "fresh.txt", 10)
	if err != nil {
		t.Fatal(err)
	}

	oldDir := up.uploadDir(oldID)
	oldTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(oldDir, "manifest.json"), oldTime, oldTime)
	_ = os.Chtimes(oldDir, oldTime, oldTime)

	removed, err := up.CleanupStale(24 * time.Hour)
	if err != nil {
		t.Fatalf("CleanupStale: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected 1 stale dir removed, got %d", removed)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatal("stale upload dir should have been removed")
	}
	if _, err := os.Stat(up.uploadDir(freshID)); err != nil {
		t.Fatalf("fresh upload dir should be preserved: %v", err)
	}

	// Codex P1: UploadService.Chunk must reject staged bytes exceeding declared TotalSize BEFORE writing to disk.
	if _, err := up.Chunk(freshID, 0, []byte("12345678901"), ""); err == nil {
		t.Fatal("expected chunk exceeding declared total_size (10) to be rejected")
	}
	if _, err := os.Stat(filepath.Join(up.uploadDir(freshID), "chunk-000000")); !os.IsNotExist(err) {
		t.Fatal("oversized chunk must not be written to staging disk")
	}

	// Codex P3: TrashService.Restore must restore decomposed Unicode (NFD) filenames using exact on-disk bytes.
	nfdName := "cafe\u0301.txt" // NFD decomposed 'e' + combining acute accent
	nfdPath := filepath.Join(sitesRoot, "site01", "home", nfdName)
	if err := os.WriteFile(nfdPath, []byte("nfd-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	trash := NewTrashService(fs, filepath.Join(tmp, "trash"))
	trashedPath, err := trash.MoveToTrash(context.Background(), "site01", nfdName)
	if err != nil {
		t.Fatalf("MoveToTrash NFD: %v", err)
	}
	if err := trash.Restore(context.Background(), "site01", filepath.Base(trashedPath)); err != nil {
		t.Fatalf("Restore NFD failed: %v", err)
	}
	restored, err := os.ReadFile(nfdPath)
	if err != nil || string(restored) != "nfd-ok" {
		t.Fatalf("NFD restored content mismatch: %q err=%v", string(restored), err)
	}
}

func TestWrapPrivErrSentinels(t *testing.T) {
	if !errors.Is(wrapPrivErr(errors.New("file.op worker: exit status 1: stat sftp_probe.txt: no such file or directory")), os.ErrNotExist) {
		t.Fatal("expected os.ErrNotExist sentinel")
	}
	if !errors.Is(wrapPrivErr(errors.New("file.op: permission denied")), os.ErrPermission) {
		t.Fatal("expected os.ErrPermission sentinel")
	}
	if !errors.Is(wrapPrivErr(errors.New("rmdir nonempty: directory not empty")), syscall.ENOTEMPTY) {
		t.Fatal("expected ENOTEMPTY sentinel")
	}
	if !errors.Is(wrapPrivErr(errors.New("unlink dir: is a directory")), syscall.EISDIR) {
		t.Fatal("expected EISDIR sentinel")
	}
}
