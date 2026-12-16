package priv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunLogsReadChunkTailOffsetTruncateAndSymlinkReject(t *testing.T) {
	sitesRoot := t.TempDir()
	logsDir := filepath.Join(sitesRoot, "site001", "logs")
	if err := os.MkdirAll(logsDir, 0o750); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	cfg := &runtimeCfg{sitesRoot: sitesRoot}

	// 1. Missing access.log on a fresh site returns exists=false, empty content (no crash).
	raw, _ := json.Marshal(map[string]any{"site": "site001", "file": "access", "offset": -1, "tail_bytes": 1024})
	res, err := runLogsReadChunk(context.Background(), cfg, raw)
	if err != nil {
		t.Fatalf("fresh missing log should succeed cleanly: %v", err)
	}
	if res["exists"] != false || res["content"] != "" {
		t.Fatalf("unexpected fresh log result: %+v", res)
	}

	// 2. Write lines, read initial tail, then append and read delta.
	logPath := filepath.Join(logsDir, "access.log")
	if err := os.WriteFile(logPath, []byte("line1\nline2\n"), 0o640); err != nil {
		t.Fatalf("write access.log: %v", err)
	}
	res, err = runLogsReadChunk(context.Background(), cfg, raw)
	if err != nil {
		t.Fatalf("initial tail: %v", err)
	}
	if res["content"] != "line1\nline2\n" {
		t.Fatalf("expected initial lines, got %q", res["content"])
	}
	nextOff := res["next_offset"].(int64)
	if nextOff != 12 {
		t.Fatalf("expected next_offset=12, got %d", nextOff)
	}

	// Append line3 and poll from nextOff.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	_, _ = f.WriteString("line3\n")
	_ = f.Close()

	rawDelta, _ := json.Marshal(map[string]any{"site": "site001", "file": "access", "offset": nextOff})
	res, err = runLogsReadChunk(context.Background(), cfg, rawDelta)
	if err != nil {
		t.Fatalf("delta read: %v", err)
	}
	if res["content"] != "line3\n" {
		t.Fatalf("expected delta line3, got %q", res["content"])
	}

	// 3. Logrotate truncation (offset > new size) resets cleanly to 0.
	if err := os.WriteFile(logPath, []byte("rot\n"), 0o640); err != nil {
		t.Fatalf("truncate log: %v", err)
	}
	rawAfterRot, _ := json.Marshal(map[string]any{"site": "site001", "file": "access", "offset": int64(500)})
	res, err = runLogsReadChunk(context.Background(), cfg, rawAfterRot)
	if err != nil {
		t.Fatalf("post-rotate read: %v", err)
	}
	if res["content"] != "rot\n" || res["next_offset"].(int64) != 4 {
		t.Fatalf("expected rotated content from offset 0, got %+v", res)
	}

	// 4. Symlink inside logs dir pointing outside root MUST be rejected by os.OpenRoot!
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(secretFile, []byte("TOPSECRET\n"), 0o600)
	errLogSymlink := filepath.Join(logsDir, "error.log")
	if err := os.Symlink(secretFile, errLogSymlink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	rawSym, _ := json.Marshal(map[string]any{"site": "site001", "file": "error", "offset": -1, "tail_bytes": 1024})
	if _, err := runLogsReadChunk(context.Background(), cfg, rawSym); err == nil {
		t.Fatal("expected symlink log target to be rejected")
	}

	// 5. Invalid site ID and invalid log file are rejected.
	for _, tc := range []map[string]any{
		{"site": "../etc", "file": "access"},
		{"site": "site001", "file": "../passwd"},
	} {
		b, _ := json.Marshal(tc)
		if _, err := runLogsReadChunk(context.Background(), cfg, b); err == nil {
			t.Fatalf("expected rejection for %+v", tc)
		}
	}
}
