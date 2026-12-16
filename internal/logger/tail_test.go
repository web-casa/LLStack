package logger

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTailWithPrivReaderStreamsInitialAndDeltaLines(t *testing.T) {
	var mu sync.Mutex
	buf := "hello-1\n"

	privRead := func(_ context.Context, siteID, logFile string, offset int64, maxBytes, tailBytes int) (string, int64, error) {
		if siteID != "site001" || logFile != "access" {
			return "", 0, errors.New("unexpected args")
		}
		mu.Lock()
		defer mu.Unlock()
		if offset < 0 {
			return buf, int64(len(buf)), nil
		}
		if offset >= int64(len(buf)) {
			return "", int64(len(buf)), nil
		}
		return buf[offset:], int64(len(buf)), nil
	}

	opts := TailOptions{
		SiteID:       "site001",
		LogFile:      "access",
		PrivRead:     privRead,
		PollInterval: 20 * time.Millisecond,
	}
	initial, off, err := Preflight(context.Background(), opts)
	if err != nil || initial != "hello-1\n" || off != 8 {
		t.Fatalf("Preflight unexpected: (%q, %d, %v)", initial, off, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lines := make(chan TailLine, 8)
	done := make(chan error, 1)
	go func() {
		done <- TailFrom(ctx, opts, initial, off, lines)
	}()

	got1 := <-lines
	if got1.Line != "hello-1\n" {
		t.Fatalf("expected hello-1, got %q", got1.Line)
	}

	mu.Lock()
	buf += "hello-2\n"
	mu.Unlock()

	select {
	case got2 := <-lines:
		if got2.Line != "hello-2\n" {
			t.Fatalf("expected hello-2, got %q", got2.Line)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for delta line")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("TailFrom returned error on cancel: %v", err)
	}
}

func TestPreflightRejectsTraversalAndSymlinks(t *testing.T) {
	root := t.TempDir()
	logsDir := filepath.Join(root, "site001", "logs")
	if err := os.MkdirAll(logsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("secret\n"), 0o600)
	_ = os.Symlink(secret, filepath.Join(logsDir, "access.log"))

	if _, _, err := Preflight(context.Background(), TailOptions{SiteID: "../etc", LogFile: "access", LogsRoot: root}); err == nil {
		t.Fatal("expected traversal site id rejection")
	}
	if _, _, err := Preflight(context.Background(), TailOptions{SiteID: "site001", LogFile: "access", LogsRoot: root}); err == nil {
		t.Fatal("expected symlink rejection via os.OpenRoot")
	}
}
