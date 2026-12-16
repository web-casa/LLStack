package fm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFileServiceSearchDownloadAndChmod(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "fmtest", "home")
	if err := os.MkdirAll(filepath.Join(home, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "sub", "hello.txt")
	if err := os.WriteFile(target, []byte("llstack-m63"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := New(NewLocalBackend(), nil, filepath.ToSlash(sitesRoot))
	ctx := context.Background()

	// Search
	hits, err := svc.Search(ctx, "fmtest", "", "hello")
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "sub/hello.txt" {
		t.Fatalf("unexpected search hits: %+v", hits)
	}

	// Download
	data, name, err := svc.ReadDownload(ctx, "fmtest", "sub/hello.txt")
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if name != "hello.txt" || string(data) != "llstack-m63" {
		t.Fatalf("unexpected download result: %q %q", name, string(data))
	}

	// Chmod valid & invalid special bits
	if err := svc.ChmodLocal(ctx, "fmtest", "sub/hello.txt", "0644"); err != nil {
		t.Fatalf("chmod 0644 failed: %v", err)
	}
	if err := svc.ChmodLocal(ctx, "fmtest", "sub/hello.txt", "4755"); err == nil {
		t.Fatal("expected chmod 4755 to be rejected")
	}
}
