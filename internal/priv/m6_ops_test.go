package priv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunLSCachePurgeCleansFilesAndIgnoresSymlinkEscape(t *testing.T) {
	sitesRoot := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	cacheDir := filepath.Join(sitesRoot, "demo", "cache")
	subDir := filepath.Join(cacheDir, "a", "b")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "page.cache"), []byte("cached-html"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Symlink inside cache pointing outside must be removed as a link without touching target.
	if err := os.Symlink(outsideFile, filepath.Join(cacheDir, "escape.link")); err != nil {
		t.Fatal(err)
	}

	cfg := testCfg()
	cfg.sitesRoot = sitesRoot

	raw, _ := json.Marshal(map[string]any{"site": "demo"})
	res, err := runLSCachePurge(context.Background(), cfg, raw)
	if err != nil {
		t.Fatalf("runLSCachePurge failed: %v", err)
	}
	if res["purged_files"].(int) != 2 {
		t.Fatalf("expected 2 purged entries (file + symlink), got %v", res["purged_files"])
	}
	// Verify outside file is untouched!
	if b, err := os.ReadFile(outsideFile); err != nil || string(b) != "keep-me" {
		t.Fatalf("outside file was modified or deleted: err=%v data=%q", err, string(b))
	}
	// Verify cache dir itself still exists and is empty.
	ents, err := os.ReadDir(cacheDir)
	if err != nil || len(ents) != 0 {
		t.Fatalf("expected empty cache dir, got ents=%v err=%v", ents, err)
	}
}

func TestRunLSCachePurgeRejectsSymlinkedCacheDir(t *testing.T) {
	sitesRoot := t.TempDir()
	outsideDir := t.TempDir()
	siteDir := filepath.Join(sitesRoot, "demo")
	if err := os.MkdirAll(siteDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(siteDir, "cache")); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.sitesRoot = sitesRoot
	raw, _ := json.Marshal(map[string]any{"site": "demo"})
	if _, err := runLSCachePurge(context.Background(), cfg, raw); err == nil {
		t.Fatal("expected symlinked cache dir to be rejected")
	}
}

func TestParseDNFCheckUpdateLine(t *testing.T) {
	out := `
Last metadata expiration check: 0:12:01 ago on Thu 17 Dec 2026.

llstack.x86_64                    2.0.1-1.el10                    llstack-stable
`
	ver, repo := parseDNFCheckUpdateLine(out, "llstack")
	if ver != "2.0.1-1.el10" || repo != "llstack-stable" {
		t.Fatalf("unexpected parse result: ver=%q repo=%q", ver, repo)
	}
}
