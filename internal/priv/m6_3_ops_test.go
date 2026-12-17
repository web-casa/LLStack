package priv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunSiteHtpasswdSyncAndRemove(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "authsite", "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.sitesRoot = sitesRoot

	// Valid sync
	raw, _ := json.Marshal(map[string]any{
		"site": "authsite",
		"entries": []map[string]string{
			{"username": "alice", "hash": "$apr1$12345678$abcdefghij1234567890ab"},
		},
	})
	res, err := runSiteHtpasswdSync(context.Background(), cfg, raw)
	if err != nil {
		t.Fatalf("htpasswd sync failed: %v", err)
	}
	if res["count"] != 1 {
		t.Fatalf("expected count 1, got %v", res["count"])
	}
	htPath := filepath.Join(sitesRoot, "authsite", "auth", ".htpasswd")
	content, err := os.ReadFile(htPath)
	if err != nil {
		t.Fatalf("expected htpasswd at %s: %v", htPath, err)
	}
	if !strings.Contains(string(content), "alice:$apr1$12345678$") {
		t.Fatalf("unexpected htpasswd content: %s", content)
	}

	// Reject bad username injection
	badRaw, _ := json.Marshal(map[string]any{
		"site": "authsite",
		"entries": []map[string]string{
			{"username": "alice:root", "hash": "$apr1$12345678$abcdefghij1234567890ab"},
		},
	})
	if _, err := runSiteHtpasswdSync(context.Background(), cfg, badRaw); err == nil {
		t.Fatal("expected colon username injection to be rejected")
	}

	// Empty entries removes .htpasswd cleanly
	emptyRaw, _ := json.Marshal(map[string]any{"site": "authsite", "entries": []any{}})
	if _, err := runSiteHtpasswdSync(context.Background(), cfg, emptyRaw); err != nil {
		t.Fatalf("empty sync failed: %v", err)
	}
	if _, err := os.Stat(htPath); !os.IsNotExist(err) {
		t.Fatalf("expected .htpasswd removed after empty sync, got err=%v", err)
	}
}

func TestRunFileChmodRejectsSpecialBitsAndSymlinks(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "chmodsite", "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	fPath := filepath.Join(home, "index.php")
	if err := os.WriteFile(fPath, []byte("<?php echo 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(home, "escape")
	if err := os.Symlink("/etc/passwd", linkPath); err != nil {
		t.Fatal(err)
	}

	cfg := testCfg()
	cfg.sitesRoot = sitesRoot

	// 1. Valid 0644 succeeds
	raw, _ := json.Marshal(map[string]any{"site": "chmodsite", "path": "index.php", "mode": "0644"})
	if _, err := runFileChmod(context.Background(), cfg, raw); err != nil {
		t.Fatalf("valid chmod 0644 failed: %v", err)
	}
	fi, _ := os.Stat(fPath)
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected perm 0644, got %o", fi.Mode().Perm())
	}

	// 2. Reject setuid/setgid/sticky bits
	for _, badMode := range []string{"4755", "2755", "1777", "7777"} {
		badRaw, _ := json.Marshal(map[string]any{"site": "chmodsite", "path": "index.php", "mode": badMode})
		if _, err := runFileChmod(context.Background(), cfg, badRaw); err == nil {
			t.Fatalf("expected special mode %s to be rejected", badMode)
		}
	}

	// 3. Reject symlink target
	symRaw, _ := json.Marshal(map[string]any{"site": "chmodsite", "path": "escape", "mode": "0644"})
	if _, err := runFileChmod(context.Background(), cfg, symRaw); err == nil {
		t.Fatal("expected symlink chmod to be rejected")
	}
}

func TestParsePHPExtensionsOutput(t *testing.T) {
	raw := `
[PHP Modules]
Zend OPcache
bcmath
Core
curl
bcmath

[Zend Modules]
Zend OPcache
Usage: php [options] [-f] <file> [--] [args...]
  -a               Run interactively
`
	got := parsePHPExtensionsOutput(raw)
	want := []string{"bcmath", "Core", "curl", "Zend OPcache"}
	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: expected %q, got %q (all=%v)", i, want[i], got[i], got)
		}
	}
}
