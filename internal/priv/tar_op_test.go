//go:build linux

package priv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestValidateTarOpArgs(t *testing.T) {
	if _, err := validateTarOpArgs(json.RawMessage(`{"site":"site01","stage_name":"../etc/passwd"}`)); err == nil {
		t.Fatal("expected traversal stage_name to fail")
	}
	if _, err := validateTarOpArgs(json.RawMessage(`{"site":"site01","stage_name":"sub/file.tar"}`)); err == nil {
		t.Fatal("expected slash stage_name to fail")
	}
	if _, err := validateTarOpArgs(json.RawMessage(`{"site":"../root","stage_name":"ok.tar"}`)); err == nil {
		t.Fatal("expected invalid site id to fail")
	}
	got, err := validateTarOpArgs(json.RawMessage(`{"site":"site01","stage_name":"wp-install-123.tar.gz","gzip":true}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Gzip || got.MaxFiles != defaultTarOpMaxFiles {
		t.Fatalf("unexpected defaults: %+v", got)
	}
}

func TestWorkerTarExtractAndPackRoundtrip(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "site01", "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build a valid gzip tar archive containing nested dirs and files.
	var srcBuf bytes.Buffer
	gz := gzip.NewWriter(&srcBuf)
	tw := tar.NewWriter(gz)
	entries := map[string]string{
		"index.php":                "<?php echo 'hello'; ?>",
		"wp-content/uploads/a.txt": "payload-data",
	}
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	w := &fileWorker{sitesRoot: sitesRoot}
	res, err := w.doTarExtract("site01", 100, 1<<20, true, bytes.NewReader(srcBuf.Bytes()))
	if err != nil {
		t.Fatalf("doTarExtract: %v", err)
	}
	if res["files"].(int) != 2 {
		t.Fatalf("expected 2 extracted entries, got %v", res["files"])
	}
	raw, err := os.ReadFile(filepath.Join(home, "wp-content/uploads/a.txt"))
	if err != nil || string(raw) != "payload-data" {
		t.Fatalf("extracted content mismatch: %q err=%v", string(raw), err)
	}

	// Plant a symlink pointing outside home — doTarPack MUST skip it safely!
	_ = os.Symlink("/etc/passwd", filepath.Join(home, "evil_link"))

	var packed bytes.Buffer
	packRes, err := w.doTarPack("site01", 100, 1<<20, &packed)
	if err != nil {
		t.Fatalf("doTarPack: %v", err)
	}
	if packRes["files"].(int) < 2 {
		t.Fatalf("expected packed files >= 2, got %v", packRes["files"])
	}

	// Verify packed stream contains our files and NEVER contains evil_link.
	gr, err := gzip.NewReader(bytes.NewReader(packed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	seen := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(hdr.Name, "evil_link") {
			t.Fatalf("symlink should have been skipped in pack: %s", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, _ := io.ReadAll(tr)
			seen[hdr.Name] = string(b)
		}
	}
	for k, v := range entries {
		if seen[k] != v {
			t.Fatalf("packed entry %s = %q, want %q", k, seen[k], v)
		}
	}
}

func TestWorkerTarExtractBlocksTraversalAndSymlinks(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "site01", "home")
	_ = os.MkdirAll(home, 0o755)
	w := &fileWorker{sitesRoot: sitesRoot}

	cases := []struct {
		name string
		hdr  tar.Header
	}{
		{"dotdot", tar.Header{Name: "a/../../etc/evil", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}},
		{"abs", tar.Header{Name: "/etc/evil", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}},
		{"symlink", tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink, Mode: 0o777}},
		{"setuid", tar.Header{Name: "suid", Typeflag: tar.TypeReg, Mode: 0o4755, Size: 1}},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tc.hdr)
		if tc.hdr.Size > 0 {
			_, _ = tw.Write([]byte("x"))
		}
		_ = tw.Close()
		if _, err := w.doTarExtract("site01", 100, 1<<20, false, bytes.NewReader(buf.Bytes())); err == nil {
			t.Fatalf("case %s: expected error, got nil", tc.name)
		}
	}
}

func TestWorkerTarExtractIgnoresStrictDaemonUmask0077(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "site01", "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "wp-content/uploads/pic.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("ok"))
	_ = tw.WriteHeader(&tar.Header{Name: "wp-config.php", Mode: 0o640, Size: 5, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("<?php"))
	_ = tw.Close()

	prev := syscall.Umask(0o077)
	defer syscall.Umask(prev)

	w := &fileWorker{sitesRoot: sitesRoot}
	if _, err := w.doTarExtract("site01", 100, 1<<20, false, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("doTarExtract under umask 0077: %v", err)
	}
	di, err := os.Stat(filepath.Join(home, "wp-content/uploads"))
	if err != nil || di.Mode().Perm() != 0o755 {
		t.Fatalf("uploads dir mode = %o, want 0755 (err=%v)", di.Mode().Perm(), err)
	}
	fi, err := os.Stat(filepath.Join(home, "wp-content/uploads/pic.txt"))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("static file mode = %o, want 0644 (err=%v)", fi.Mode().Perm(), err)
	}
	cfg, err := os.Stat(filepath.Join(home, "wp-config.php"))
	if err != nil || cfg.Mode().Perm() != 0o640 {
		t.Fatalf("wp-config.php mode = %o, want 0640 (err=%v)", cfg.Mode().Perm(), err)
	}
}

func TestWorkerTarExtractOverReadOnlyFilesAndDirs(t *testing.T) {
	sitesRoot := t.TempDir()
	home := filepath.Join(sitesRoot, "site01", "home")
	sitesDefault := filepath.Join(home, "sites", "default")
	vendorDir := filepath.Join(home, "vendor")
	if err := os.MkdirAll(sitesDefault, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(sitesDefault, "settings.php")
	htaccessPath := filepath.Join(vendorDir, ".htaccess")
	if err := os.WriteFile(settingsPath, []byte("old-settings"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(htaccessPath, []byte("old-htaccess"), 0o444); err != nil {
		t.Fatal(err)
	}
	// Mimic Drupal 11 read-only sites/default directory hardening (0555).
	if err := os.Chmod(sitesDefault, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(sitesDefault, 0o755)
		_ = os.Chmod(settingsPath, 0o644)
		_ = os.Chmod(htaccessPath, 0o644)
	})

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "sites/default/", Mode: 0o555, Typeflag: tar.TypeDir})
	_ = tw.WriteHeader(&tar.Header{Name: "sites/default/settings.php", Mode: 0o444, Size: int64(len("restored-settings")), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("restored-settings"))
	_ = tw.WriteHeader(&tar.Header{Name: "vendor/.htaccess", Mode: 0o444, Size: int64(len("restored-htaccess")), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("restored-htaccess"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	w := &fileWorker{sitesRoot: sitesRoot}
	if _, err := w.doTarExtract("site01", 100, 1<<20, false, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("doTarExtract over read-only Drupal layout failed: %v", err)
	}

	gotSet, err := os.ReadFile(settingsPath)
	if err != nil || string(gotSet) != "restored-settings" {
		t.Fatalf("settings.php = %q (err=%v), want restored-settings", string(gotSet), err)
	}
	gotHt, err := os.ReadFile(htaccessPath)
	if err != nil || string(gotHt) != "restored-htaccess" {
		t.Fatalf("vendor/.htaccess = %q (err=%v), want restored-htaccess", string(gotHt), err)
	}
	di, err := os.Stat(sitesDefault)
	if err != nil || di.Mode().Perm() != 0o555 {
		t.Fatalf("sites/default mode = %o, want preserved 0555 (err=%v)", di.Mode().Perm(), err)
	}
	si, err := os.Stat(settingsPath)
	if err != nil || si.Mode().Perm() != 0o444 {
		t.Fatalf("settings.php mode = %o, want preserved 0444 (err=%v)", si.Mode().Perm(), err)
	}
}
