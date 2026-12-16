//go:build linux

package priv

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFileWorkerOSRootAdversarialSuite(t *testing.T) {
	base := t.TempDir()
	outsideFile := filepath.Join(base, "secret-outside.txt")
	if err := os.WriteFile(outsideFile, []byte("TOP-SECRET-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(base, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "host.conf"), []byte("host-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	sitesRoot := filepath.Join(base, "sites")
	siteHome := filepath.Join(sitesRoot, "site001", "home")
	if err := os.MkdirAll(filepath.Join(siteHome, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteHome, "hello.txt"), []byte("hello-world"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Plant adversarial symlinks inside siteHome targeting outside files/dirs.
	if err := os.Symlink(outsideFile, filepath.Join(siteHome, "escape-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(siteHome, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(base, "should-never-be-created.txt")
	if err := os.Symlink(danglingTarget, filepath.Join(siteHome, "dangling-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../secret-outside.txt", filepath.Join(siteHome, "sub", "rel-escape")); err != nil {
		t.Fatal(err)
	}

	w := &fileWorker{sitesRoot: sitesRoot}

	// 1. Traversal attempts ("../", absolute paths, NUL/control bytes) MUST be blocked.
	for _, bad := range []string{
		"../secret-outside.txt",
		"../../secret-outside.txt",
		"sub/../../../secret-outside.txt",
		"/etc/passwd",
		"hello.txt\x00.png",
		"hello\nworld",
	} {
		if _, err := w.doRead("site001", bad, 0, 1024); err == nil {
			t.Errorf("doRead allowed traversal/bad path %q", bad)
		}
		if _, err := w.doWriteBytes("site001", bad, 0, []byte("pwn")); err == nil {
			t.Errorf("doWrite allowed traversal/bad path %q", bad)
		}
		if _, err := w.doStat("site001", bad); err == nil {
			t.Errorf("doStat allowed traversal/bad path %q", bad)
		}
		if _, err := w.doRemove("site001", bad); err == nil {
			t.Errorf("doRemove allowed traversal/bad path %q", bad)
		}
	}

	// 2. Escaping symlinks (absolute, relative, directory, dangling) MUST be blocked by os.Root.
	for _, link := range []string{"escape-file", "escape-dir/host.conf", "sub/rel-escape"} {
		if _, err := w.doRead("site001", link, 0, 1024); err == nil {
			t.Errorf("doRead followed escaping symlink %q", link)
		}
		if _, err := w.doStat("site001", link); err == nil {
			t.Errorf("doStat followed escaping symlink %q", link)
		}
	}
	if _, err := w.doList("site001", "escape-dir"); err == nil {
		t.Error("doList followed escaping directory symlink")
	}
	if _, err := w.doWriteBytes("site001", "escape-file", 0, []byte("overwrite")); err == nil {
		t.Error("doWrite overwrote escaping symlink target")
	}
	if _, err := w.doWriteBytes("site001", "escape-file", 1, []byte("append")); err == nil {
		t.Error("doWrite(offset>0) wrote through escaping symlink")
	}
	if _, err := w.doWriteBytes("site001", "dangling-link", 0, []byte("create-outside")); err == nil {
		t.Error("doWrite wrote through dangling symlink")
	}
	if _, err := os.Stat(danglingTarget); err == nil {
		t.Fatal("dangling symlink target was created outside site root!")
	}
	// Verify outsideFile was never modified.
	gotOutside, _ := os.ReadFile(outsideFile)
	if string(gotOutside) != "TOP-SECRET-DATA" {
		t.Fatalf("outside file was modified: %q", string(gotOutside))
	}

	// 3. Cannot create escaping symlinks or delete/rename site root.
	if _, err := w.doSymlink("site001", "/etc/passwd", "bad-link"); err == nil {
		t.Error("doSymlink allowed absolute target")
	}
	if _, err := w.doSymlink("site001", "../../secret-outside.txt", "bad-rel"); err == nil {
		t.Error("doSymlink allowed escaping relative target")
	}
	if _, err := w.doRemove("site001", "."); err == nil {
		t.Error("doRemove allowed deleting site root '.'")
	}
	if _, err := w.doRename("site001", "hello.txt", "../escaped.txt"); err == nil {
		t.Error("doRename allowed renaming outside site root")
	}

	// 4. Legitimate in-root operations succeed cleanly.
	if _, err := w.doMkdir("site001", "nested/a/b"); err != nil {
		t.Fatalf("doMkdir: %v", err)
	}
	if _, err := w.doWriteBytes("site001", "nested/a/b/data.txt", 0, []byte("hello ")); err != nil {
		t.Fatalf("doWriteBytes: %v", err)
	}
	if _, err := w.doWriteBytes("site001", "nested/a/b/data.txt", 6, []byte("os.Root!")); err != nil {
		t.Fatalf("doWriteBytes append: %v", err)
	}
	readRes, err := w.doRead("site001", "nested/a/b/data.txt", 0, 1024)
	if err != nil {
		t.Fatalf("doRead: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(readRes["content_b64"].(string))
	if string(raw) != "hello os.Root!" {
		t.Fatalf("read mismatch: got %q", string(raw))
	}
	if _, err := w.doRename("site001", "nested/a/b/data.txt", "nested/a/b/renamed.txt"); err != nil {
		t.Fatalf("doRename: %v", err)
	}
	listRes, err := w.doList("site001", "nested/a/b")
	if err != nil {
		t.Fatalf("doList: %v", err)
	}
	entries := listRes["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["name"] != "renamed.txt" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if _, err := w.doSymlink("site001", "hello.txt", "good-link.txt"); err != nil {
		t.Fatalf("in-root relative symlink failed: %v", err)
	}
	linkRead, err := w.doRead("site001", "good-link.txt", 0, 1024)
	if err != nil {
		t.Fatalf("reading valid in-root symlink failed: %v", err)
	}
	linkRaw, _ := base64.StdEncoding.DecodeString(linkRead["content_b64"].(string))
	if !strings.Contains(string(linkRaw), "hello-world") {
		t.Fatalf("unexpected symlink content: %q", string(linkRaw))
	}
	// Subdirectory symlink to root-level target must compute link-dir-relative path (../hello.txt).
	if _, err := w.doSymlink("site001", "hello.txt", "nested/sub-link.txt"); err != nil {
		t.Fatalf("subdir relative symlink failed: %v", err)
	}
	subLinkRead, err := w.doRead("site001", "nested/sub-link.txt", 0, 1024)
	if err != nil {
		t.Fatalf("reading subdir symlink failed: %v", err)
	}
	subLinkRaw, _ := base64.StdEncoding.DecodeString(subLinkRead["content_b64"].(string))
	if !strings.Contains(string(subLinkRaw), "hello-world") {
		t.Fatalf("unexpected subdir symlink content: %q", string(subLinkRaw))
	}
	// offset>0 write over symlink must also be refused.
	if _, err := w.doWriteBytes("site001", "good-link.txt", 2, []byte("xx")); err == nil {
		t.Error("doWriteBytes offset>0 allowed writing through symlink")
	}
	// FIFO non-regular file must be rejected before open (prevents worker hang).
	fifoPath := filepath.Join(siteHome, "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
		if _, err := w.doRead("site001", "hang.fifo", 0, 64); err == nil {
			t.Error("doRead allowed reading FIFO special file")
		}
		_ = os.Remove(fifoPath)
	}
	if _, err := w.doRemove("site001", "nested"); err != nil {
		t.Fatalf("doRemove: %v", err)
	}
}
