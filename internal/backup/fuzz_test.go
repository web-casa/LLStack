package backup

import (
	"archive/tar"
	"strings"
	"testing"
)

func FuzzIsUnsafeRelPath(f *testing.F) {
	f.Add("index.php")
	f.Add("../etc/passwd")
	f.Add("0/..")
	f.Add("/etc/shadow")
	f.Add("C:/Windows/System32")
	f.Add("a\\b\\c")
	f.Add("foo\x00bar")
	f.Add("")

	f.Fuzz(func(t *testing.T, p string) {
		unsafe := isUnsafeRelPath(p)
		if !unsafe {
			if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") {
				t.Fatalf("isUnsafeRelPath(%q) returned false for clearly unsafe path", p)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					t.Fatalf("isUnsafeRelPath(%q) returned false for .. segment", p)
				}
			}
		}
	})
}

func FuzzValidateTarEntryPath(f *testing.F) {
	f.Add("wp-content/uploads/a.jpg", int64(0o644), byte(tar.TypeReg))
	f.Add("../escape", int64(0o644), byte(tar.TypeReg))
	f.Add("link", int64(0o777), byte(tar.TypeSymlink))
	f.Add("suid", int64(0o4755), byte(tar.TypeReg))

	f.Fuzz(func(t *testing.T, name string, mode int64, tf byte) {
		hdr := &tar.Header{Name: name, Mode: mode, Typeflag: tf}
		err := validateTarEntryPath(hdr)
		if err == nil {
			if tf == tar.TypeSymlink || tf == tar.TypeLink {
				t.Fatalf("accepted symlink/hardlink entry %q", name)
			}
			if mode&0o6000 != 0 {
				t.Fatalf("accepted setuid/setgid mode %04o for %q", mode, name)
			}
			if isUnsafeRelPath(name) {
				t.Fatalf("accepted unsafe path %q", name)
			}
		}
	})
}
