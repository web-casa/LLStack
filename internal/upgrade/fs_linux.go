//go:build linux

package upgrade

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// readRootOnlyFile opens p atomically with O_NOFOLLOW|O_CLOEXEC and verifies on the
// opened fd (zero TOCTOU) that it is a regular file owned by root (UID 0), has no
// group/other permission bits set (mode & 0077 == 0), and fits within maxBytes.
func readRootOnlyFile(p string, maxBytes int64, requireRootOwner bool) ([]byte, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %s: %w", p, err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, fmt.Errorf("refusing non-regular file %s", p)
	}
	if requireRootOwner && st.Uid != 0 {
		return nil, fmt.Errorf("refusing non-root owned file %s (uid=%d)", p, st.Uid)
	}
	if (st.Mode & 0o077) != 0 {
		return nil, fmt.Errorf("refusing overly permissive file %s (mode=%04o, require 0600)", p, st.Mode&0o777)
	}
	if st.Size > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", p, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeded %d byte limit during read", p, maxBytes)
	}
	return data, nil
}

// verifyRootOwnedDir validates via Lstat that dir is a real directory (not a symlink),
// owned by UID 0 (when requireRootOwner is true), and not writable by group or others.
func verifyRootOwnedDir(dir string, requireRootOwner bool) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing non-directory or symlink path %s", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if requireRootOwner && st.Uid != 0 {
			return fmt.Errorf("directory %s must be owned by root (uid=%d)", dir, st.Uid)
		}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %s must not be group/world writable (mode=%04o)", dir, fi.Mode().Perm())
	}
	return nil
}
