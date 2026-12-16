//go:build linux

package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const maxCABundleBytes = 1 << 20 // 1 MiB

// allowNonRootCABundleForTest is ONLY flipped inside package-local unit tests running as non-root.
var allowNonRootCABundleForTest bool

// validateRootOwnedCABundle verifies an ACME custom CA PEM bundle via single-fd O_NOFOLLOW + fstat
// so an unprivileged compromised panel process can never tamper with or symlink-swap its own trust anchor.
func validateRootOwnedCABundle(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("must be an absolute path: %q", p)
	}
	clean := filepath.Clean(p)
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing symlink CA bundle %s", clean)
		}
		return fmt.Errorf("open %s: %w", clean, err)
	}
	f := os.NewFile(uintptr(fd), clean)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat %s: %w", clean, err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return fmt.Errorf("refusing non-regular file %s", clean)
	}
	if !allowNonRootCABundleForTest && st.Uid != 0 {
		return fmt.Errorf("must be owned by root (uid 0), got uid=%d for %s", st.Uid, clean)
	}
	if (st.Mode & 0o022) != 0 {
		return fmt.Errorf("must not be group/world writable (mode=%04o) for %s", st.Mode&0o777, clean)
	}
	if st.Size <= 0 || st.Size > maxCABundleBytes {
		return fmt.Errorf("invalid CA bundle size %d bytes (expected 1..%d) for %s", st.Size, maxCABundleBytes, clean)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", clean, err)
	}
	if len(raw) > maxCABundleBytes {
		return fmt.Errorf("CA bundle exceeds %d bytes: %s", maxCABundleBytes, clean)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return fmt.Errorf("no valid PEM X.509 certificates found in %s", clean)
	}
	return nil
}
