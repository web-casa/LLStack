//go:build !linux

package config

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
)

const maxCABundleBytes = 1 << 20 // 1 MiB

var allowNonRootCABundleForTest bool

func validateRootOwnedCABundle(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("must be an absolute path: %q", p)
	}
	clean := filepath.Clean(p)
	fi, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("stat %s: %w", clean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular file %s", clean)
	}
	if fi.Size() <= 0 || fi.Size() > maxCABundleBytes {
		return fmt.Errorf("invalid CA bundle size %d bytes", fi.Size())
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return fmt.Errorf("read %s: %w", clean, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return fmt.Errorf("no valid PEM X.509 certificates found in %s", clean)
	}
	return nil
}
