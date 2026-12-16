//go:build !linux

package upgrade

import (
	"fmt"
	"io"
	"os"
)

func readRootOnlyFile(p string, maxBytes int64, _ bool) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlink file %s", p)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", p, maxBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func verifyRootOwnedDir(dir string, _ bool) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing non-directory or symlink path %s", dir)
	}
	return nil
}
