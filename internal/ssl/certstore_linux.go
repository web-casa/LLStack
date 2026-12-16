//go:build linux

package ssl

import (
	"os"

	"golang.org/x/sys/unix"
)

// swapDirAtomic atomically exchanges stageDir with liveDir in a single kernel syscall
// (RENAME_EXCHANGE) so fullchain.pem and privkey.pem flip together with zero mismatch window
// and zero symlinks (preserving SELinux no-lnk_file confinement).
func swapDirAtomic(stageDir, liveDir string) error {
	if _, err := os.Stat(liveDir); os.IsNotExist(err) {
		return os.Rename(stageDir, liveDir)
	}
	return unix.Renameat2(unix.AT_FDCWD, stageDir, unix.AT_FDCWD, liveDir, unix.RENAME_EXCHANGE)
}
