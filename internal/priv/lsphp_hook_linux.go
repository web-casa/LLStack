//go:build linux

package priv

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// lsphpSockReady applies 0750/0660 www-<site>:<workerGroup> to the site's LSAPI
// socket directory and socket using descriptor-bound syscalls (O_NOFOLLOW + Fstat
// + Fchown/Fchmod/O_PATH /proc/self/fd) to eliminate Lstat->Chmod TOCTOU races.
func lsphpSockReady(siteID, workerGroup, runDir string, timeout time.Duration, skipChown bool) error {
	if !reHookSiteID.MatchString(siteID) {
		return fmt.Errorf("invalid site id %q", siteID)
	}
	if !reHookGroup.MatchString(workerGroup) {
		return fmt.Errorf("invalid worker group %q", workerGroup)
	}
	if timeout <= 0 || timeout > 30*time.Second {
		return errors.New("timeout must be between 1ms and 30s")
	}

	uid, gid, err := lookupHookOwner(siteID, workerGroup, skipChown)
	if err != nil {
		return err
	}

	sockDir := filepath.Join(filepath.Clean(runDir), siteID)
	dirFD, err := unix.Open(sockDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open socket dir %s (no-follow): %w", sockDir, err)
	}
	defer unix.Close(dirFD)

	if !skipChown {
		if err := unix.Fchown(dirFD, uid, gid); err != nil {
			return fmt.Errorf("fchown socket dir %s: %w", sockDir, err)
		}
	}
	if err := unix.Fchmod(dirFD, 0o750); err != nil {
		return fmt.Errorf("fchmod socket dir %s: %w", sockDir, err)
	}

	deadline := time.Now().Add(timeout)
	for {
		sockFD, err := unix.Openat(dirFD, "lsphp.sock", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			err = applySocketPermsFD(sockFD, uid, gid, skipChown)
			_ = unix.Close(sockFD)
			if err != nil {
				return fmt.Errorf("lsphp.sock in %s: %w", sockDir, err)
			}
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing symlink at %s/lsphp.sock", sockDir)
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("openat lsphp.sock in %s: %w", sockDir, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s/lsphp.sock", timeout, sockDir)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func applySocketPermsFD(sockFD, uid, gid int, skipChown bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(sockFD, &st); err != nil {
		return fmt.Errorf("fstat socket: %w", err)
	}
	if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
		return errors.New("refusing symlink")
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFSOCK {
		return fmt.Errorf("expected Unix socket, got mode 0%o", st.Mode)
	}
	if !skipChown {
		if err := unix.Fchownat(sockFD, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
			return fmt.Errorf("fchownat socket: %w", err)
		}
	}
	procPath := "/proc/self/fd/" + strconv.Itoa(sockFD)
	if err := unix.Chmod(procPath, 0o660); err != nil {
		return fmt.Errorf("chmod socket via %s: %w", procPath, err)
	}
	return nil
}
