//go:build linux

package priv

import (
	"net"
	"os"
	"syscall"
)

// isUnixListeningSocket verifies that fd is a listening AF_UNIX SOCK_STREAM socket.
func isUnixListeningSocket(fd int) bool {
	domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
	if err != nil || domain != syscall.AF_UNIX {
		return false
	}
	sockType, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || sockType != syscall.SOCK_STREAM {
		return false
	}
	accepting, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	return err == nil && accepting == 1
}

// systemdListener inherits a listening Unix stream socket from systemd socket
// activation via either:
//  1. StandardInput=socket + Accept=no (fd 0)
//  2. sd_listen_fds protocol: LISTEN_FDS=1 + LISTEN_PID=self (fd 3)
//
// Only verified listening AF_UNIX SOCK_STREAM descriptors are accepted.
func systemdListener() (net.Listener, bool) {
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if isUnixListeningSocket(0) {
			if ln, ok := fileListener(0, "systemd-stdin"); ok {
				return ln, true
			}
		}
	}
	if sdListenEnabled() {
		if isUnixListeningSocket(3) {
			if ln, ok := fileListener(3, "systemd-fd3"); ok {
				return ln, true
			}
		}
	}
	return nil, false
}

// fileListener wraps fd in a net.Listener and immediately closes the original fd
// so child processes cannot inherit the listening socket.
func fileListener(fd uintptr, name string) (net.Listener, bool) {
	f := os.NewFile(fd, name)
	ln, err := net.FileListener(f)
	if err != nil {
		f.Close()
		return nil, false
	}
	f.Close()
	return ln, true
}
