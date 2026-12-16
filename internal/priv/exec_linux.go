//go:build linux

package priv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// planMu serializes privileged host plan execution so concurrent requests
// cannot interleave writes to shared OLS/systemd/sshd config files.
var planMu sync.Mutex

// requireRoot enforces that llstack-priv runs as euid 0.
func requireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("llstack-priv must run as root (euid=%d)", os.Geteuid())
	}
	return nil
}

// ExecError carries truncated stderr/stdout from a failed allowlisted binary.
type ExecError struct {
	Bin    string
	Args   []string
	Err    error
	Output string
}

func (e *ExecError) Error() string {
	return fmt.Sprintf("%s: %v: %s", e.Bin, e.Err, e.Output)
}

// atomicWriteFile writes data to a unique temp file in dst's directory and
// renames it into place, replacing any symlink instead of following it.
// If dst already exists as a regular file, its original uid/gid ownership is
// preserved (preventing root helper writes from breaking e.g. 0640 root:llstack).
func atomicWriteFile(dst string, data []byte, mode os.FileMode) error {
	clean := filepath.Clean(dst)
	// Virtual filesystems (e.g. /sys/fs/cgroup) do not support temp+rename.
	if strings.HasPrefix(clean, "/sys/") || strings.HasPrefix(clean, "/proc/") {
		return os.WriteFile(clean, data, mode)
	}
	var preserveOwner bool
	var origUID, origGID int
	if fi, err := os.Lstat(clean); err == nil && fi.Mode().IsRegular() {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			preserveOwner = true
			origUID = int(st.Uid)
			origGID = int(st.Gid)
		}
	}
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".llstack-write-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if preserveOwner && os.Geteuid() == 0 {
		if err := tmp.Chown(origUID, origGID); err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return err
	}
	tmpPath = ""
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// readRegularNoFollow reads a regular file without following a final symlink.
func readRegularNoFollow(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", p)
	}
	if limit > 0 {
		return io.ReadAll(io.LimitReader(f, limit+1))
	}
	return io.ReadAll(f)
}

// executePlan executes validated plan actions sequentially under planMu.
// All commands run from absolute binPaths with fixed PATH; a shell is NEVER used.
func executePlan(ctx context.Context, p *plan) error {
	planMu.Lock()
	defer planMu.Unlock()

	for _, a := range p.actions {
		switch a.kind {
		case actMkdir:
			mode := a.mkdirMode
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(a.mkdir, mode); err != nil {
				return fmt.Errorf("mkdir %s: %w", a.mkdir, err)
			}
		case actWrite:
			if err := atomicWriteFile(a.write.path, []byte(a.write.content), a.write.mode); err != nil {
				return fmt.Errorf("write %s: %w", a.write.path, err)
			}
		case actCopy:
			b, err := readRegularNoFollow(a.copy.src, 16<<20)
			if err != nil {
				return fmt.Errorf("copy src %s: %w", a.copy.src, err)
			}
			if err := os.MkdirAll(filepath.Dir(a.copy.dst), 0o755); err != nil {
				return fmt.Errorf("copy dst dizini %s: %w", a.copy.dst, err)
			}
			if err := atomicWriteFile(a.copy.dst, b, a.copy.mode); err != nil {
				return fmt.Errorf("copy dst %s: %w", a.copy.dst, err)
			}
		case actRemove:
			if err := os.Remove(a.remove); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove %s: %w", a.remove, err)
			}
		case actRemoveAll:
			if err := os.RemoveAll(a.removeAll); err != nil {
				return fmt.Errorf("removeall %s: %w", a.removeAll, err)
			}
		case actExec:
			cmd := exec.CommandContext(ctx, a.exec.bin, a.exec.args...)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
			if a.exec.stdin != "" {
				cmd.Stdin = strings.NewReader(a.exec.stdin)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				if a.exec.ignoreErr {
					continue
				}
				// lshttpd -t returns exit 1 on healthy configs containing WARN only;
				// genuine config errors always emit "[ERROR]".
				if a.exec.tolerateWarn && !bytes.Contains(out, []byte("[ERROR]")) {
					continue
				}
				return &ExecError{Bin: a.exec.bin, Args: a.exec.args, Err: err, Output: truncateOutput(out)}
			}
			if a.exec.failOnOutput && len(bytes.TrimSpace(out)) > 0 {
				return &ExecError{
					Bin:    a.exec.bin,
					Args:   a.exec.args,
					Err:    errors.New("command exited 0 with error output"),
					Output: truncateOutput(out),
				}
			}
		default:
			return errors.New("bilinmeyen eylem türü")
		}
	}
	return nil
}

// truncateOutput bounds command output stored in error messages.
func truncateOutput(b []byte) string {
	s := string(b)
	if len(s) > 2048 {
		s = s[:2048] + "…(kırpıldı)"
	}
	return s
}
