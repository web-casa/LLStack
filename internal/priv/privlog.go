package priv

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// privLog is the append-only privileged audit log:
// stored in root-owned directory (0750 root:llstack) with file mode 0640 root:llstack
// so the unprivileged panel can read if needed but can NEVER unlink, replace, or write it.
type privLog struct {
	mu sync.Mutex
	f  *os.File
}

func openPrivLog(path string, panelGID uint32) (*privLog, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("priv log dizini %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		if err := os.Chmod(dir, 0o750); err != nil {
			return nil, fmt.Errorf("priv log dir chmod %s: %w", dir, err)
		}
		if err := os.Chown(dir, 0, int(panelGID)); err != nil {
			return nil, fmt.Errorf("priv log dir chown %s: %w", dir, err)
		}
	}
	f, err := openAppendNoFollow(path, 0o640)
	if err != nil {
		return nil, fmt.Errorf("priv log açılamadı: %w", err)
	}
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return nil, err
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		if err := f.Chown(0, int(panelGID)); err != nil {
			f.Close()
			return nil, err
		}
	}
	return &privLog{f: f}, nil
}

func (l *privLog) write(entry map[string]any) error {
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return l.f.Sync()
}

func (l *privLog) close() error { return l.f.Close() }
