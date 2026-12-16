package fm

import (
	"context"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
)

const (
	maxSearchDepth   = 8
	maxSearchResults = 200
	maxDownloadBytes = 32 << 20 // 32 MiB bounded download
)

// Search performs a bounded recursive filename substring search inside a site's home directory.
func (s *FileService) Search(ctx context.Context, siteID, relDir, query string) ([]Entry, error) {
	if err := s.allow("list"); err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return []Entry{}, nil
	}
	if len(q) > 128 {
		return nil, fmt.Errorf("search query too long")
	}
	absStart, err := s.resolveAbs(ctx, siteID, relDir)
	if err != nil {
		return nil, err
	}
	results := []Entry{}
	var walk func(curRel, curAbs string, depth int) error
	walk = func(curRel, curAbs string, depth int) error {
		if depth > maxSearchDepth || len(results) >= maxSearchResults {
			return nil
		}
		entries, err := s.backend.ListDir(ctx, curAbs)
		if err != nil {
			return nil // skip unreadable subdirectories gracefully
		}
		for _, e := range entries {
			if len(results) >= maxSearchResults {
				return nil
			}
			if e.Type()&os.ModeSymlink != 0 {
				continue // never traverse symlinks
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			name := e.Name()
			childRel := path.Join(curRel, name)
			if strings.Contains(strings.ToLower(name), q) {
				results = append(results, Entry{
					Name:    name,
					Path:    childRel,
					Size:    info.Size(),
					Mode:    info.Mode(),
					ModTime: info.ModTime().UTC(),
					IsDir:   info.IsDir(),
				})
			}
			if info.IsDir() {
				_ = walk(childRel, path.Join(curAbs, name), depth+1)
			}
		}
		return nil
	}
	_ = walk(relDir, absStart, 0)
	return results, nil
}

// ReadDownload safely reads a bounded file (<= 32 MiB) for attachment download.
func (s *FileService) ReadDownload(ctx context.Context, siteID, relPath string) ([]byte, string, error) {
	if err := s.allow("read"); err != nil {
		return nil, "", err
	}
	abs, err := s.resolveAbs(ctx, siteID, relPath)
	if err != nil {
		return nil, "", err
	}
	info, err := s.backend.Stat(ctx, abs)
	if err != nil {
		return nil, "", err
	}
	if info.IsDir() {
		return nil, "", fmt.Errorf("cannot download directory; create an archive first")
	}
	if info.Size() > maxDownloadBytes {
		return nil, "", fmt.Errorf("file exceeds download limit (%d MiB)", maxDownloadBytes>>20)
	}
	data, err := s.backend.ReadFile(ctx, abs, maxDownloadBytes)
	if err != nil {
		return nil, "", err
	}
	s.auditEvent(ctx, siteID, "download", relPath, "success", map[string]any{"bytes": len(data)})
	return data, path.Base(abs), nil
}

// ValidateOctalMode validates that modeStr is a standard permission mode (0000..0777)
// without setuid/setgid/sticky bits.
func ValidateOctalMode(modeStr string) (os.FileMode, error) {
	m := strings.TrimSpace(modeStr)
	if len(m) < 3 || len(m) > 4 {
		return 0, fmt.Errorf("mode must be 3 or 4 octal digits (0000..0777)")
	}
	val, err := strconv.ParseUint(m, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid octal mode: %q", modeStr)
	}
	if val > 0o777 {
		return 0, fmt.Errorf("special mode bits (setuid/setgid/sticky) are forbidden")
	}
	return os.FileMode(val), nil
}

// ChmodLocal changes file permissions on the local backend (for non-priv tests) using os.OpenRoot
// to eliminate Lstat->Chmod TOCTOU; production handlers prefer priv file.chmod when Priv is configured.
func (s *FileService) ChmodLocal(ctx context.Context, siteID, relPath, modeStr string) error {
	if err := s.allow("write"); err != nil {
		return err
	}
	mode, err := ValidateOctalMode(modeStr)
	if err != nil {
		return err
	}
	homeAbs, err := s.resolveAbs(ctx, siteID, "")
	if err != nil {
		return err
	}
	rel := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(relPath)), "/")
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		return fmt.Errorf("invalid target path %q", relPath)
	}
	root, err := os.OpenRoot(homeAbs)
	if err != nil {
		return err
	}
	defer root.Close()
	fi, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to chmod symlink")
	}
	if err := root.Chmod(rel, mode); err != nil {
		return err
	}
	s.auditEvent(ctx, siteID, "chmod", relPath, "success", map[string]any{"mode": fmt.Sprintf("%04o", mode)})
	return nil
}
