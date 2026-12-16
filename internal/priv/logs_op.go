package priv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	logsReadMaxBytes     = 64 << 10 // 64 KiB max per IPC poll chunk
	logsReadDefaultBytes = 16 << 10 // 16 KiB default chunk
	logsTailDefaultBytes = 8 << 10  // 8 KiB initial tail window
)

type logsReadChunkArgs struct {
	Site      string `json:"site"`
	File      string `json:"file"`
	Offset    int64  `json:"offset"`
	MaxBytes  int    `json:"max_bytes"`
	TailBytes int    `json:"tail_bytes"`
}

// runLogsReadChunk reads a bounded byte chunk from /srv/llstack/sites/<site>/logs/{access,error}.log
// via Go's os.OpenRoot (refusing symlinks and path escapes) so the unprivileged llstack panel
// can stream live site logs without joining the OLS worker group.
func runLogsReadChunk(_ context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a logsReadChunkArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("logs.read_chunk: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, errors.New("logs.read_chunk: invalid site id")
	}
	var filename string
	switch a.File {
	case "", "access":
		filename = "access.log"
	case "error":
		filename = "error.log"
	default:
		return nil, fmt.Errorf("logs.read_chunk: invalid log file %q (allowed: access|error)", a.File)
	}

	if cfg.registry != nil {
		if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
			return nil, fmt.Errorf("logs.read_chunk: %w", err)
		}
	}

	maxBytes := a.MaxBytes
	if maxBytes <= 0 {
		maxBytes = logsReadDefaultBytes
	}
	if maxBytes > logsReadMaxBytes {
		maxBytes = logsReadMaxBytes
	}
	tailBytes := a.TailBytes
	if tailBytes < 0 {
		tailBytes = 0
	}
	if tailBytes > logsReadMaxBytes {
		tailBytes = logsReadMaxBytes
	}

	logsDir := filepath.Join(cfg.sitesRoot, a.Site, "logs")
	root, err := os.OpenRoot(logsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("logs.read_chunk: site logs directory not found: %w", err)
		}
		return nil, fmt.Errorf("logs.read_chunk: open logs root: %w", err)
	}
	defer root.Close()

	f, err := root.Open(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{
				"site":        a.Site,
				"exists":      false,
				"content":     "",
				"next_offset": int64(0),
				"size":        int64(0),
			}, nil
		}
		return nil, fmt.Errorf("logs.read_chunk: open %s: %w", filename, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("logs.read_chunk: stat %s: %w", filename, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("logs.read_chunk: refusing non-regular log file %s", filename)
	}

	size := fi.Size()
	var start int64
	switch {
	case a.Offset < 0:
		if tailBytes > 0 && size > int64(tailBytes) {
			start = size - int64(tailBytes)
		} else if tailBytes == 0 {
			start = size
		} else {
			start = 0
		}
	case a.Offset > size:
		// Log rotation truncated the file; resume from beginning of the new file.
		start = 0
	default:
		start = a.Offset
	}

	remaining := size - start
	if remaining <= 0 {
		return map[string]any{
			"site":        a.Site,
			"exists":      true,
			"content":     "",
			"next_offset": start,
			"size":        size,
		}, nil
	}

	toRead := int64(maxBytes)
	if remaining < toRead {
		toRead = remaining
	}
	buf := make([]byte, toRead)
	n, rErr := f.ReadAt(buf, start)
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return nil, fmt.Errorf("logs.read_chunk: read %s: %w", filename, rErr)
	}
	return map[string]any{
		"site":        a.Site,
		"exists":      true,
		"content":     string(buf[:n]),
		"next_offset": start + int64(n),
		"size":        size,
	}, nil
}
