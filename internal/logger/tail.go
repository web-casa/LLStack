// Package logger streams site access/error logs for SSE live tailing.
// In production, log reads proxy through llstack-priv (logs.read_chunk) so the
// unprivileged panel daemon never needs OLS worker-group permissions on site logs.
package logger

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var reTailSiteID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// PrivChunkReader fetches a bounded chunk of a site log via llstack-priv.
type PrivChunkReader func(ctx context.Context, siteID, logFile string, offset int64, maxBytes, tailBytes int) (content string, nextOffset int64, err error)

// TailOptions configures live log tailing.
type TailOptions struct {
	SiteID       string          // site identifier
	LogFile      string          // "access" | "error"
	LogsRoot     string          // /srv/llstack/sites (used when PrivRead is nil)
	PrivRead     PrivChunkReader // preferred production reader via llstack-priv
	PollInterval time.Duration   // optional override for tests (default 500ms)
	InitialTail  int             // initial tail window in bytes (default 4096)
}

// TailLine represents a single streamed log line.
type TailLine struct {
	Line string `json:"line"`
	Ts   string `json:"ts"`
}

func validateOptions(opts TailOptions) (logType, filename string, err error) {
	if !reTailSiteID.MatchString(opts.SiteID) {
		return "", "", fmt.Errorf("invalid site id %q", opts.SiteID)
	}
	switch opts.LogFile {
	case "", "access":
		return "access", "access.log", nil
	case "error":
		return "error", "error.log", nil
	default:
		return "", "", fmt.Errorf("invalid log file %q", opts.LogFile)
	}
}

// Preflight validates log access BEFORE sending HTTP 200 SSE headers and returns
// the initial tail snapshot and byte offset for subsequent streaming.
func Preflight(ctx context.Context, opts TailOptions) (string, int64, error) {
	logType, filename, err := validateOptions(opts)
	if err != nil {
		return "", 0, err
	}
	tailBytes := opts.InitialTail
	if tailBytes <= 0 {
		tailBytes = 4096
	}
	if opts.PrivRead != nil {
		return opts.PrivRead(ctx, opts.SiteID, logType, -1, 16384, tailBytes)
	}
	return readLocalChunk(opts.LogsRoot, opts.SiteID, filename, -1, 16384, tailBytes)
}

// Tail validates access and streams log lines until ctx is cancelled.
func Tail(ctx context.Context, opts TailOptions, lines chan<- TailLine) error {
	initial, nextOffset, err := Preflight(ctx, opts)
	if err != nil {
		return err
	}
	return TailFrom(ctx, opts, initial, nextOffset, lines)
}

// TailFrom emits any initial lines captured during Preflight and continuously
// polls for newly appended log lines (handling logrotate truncation cleanly).
func TailFrom(ctx context.Context, opts TailOptions, initialContent string, startOffset int64, lines chan<- TailLine) error {
	logType, filename, err := validateOptions(opts)
	if err != nil {
		return err
	}
	interval := opts.PollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}

	var partial string
	emitChunk := func(chunk string) bool {
		if chunk == "" {
			return true
		}
		data := partial + chunk
		parts := strings.Split(data, "\n")
		// Keep trailing incomplete line buffered until newline arrives.
		partial = parts[len(parts)-1]
		now := time.Now().UTC().Format(time.RFC3339)
		for _, line := range parts[:len(parts)-1] {
			select {
			case lines <- TailLine{Line: line + "\n", Ts: now}:
			case <-ctx.Done():
				return false
			}
		}
		return true
	}

	if !emitChunk(initialContent) {
		return nil
	}

	offset := startOffset
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			var (
				chunk   string
				nextOff int64
				rErr    error
			)
			if opts.PrivRead != nil {
				chunk, nextOff, rErr = opts.PrivRead(ctx, opts.SiteID, logType, offset, 16384, 0)
			} else {
				chunk, nextOff, rErr = readLocalChunk(opts.LogsRoot, opts.SiteID, filename, offset, 16384, 0)
			}
			if rErr != nil {
				if ctx.Err() != nil {
					return nil
				}
				return rErr
			}
			if nextOff < offset {
				// Log rotated/truncated; drop stale partial line buffer.
				partial = ""
			}
			offset = nextOff
			if !emitChunk(chunk) {
				return nil
			}
		}
	}
}

func readLocalChunk(logsRoot, siteID, filename string, offset int64, maxBytes, tailBytes int) (string, int64, error) {
	logsDir := filepath.Join(filepath.Clean(logsRoot), siteID, "logs")
	root, err := os.OpenRoot(logsDir)
	if err != nil {
		return "", 0, err
	}
	defer root.Close()

	f, err := root.Open(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, nil
		}
		return "", 0, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fi.Mode().IsRegular() {
		return "", 0, fmt.Errorf("refusing non-regular log file %s", filename)
	}
	size := fi.Size()
	var start int64
	switch {
	case offset < 0:
		if tailBytes > 0 && size > int64(tailBytes) {
			start = size - int64(tailBytes)
		} else if tailBytes == 0 {
			start = size
		}
	case offset > size:
		start = 0
	default:
		start = offset
	}
	remaining := size - start
	if remaining <= 0 {
		return "", start, nil
	}
	toRead := int64(maxBytes)
	if remaining < toRead {
		toRead = remaining
	}
	buf := make([]byte, toRead)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", start, err
	}
	return string(buf[:n]), start + int64(n), nil
}
