// Package logger, site log dosyalarını canlı olarak akıtır.
// WebSocket üzerinden tail -f benzeri davranış sağlar.
package logger

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var reTailSiteID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// TailOptions, log izleme seçenekleri.
type TailOptions struct {
	SiteID   string // site kimliği
	LogFile  string // "access" | "error"
	LogsRoot string // /srv/llstack/sites
}

// TailLine, akıtılan tek bir log satırı.
type TailLine struct {
	Line string `json:"line"`
	Ts   string `json:"ts"`
}

// Tail, log dosyasını ctx iptal edilene kadar akıtır.
// Her yeni satır lines kanalına gönderilir.
func Tail(ctx context.Context, opts TailOptions, lines chan<- TailLine) error {
	if !reTailSiteID.MatchString(opts.SiteID) {
		return fmt.Errorf("invalid site id %q", opts.SiteID)
	}
	filename := "access.log"
	if opts.LogFile == "error" {
		filename = "error.log"
	} else if opts.LogFile != "" && opts.LogFile != "access" {
		return fmt.Errorf("invalid log file %q", opts.LogFile)
	}
	root := filepath.Clean(opts.LogsRoot)
	logPath := filepath.Clean(filepath.Join(root, opts.SiteID, "logs", filename))
	if !strings.HasPrefix(logPath, root+string(filepath.Separator)) {
		return fmt.Errorf("log path escapes root")
	}

	f, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer f.Close()

	// Dosyanın sonuna git (sadece yenileri akıt).
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}

	reader := bufio.NewReader(f)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			for {
				line, err := reader.ReadString('\n')
				if len(line) > 0 {
					select {
					case lines <- TailLine{Line: line, Ts: time.Now().UTC().Format(time.RFC3339)}:
					case <-ctx.Done():
						return nil
					}
				}
				if err != nil {
					// Daha fazla veri yok, bir sonraki tick'te tekrar dene.
					break
				}
			}
		}
	}
}
