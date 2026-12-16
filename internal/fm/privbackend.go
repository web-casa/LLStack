package fm

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/llstack-panel/internal/privclient"
)

// PrivBackend, Backend'in Tier-1 üretim uygulaması (FILE_MANAGER §14):
// tüm dosya işlemleri priv helper'ın file.op'u üzerinden, SİTE UID'siyle
// ve site cgroup'u içinde yürür — panel süreci asla dosyalara dokunmaz.
type PrivBackend struct {
	client     *privclient.Client
	sitesRoot  string
	stagingDir string
}

// NewPrivBackend, PrivBackend oluşturur.
func NewPrivBackend(c *privclient.Client, sitesRoot string) *PrivBackend {
	return &PrivBackend{
		client:     c,
		sitesRoot:  sitesRoot,
		stagingDir: "/var/lib/llstack/tmp",
	}
}

// SetStagingDir overrides the panel-owned staging directory shared with llstack-priv
// for bulk single-fork tar pack/extract operations.
func (p *PrivBackend) SetStagingDir(dir string) {
	if strings.TrimSpace(dir) != "" {
		p.stagingDir = dir
	}
}

func (p *PrivBackend) effectiveStagingDir() string {
	if p.stagingDir != "" {
		return p.stagingDir
	}
	return "/var/lib/llstack/tmp"
}

// BulkPackTarGz streams the entire site home directory as gzip-compressed tar into dst
// using a single setuid(www-<site>) os.OpenRoot worker in llstack-priv.
func (p *PrivBackend) BulkPackTarGz(ctx context.Context, siteID string, dst io.Writer) error {
	stageDir := p.effectiveStagingDir()
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	tmp, err := os.CreateTemp(stageDir, "pack-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create pack staging file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if _, err := p.client.Call(opCtx, "site.tar_pack", map[string]any{
		"site":       siteID,
		"stage_name": filepath.Base(tmpPath),
	}); err != nil {
		return wrapPrivErr(err)
	}
	rf, err := os.Open(tmpPath)
	if err != nil {
		return err
	}
	defer rf.Close()
	_, err = io.Copy(dst, rf)
	return err
}

// BulkExtractTar extracts a tar stream into siteID's home directory using a single
// setuid(www-<site>) os.OpenRoot worker in llstack-priv.
func (p *PrivBackend) BulkExtractTar(ctx context.Context, siteID string, r io.Reader, maxFiles int, maxBytes int64) (int, int64, error) {
	stageDir := p.effectiveStagingDir()
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		return 0, 0, fmt.Errorf("create staging dir: %w", err)
	}
	tmp, err := os.CreateTemp(stageDir, "extract-*.tar")
	if err != nil {
		return 0, 0, fmt.Errorf("create extract staging file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return 0, 0, err
	}
	limit := maxBytes
	if limit <= 0 {
		limit = int64(16) << 30
	}
	// Tar stream overhead (512B headers per file) can exceed raw file byte total; allow small headroom.
	nCopied, copyErr := io.Copy(tmp, io.LimitReader(r, limit+(64<<20)+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return 0, 0, copyErr
	}
	if closeErr != nil {
		return 0, 0, closeErr
	}
	if nCopied > limit+(64<<20) {
		return 0, 0, fmt.Errorf("staged tar stream exceeds size limit (%d)", limit)
	}
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	data, err := p.client.Call(opCtx, "site.tar_extract", map[string]any{
		"site":       siteID,
		"stage_name": filepath.Base(tmpPath),
		"max_files":  maxFiles,
		"max_bytes":  limit,
		"gzip":       false,
	})
	if err != nil {
		return 0, 0, wrapPrivErr(err)
	}
	return int(intOr(data, "files")), intOr(data, "bytes"), nil
}

// split, mutlak yolu (siteID, kök-göreli yol) olarak ayırır.
func (p *PrivBackend) split(abs string) (string, string, error) {
	root := path.Clean(p.sitesRoot)
	if abs != root && !strings.HasPrefix(abs, root+"/") {
		return "", "", fmt.Errorf("yol sitesRoot dışında: %s", abs)
	}
	rest := strings.TrimPrefix(abs, root+"/")
	parts := strings.Split(rest, "/")
	if len(parts) < 1 || parts[0] == "" {
		return "", "", fmt.Errorf("yol biçimi bozuk: %s", abs)
	}
	siteID := parts[0]
	var rel string
	if len(parts) > 1 && parts[1] == "home" {
		if len(parts) == 2 {
			rel = "."
		} else {
			rel = strings.Join(parts[2:], "/")
		}
	} else if len(parts) > 1 {
		rel = strings.Join(parts[1:], "/")
	} else {
		rel = "."
	}
	return siteID, rel, nil
}

// wrapPrivErr maps error messages returned across the llstack-priv Unix socket boundary
// back onto standard Go OS/syscall sentinels so callers (e.g. SFTP Filewrite/mapSFTPErr,
// FileService) can reliably use errors.Is(err, os.ErrNotExist) identically to LocalBackend.
func wrapPrivErr(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no such file or directory"):
		return fmt.Errorf("%w: %v", os.ErrNotExist, err)
	case strings.Contains(msg, "permission denied"):
		return fmt.Errorf("%w: %v", os.ErrPermission, err)
	case strings.Contains(msg, "file exists"):
		return fmt.Errorf("%w: %v", os.ErrExist, err)
	case strings.Contains(msg, "directory not empty"):
		return fmt.Errorf("%w: %v", syscall.ENOTEMPTY, err)
	case strings.Contains(msg, "is a directory"):
		return fmt.Errorf("%w: %v", syscall.EISDIR, err)
	case strings.Contains(msg, "not a directory"):
		return fmt.Errorf("%w: %v", syscall.ENOTDIR, err)
	default:
		return err
	}
}

func (p *PrivBackend) call(ctx context.Context, verb string, siteID string, paths []string) (map[string]any, error) {
	data, err := p.client.Call(ctx, "file.op", map[string]any{"site": siteID, "verb": verb, "paths": paths})
	return data, wrapPrivErr(err)
}

func (p *PrivBackend) ListDir(ctx context.Context, absDir string) ([]os.DirEntry, error) {
	siteID, rel, err := p.split(absDir)
	if err != nil {
		return nil, err
	}
	data, err := p.call(ctx, "list", siteID, []string{rel})
	if err != nil {
		return nil, err
	}
	raw, _ := data["entries"].([]any)
	out := make([]os.DirEntry, 0, len(raw))
	for _, e := range raw {
		m, _ := e.(map[string]any)
		out = append(out, workerEntry{
			name: strOr(m, "name"), isDir: boolOr(m, "is_dir"),
			size: intOr(m, "size"), mode: os.FileMode(intOr(m, "mode")),
			mtime: strOr(m, "mtime"),
		})
	}
	return out, nil
}

// workerEntry, worker JSON'undan os.DirEntry.
type workerEntry struct {
	name  string
	isDir bool
	size  int64
	mode  os.FileMode
	mtime string
}

func (w workerEntry) Name() string      { return w.name }
func (w workerEntry) IsDir() bool       { return w.isDir }
func (w workerEntry) Type() os.FileMode { return 0 }
func (w workerEntry) Info() (os.FileInfo, error) {
	return workerInfo{name: w.name, size: w.size, isDir: w.isDir, mode: w.mode, mtime: w.mtime}, nil
}

func (p *PrivBackend) ReadFile(ctx context.Context, absPath string, limit int64) ([]byte, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return nil, err
	}
	data, err := p.call(ctx, "read", siteID, []string{rel})
	if err != nil {
		return nil, err
	}
	b64, _ := data["content_b64"].(string)
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(b)) > limit {
		return b[:limit], nil
	}
	return b, nil
}

func (p *PrivBackend) WriteFileAtomic(ctx context.Context, absPath string, data []byte, mode os.FileMode) error {
	if len(data) > 16<<20 {
		return fmt.Errorf("Tier-1 yazma sınırı aşıldı (16 MiB); akış yolu sunucu fazında")
	}
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return err
	}
	_, err = p.client.Call(ctx, "file.op", map[string]any{
		"site": siteID, "verb": "write", "paths": []string{rel},
		"content_b64": base64.StdEncoding.EncodeToString(data),
	})
	return wrapPrivErr(err)
}

func (p *PrivBackend) MkdirAll(ctx context.Context, absPath string, mode os.FileMode) error {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "mkdir", siteID, []string{rel})
	return err
}

func (p *PrivBackend) Rename(ctx context.Context, from, to string) error {
	siteID, relFrom, err := p.split(from)
	if err != nil {
		return err
	}
	_, relTo, err := p.split(to)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "rename", siteID, []string{relFrom, relTo})
	return err
}

func (p *PrivBackend) RemoveAll(ctx context.Context, absPath string) error {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "remove", siteID, []string{rel})
	return err
}

func (p *PrivBackend) Unlink(ctx context.Context, absPath string) error {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "unlink", siteID, []string{rel})
	return err
}

func (p *PrivBackend) Rmdir(ctx context.Context, absPath string) error {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "rmdir", siteID, []string{rel})
	return err
}

func (p *PrivBackend) ReadRange(ctx context.Context, absPath string, offset, limit int64) ([]byte, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, os.ErrInvalid
	}
	if limit <= 0 || limit > streamChunkSize {
		limit = streamChunkSize
	}
	data, err := p.client.Call(ctx, "file.op", map[string]any{
		"site": siteID, "verb": "read", "paths": []string{rel},
		"offset": offset, "limit": limit,
	})
	if err != nil {
		return nil, wrapPrivErr(err)
	}
	b64, _ := data["content_b64"].(string)
	return base64.StdEncoding.DecodeString(b64)
}

func (p *PrivBackend) Symlink(ctx context.Context, target, link string) error {
	siteID, relTarget, err := p.split(target)
	if err != nil {
		return err
	}
	_, relLink, err := p.split(link)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "symlink", siteID, []string{relTarget, relLink})
	return err
}

func (p *PrivBackend) Stat(ctx context.Context, absPath string) (os.FileInfo, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return nil, err
	}
	data, err := p.call(ctx, "stat", siteID, []string{rel})
	if err != nil {
		return nil, err
	}
	return workerInfo{
		name: strOr(data, "name"), size: intOr(data, "size"),
		isDir: boolOr(data, "is_dir"), mode: os.FileMode(intOr(data, "mode")),
		mtime: strOr(data, "mtime"),
	}, nil
}

func (p *PrivBackend) EvalSymlinks(ctx context.Context, absPath string) (string, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return "", err
	}
	data, err := p.call(ctx, "eval", siteID, []string{rel})
	if err != nil {
		return "", err
	}
	out, _ := data["path"].(string)
	return out, nil
}

// streamChunkSize, siteFileReader'ın file.op üzerinden okuduğu parça boyutu
// (JSON base64 taşıması içinde güvenli kalır).
const streamChunkSize = 4 << 20

// OpenFile, site dosyasını PrivBackend üzerinden parça parça okuyan bir
// akış döndürür — panel süreci site dosyalarına ASLA dokunmaz; her parça
// file.op read (offset + limit) ile SİTE UID'siyle okunur.
func (p *PrivBackend) OpenFile(ctx context.Context, absPath string) (io.ReadCloser, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return nil, err
	}
	return &siteFileReader{p: p, ctx: ctx, siteID: siteID, rel: rel}, nil
}

// uploadChunkSize, siteFileWriter'ın file.op write parça boyutu.
const uploadChunkSize = 4 << 20

// CreateFile returns a streaming writer that stages all chunks into a sibling temporary file
// inside the site's os.Root (under the site UID) and atomically renames it onto absPath ONLY
// on a clean Close(), ensuring mid-stream errors never corrupt or truncate an existing file.
func (p *PrivBackend) CreateFile(ctx context.Context, absPath string, mode os.FileMode) (io.WriteCloser, error) {
	siteID, rel, err := p.split(absPath)
	if err != nil {
		return nil, err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("temp file entropy: %w", err)
	}
	dir, base := path.Split(rel)
	tmpRel := dir + ".llstack-part-" + hex.EncodeToString(rnd[:]) + "-" + base
	if len(tmpRel) > 240 {
		tmpRel = dir + ".llstack-part-" + hex.EncodeToString(rnd[:])
	}
	return &siteFileWriter{p: p, ctx: ctx, siteID: siteID, rel: rel, tmpRel: tmpRel}, nil
}

// siteFileWriter stages chunks into tmpRel and atomically commits to rel on Close().
type siteFileWriter struct {
	p       *PrivBackend
	ctx     context.Context
	siteID  string
	rel     string
	tmpRel  string
	offset  int64
	buf     []byte
	wrote   bool
	failed  bool
	closed  bool
}

func (w *siteFileWriter) cleanupTmp() {
	if !w.wrote {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), 10*time.Second)
	defer cancel()
	_, _ = w.p.client.Call(cleanCtx, "file.op", map[string]any{
		"site": w.siteID, "verb": "remove", "paths": []string{w.tmpRel},
	})
}

func (w *siteFileWriter) Write(p []byte) (int, error) {
	if w.failed || w.closed {
		return 0, fmt.Errorf("writer already closed or failed")
	}
	w.buf = append(w.buf, p...)
	for len(w.buf) >= uploadChunkSize {
		if err := w.flushChunk(uploadChunkSize); err != nil {
			w.failed = true
			w.cleanupTmp()
			return 0, err
		}
	}
	return len(p), nil
}

func (w *siteFileWriter) flushChunk(maxLen int) error {
	n := len(w.buf)
	if maxLen > 0 && n > maxLen {
		n = maxLen
	}
	chunk := w.buf[:n]
	_, err := w.p.client.Call(w.ctx, "file.op", map[string]any{
		"site": w.siteID, "verb": "write", "paths": []string{w.tmpRel},
		"content_b64": base64.StdEncoding.EncodeToString(chunk),
		"offset":      w.offset,
	})
	if err != nil {
		return wrapPrivErr(err)
	}
	w.wrote = true
	w.offset += int64(len(chunk))
	if n == len(w.buf) {
		w.buf = nil
	} else {
		w.buf = append([]byte(nil), w.buf[n:]...)
	}
	return nil
}

func (w *siteFileWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.failed {
		w.cleanupTmp()
		return fmt.Errorf("aborted write to %s after earlier chunk error", w.rel)
	}
	// Flush remaining chunks (or create empty file if zero bytes written).
	for len(w.buf) > 0 || !w.wrote {
		if err := w.flushChunk(uploadChunkSize); err != nil {
			w.failed = true
			w.cleanupTmp()
			return err
		}
	}
	// Atomically promote staged sibling file onto the target path inside site os.Root.
	if _, err := w.p.client.Call(w.ctx, "file.op", map[string]any{
		"site": w.siteID, "verb": "rename", "paths": []string{w.tmpRel, w.rel},
	}); err != nil {
		w.failed = true
		w.cleanupTmp()
		return wrapPrivErr(err)
	}
	return nil
}

// siteFileReader, parçalı site dosyası okuyucusu (io.ReadCloser).
type siteFileReader struct {
	p      *PrivBackend
	ctx    context.Context
	siteID string
	rel    string
	offset int64
	buf    []byte
	done   bool
}

func (r *siteFileReader) Read(dst []byte) (int, error) {
	for len(r.buf) == 0 && !r.done {
		b, err := r.readChunk()
		if err != nil {
			return 0, err
		}
		if len(b) == 0 {
			r.done = true
			break
		}
		r.buf = b
	}
	if len(r.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(dst, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *siteFileReader) readChunk() ([]byte, error) {
	data, err := r.p.client.Call(r.ctx, "file.op", map[string]any{
		"site": r.siteID, "verb": "read", "paths": []string{r.rel},
		"offset": r.offset, "limit": int64(streamChunkSize),
	})
	if err != nil {
		return nil, wrapPrivErr(err)
	}
	b64, _ := data["content_b64"].(string)
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	r.offset += int64(len(b))
	return b, nil
}

func (r *siteFileReader) Close() error { return nil }

// --- worker yanıt yardımcıları ---

func strOr(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func intOr(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	}
	return 0
}
func boolOr(m map[string]any, k string) bool { b, _ := m[k].(bool); return b }

type workerInfo struct {
	name  string
	size  int64
	isDir bool
	mode  os.FileMode
	mtime string
}

func (w workerInfo) Name() string      { return w.name }
func (w workerInfo) Size() int64       { return w.size }
func (w workerInfo) Mode() os.FileMode { return w.mode }
func (w workerInfo) ModTime() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, w.mtime)
	return t
}
func (w workerInfo) IsDir() bool { return w.isDir }
func (w workerInfo) Sys() any    { return nil }
