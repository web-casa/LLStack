package fm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"
)

var reUploadID = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,31})-([0-9a-f]{64})$`)

// UploadSiteID validates an upload ID format and extracts its siteID safely without path traversal.
func UploadSiteID(uploadID string) (string, bool) {
	m := reUploadID.FindStringSubmatch(uploadID)
	if len(m) != 3 {
		return "", false
	}
	return m[1], true
}

// UploadPolicy, yükleme sınırları (FILE_MANAGER §7.1).
type UploadPolicy struct {
	MaxFileSize        int64 // bayt; 0 = sınırsız
	MaxChunkSize       int64 // bayt; varsayılan 50 MiB
	MaxSiteStagingSize int64 // per-site aggregate staging disk cap; default 4 GiB
}

// DefaultUploadPolicy: 2 GB dosya, 50 MiB chunk, 4 GB per-site staging budget.
func DefaultUploadPolicy() UploadPolicy {
	return UploadPolicy{
		MaxFileSize:        2 << 30,
		MaxChunkSize:       50 << 20,
		MaxSiteStagingSize: 4 << 30,
	}
}

const maxUploadChunkIndex = 65535

type uploadLockEntry struct {
	mu   sync.Mutex
	refs int
}

// UploadService, chunked/resume yüklemeleri yönetir (FILE_MANAGER §7):
// chunk'lar panel staging alanına yazılır → Finalize birleştirir →
// chunk SHA-256'ları doğrulanmış şekilde hedefe taşır.
type UploadService struct {
	mu      sync.Mutex
	locks   map[string]*uploadLockEntry
	staging string
	fs      *FileService
	policy  UploadPolicy
}

// NewUploadService, UploadService oluşturur (staging: panel alanı).
func NewUploadService(fs *FileService, staging string) *UploadService {
	return &UploadService{
		locks:   make(map[string]*uploadLockEntry),
		staging: staging,
		fs:      fs,
		policy:  DefaultUploadPolicy(),
	}
}

func (u *UploadService) lockUpload(id string) func() {
	u.mu.Lock()
	if u.locks == nil {
		u.locks = make(map[string]*uploadLockEntry)
	}
	entry, ok := u.locks[id]
	if !ok {
		entry = &uploadLockEntry{}
		u.locks[id] = entry
	}
	entry.refs++
	u.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		u.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(u.locks, id)
		}
		u.mu.Unlock()
	}
}

// SetPolicy, yükleme politikasını günceller.
func (u *UploadService) SetPolicy(p UploadPolicy) { u.policy = p }

// MaxChunkSize returns the effective maximum single-chunk byte ceiling.
func (u *UploadService) MaxChunkSize() int64 {
	if u.policy.MaxChunkSize <= 0 {
		return 50 << 20
	}
	return u.policy.MaxChunkSize
}

type uploadManifest struct {
	UploadID  string            `json:"upload_id"`
	SiteID    string            `json:"site_id"`
	Target    string            `json:"target"` // kök-göreli hedef dosya
	FileName  string            `json:"file_name"`
	TotalSize int64             `json:"total_size"`
	ChunkSize int64             `json:"chunk_size"`
	Chunks    map[int]chunkMeta `json:"chunks"`
}

type chunkMeta struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// validFileName, dosya adını normalleştirir ve doğrular (FILE_MANAGER §7.1):
// NFC, ayraç yok, NUL/kontrol yok, uzunluk sınırı.
func validFileName(name string) (string, error) {
	if name == "" || len(name) > 255 {
		return "", ErrInvalidPath
	}
	for _, r := range name {
		if r == 0 || r < 0x20 {
			return "", ErrInvalidPath
		}
	}
	normName := norm.NFC.String(name)
	if normName == "." || normName == ".." || strings.ContainsAny(normName, `/\`) {
		return "", ErrInvalidPath
	}
	return normName, nil
}

// Init, yükleme oturumu başlatır; uploadID döndürür
// (biçim: <siteID>-<32 hex>).
func (u *UploadService) Init(siteID, targetDir, fileName string, totalSize int64) (string, error) {
	if _, err := u.fs.siteHome(siteID); err != nil {
		return "", err
	}
	name, err := validFileName(fileName)
	if err != nil {
		return "", err
	}
	if u.policy.MaxFileSize > 0 && totalSize > u.policy.MaxFileSize {
		return "", fmt.Errorf("dosya boyutu sınırı aşıldı (%d bayt)", u.policy.MaxFileSize)
	}
	if totalSize < 0 {
		return "", errors.New("geçersiz dosya boyutu")
	}
	targetDir = path.Clean(targetDir)
	if targetDir == ".." || strings.HasPrefix(targetDir, "../") {
		return "", ErrInvalidPath
	}

	hexID, err := randHex(32)
	if err != nil {
		return "", err
	}
	id := siteID + "-" + hexID
	dir := u.uploadDir(id)
	if dir == "" {
		return "", errors.New("yükleme kimliği geçersiz")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	chunkSize := u.policy.MaxChunkSize
	if chunkSize <= 0 {
		chunkSize = 50 << 20
	}
	m := uploadManifest{
		UploadID: id, SiteID: siteID,
		Target:    path.Join(targetDir, name),
		FileName:  name, TotalSize: totalSize,
		ChunkSize: chunkSize, Chunks: map[int]chunkMeta{},
	}
	return id, u.saveManifest(&m)
}

// Chunk, tek parçayı kaydeder (idempotent — resume). chunkSHA256 verilmişse
// doğrulanır; aynı hash'li parça zaten varsa tekrar yazılmaz.
func (u *UploadService) Chunk(uploadID string, index int, data []byte, chunkSHA256 string) (int64, error) {
	unlock := u.lockUpload(uploadID)
	defer unlock()

	m, dir, err := u.loadManifest(uploadID)
	if err != nil {
		return 0, err
	}
	if index < 0 || index > maxUploadChunkIndex {
		return 0, errors.New("chunk index geçersiz")
	}
	if int64(len(data)) > m.ChunkSize {
		return 0, fmt.Errorf("chunk boyutu sınırı aşıldı (%d)", m.ChunkSize)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if chunkSHA256 != "" && chunkSHA256 != hash {
		return 0, errors.New("chunk SHA-256 eşleşmiyor")
	}
	if meta, ok := m.Chunks[index]; ok && meta.SHA256 == hash {
		return meta.Size, nil // resume: parça zaten güvenli
	}

	// Enforce declared upload total_size BEFORE writing chunk to disk so unfinished uploads
	// cannot exceed their declared size or abuse panel staging space.
	var stagedUploadBytes int64
	for idx, cm := range m.Chunks {
		if idx == index {
			continue
		}
		stagedUploadBytes += cm.Size
	}
	if stagedUploadBytes+int64(len(data)) > m.TotalSize {
		return 0, fmt.Errorf("staged upload bytes exceed declared total_size (%d)", m.TotalSize)
	}

	// Enforce aggregate per-site staging budget across all unfinished uploads for m.SiteID.
	siteCap := u.policy.MaxSiteStagingSize
	if siteCap <= 0 {
		siteCap = 4 << 30
	}
	var oldChunkBytes int64
	if prev, ok := m.Chunks[index]; ok {
		oldChunkBytes = prev.Size
	}
	growth := int64(len(data)) - oldChunkBytes
	if growth > 0 {
		curSiteBytes := u.siteStagingBytes(m.SiteID)
		if curSiteBytes+growth > siteCap {
			return 0, fmt.Errorf("site upload staging quota exceeded (%d bytes)", siteCap)
		}
	}

	chunkPath := path.Join(dir, fmt.Sprintf("chunk-%06d", index))
	if err := atomicWrite(chunkPath, data, 0o600); err != nil {
		return 0, err
	}
	m.Chunks[index] = chunkMeta{Size: int64(len(data)), SHA256: hash}
	return int64(len(data)), u.saveManifest(m)
}

func (u *UploadService) siteStagingBytes(siteID string) int64 {
	root := filepath.Join(filepath.Clean(u.staging), siteID)
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, infoErr := d.Info(); infoErr == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}

// Finalize, parçaları birleştirir (boyut + manifest tutarlılığı doğrulanır;
// chunk hash'leri zaten Chunk aşamasında doğrulanmıştır), executable
// politikasını işletir ve hedefe ATOMİK yazar.
func (u *UploadService) Finalize(ctx context.Context, uploadID string) (string, error) {
	unlock := u.lockUpload(uploadID)
	defer unlock()

	m, dir, err := u.loadManifest(uploadID)
	if err != nil {
		return "", err
	}
	if len(m.Chunks) == 0 {
		return "", errors.New("yüklenecek parça yok")
	}

	finalPath := path.Join(dir, "final")
	defer os.Remove(finalPath)

	out, err := os.OpenFile(finalPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	var total int64
	for i := 0; i < len(m.Chunks); i++ {
		meta, ok := m.Chunks[i]
		if !ok {
			out.Close()
			return "", fmt.Errorf("eksik parça: %d", i)
		}
		b, err := os.ReadFile(path.Join(dir, fmt.Sprintf("chunk-%06d", i)))
		if err != nil {
			out.Close()
			return "", err
		}
		if int64(len(b)) != meta.Size {
			out.Close()
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("parça %d boyut uyuşmazlığı", i)
		}
		if _, err := out.Write(b); err != nil {
			out.Close()
			return "", err
		}
		total += int64(len(b))
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	if total != m.TotalSize {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("toplam boyut uyuşmuyor: %d != %d", total, m.TotalSize)
	}

	// Executable politikası (FILE_MANAGER §7.2): uyarı + audit.
	if exec, kind := detectExecutable(finalPath); exec {
		u.fs.auditEvent(ctx, m.SiteID, "upload", m.Target, "warning",
			map[string]any{"reason": "executable", "kind": kind})
	}

	// Hedef: FileService pipeline'ından geçer (resolve + rate limit).
	if err := u.fs.allow("write"); err != nil {
		return "", err
	}
	if err := u.fs.copyAbsFile(ctx, m.SiteID, finalPath, m.Target); err != nil {
		return "", err
	}
	u.fs.auditEvent(ctx, m.SiteID, "upload", m.Target, "success", map[string]any{"size": total})
	_ = os.RemoveAll(dir)
	return m.Target, nil
}

// Abort, yükleme oturumunu iptal eder (staging temizliği).
func (u *UploadService) Abort(uploadID string) error {
	unlock := u.lockUpload(uploadID)
	defer unlock()
	dir := u.uploadDir(uploadID)
	if dir == "" {
		return errors.New("yükleme kimliği geçersiz")
	}
	if _, err := os.Stat(dir); err != nil {
		return errors.New("yükleme oturumu yok")
	}
	return os.RemoveAll(dir)
}

// CleanupStale removes abandoned upload staging directories whose manifest/directory mtime is older than maxAge.
func (u *UploadService) CleanupStale(maxAge time.Duration) (int, error) {
	if maxAge <= 0 || strings.TrimSpace(u.staging) == "" {
		return 0, nil
	}
	siteDirs, err := os.ReadDir(u.staging)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, sd := range siteDirs {
		if !sd.IsDir() {
			continue
		}
		sitePath := filepath.Join(u.staging, sd.Name())
		uploadDirs, err := os.ReadDir(sitePath)
		if err != nil {
			continue
		}
		for _, ud := range uploadDirs {
			if !ud.IsDir() {
				continue
			}
			uploadID := ud.Name()
			if _, ok := UploadSiteID(uploadID); !ok {
				continue
			}
			unlock := u.lockUpload(uploadID)
			upPath := filepath.Join(sitePath, uploadID)
			latest := time.Time{}
			if fi, err := os.Stat(upPath); err == nil {
				latest = fi.ModTime()
			}
			if fi, err := os.Stat(filepath.Join(upPath, "manifest.json")); err == nil && fi.ModTime().After(latest) {
				latest = fi.ModTime()
			}
			if !latest.IsZero() && latest.Before(cutoff) {
				if os.RemoveAll(upPath) == nil {
					removed++
				}
			}
			unlock()
		}
	}
	return removed, nil
}

// detectExecutable, ELF magic ve shebang tespiti.
func detectExecutable(p string) (bool, string) {
	f, err := os.Open(p)
	if err != nil {
		return false, ""
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return false, ""
	}
	if head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
		return true, "elf"
	}
	if head[0] == '#' && head[1] == '!' {
		return true, "shebang"
	}
	return false, ""
}

// copyAbsFile, staging dosyasını FileService pipeline'ı üzerinden hedefe
// ATOMİK finalizasyonla yazar: tmp dosyaya stream kopyala → rename.
func (s *FileService) copyAbsFile(ctx context.Context, siteID, src, relTarget string) error {
	abs, err := s.resolveAbs(ctx, siteID, relTarget)
	if err != nil {
		return err
	}
	rf, err := os.Open(src)
	if err != nil {
		return err
	}
	defer rf.Close()

	tmp := abs + ".llstack-upload-tmp"
	w, err := s.backend.CreateFile(ctx, tmp, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, rf); err != nil {
		_ = w.Close()
		_ = s.backend.RemoveAll(ctx, tmp)
		return err
	}
	if err := w.Close(); err != nil {
		_ = s.backend.RemoveAll(ctx, tmp)
		return err
	}
	if err := s.backend.Rename(ctx, tmp, abs); err != nil {
		_ = s.backend.RemoveAll(ctx, tmp)
		return err
	}
	return nil
}

// --- manifest yardımcıları ---

// uploadDir validates uploadID strictly and ensures the resolved path remains under u.staging.
func (u *UploadService) uploadDir(id string) string {
	siteID, ok := UploadSiteID(id)
	if !ok {
		return ""
	}
	base := filepath.Clean(u.staging)
	target := filepath.Clean(filepath.Join(base, siteID, id))
	if !strings.HasPrefix(target, base+string(filepath.Separator)) {
		return ""
	}
	return target
}

func (u *UploadService) loadManifest(id string) (*uploadManifest, string, error) {
	dir := u.uploadDir(id)
	if dir == "" {
		return nil, "", errors.New("yükleme kimliği geçersiz")
	}
	b, err := os.ReadFile(path.Join(dir, "manifest.json"))
	if err != nil {
		return nil, "", errors.New("yükleme oturumu yok")
	}
	var m uploadManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, "", err
	}
	return &m, dir, nil
}

func (u *UploadService) saveManifest(m *uploadManifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicWrite(path.Join(u.uploadDir(m.UploadID), "manifest.json"), b, 0o600)
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}
