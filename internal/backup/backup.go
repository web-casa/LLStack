package backup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/failpoint"
	"github.com/web-casa/llstack-panel/internal/store"
)

// Storage, yedek deposu (local/S3/MinIO/remote — Faz 2'de S3).
type Storage interface {
	Save(ctx context.Context, name string, r io.Reader) error
	Open(ctx context.Context, name string) (io.ReadCloser, error)
	Delete(ctx context.Context, name string) error
	List(ctx context.Context) ([]string, error)
}

// LocalStorage, dizin tabanlı depo (MVP + testler).
type LocalStorage struct {
	dir string
}

// NewLocalStorage, LocalStorage döndürür.
func NewLocalStorage(dir string) *LocalStorage { return &LocalStorage{dir: dir} }

func (l *LocalStorage) Save(ctx context.Context, name string, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	dst := path.Join(l.dir, path.Base(name))
	tmp, err := os.CreateTemp(l.dir, ".tmp-apbk-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)
	if _, err := io.Copy(tmp, &ctxReader{ctx: ctx, r: r}); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (l *LocalStorage) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	return os.Open(path.Join(l.dir, path.Base(name)))
}

func (l *LocalStorage) Delete(ctx context.Context, name string) error {
	return os.Remove(path.Join(l.dir, path.Base(name)))
}

func (l *LocalStorage) List(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// DumpEngine, veritabanı dökümü (üretim: mysqldump — sunucu fazında).
type DumpEngine interface {
	DumpDatabase(ctx context.Context, dbName string, w io.Writer) error
}

// FilesSource, site dosyalarını tar.gz akıtır (fm.ArchiveService).
type FilesSource interface {
	StreamTarGz(ctx context.Context, siteID string, rels, abses []string, w io.Writer) error
}

// FilesRestorer extracts a verified tar stream back into siteID's home directory.
type FilesRestorer interface {
	ExtractTarStream(ctx context.Context, siteID string, r io.Reader) (int, int64, error)
}

// DumpRestorer replays a verified SQL dump stream into a site-owned database.
type DumpRestorer interface {
	RestoreDatabase(ctx context.Context, dbName string, r io.Reader) error
}

const (
	dbDumpStartPrefix = "-- LLSTACK_DB_DUMP_START "
	dbDumpEndPrefix   = "-- LLSTACK_DB_DUMP_END "
)

// Service manages encrypted backups, retention, L1 rehearsal, and live restore.
type Service struct {
	store      *store.Store
	storage    Storage // Default local storage
	s3Mu       sync.RWMutex
	s3Storage  Storage // Optional S3 / Cloudflare R2 remote storage
	key        []byte  // 32-byte backup encryption key (never stored alongside backups)
	signer     *SigningKeyring
	files      FilesSource
	dumps      DumpEngine
	audit      *audit.Service
	retention  int
	stagingDir string
	rehearse   RehearsalLimits
	opMu       sync.Mutex
	opRunning  map[string]bool
	rehearseMu sync.Mutex
	rehearsing map[string]bool
}

func (s *Service) tryStartSiteOp(siteID string) bool {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.opRunning == nil {
		s.opRunning = make(map[string]bool)
	}
	if s.opRunning[siteID] {
		return false
	}
	s.opRunning[siteID] = true
	return true
}

func (s *Service) endSiteOp(siteID string) {
	s.opMu.Lock()
	delete(s.opRunning, siteID)
	s.opMu.Unlock()
}

func (s *Service) writeAudit(ctx context.Context, ev audit.Event) {
	if s.audit != nil {
		_ = s.audit.Write(ctx, ev)
	}
}

// SetStagingDir configures the disk-backed temporary staging directory (typically under DataDir)
// so large encrypted backups and restores do not exhaust PrivateTmp tmpfs on low-RAM hosts.
func (s *Service) SetStagingDir(dir string) {
	s.stagingDir = dir
}

func (s *Service) createStagingFile(pattern string) (*os.File, error) {
	if s.stagingDir != "" {
		if err := os.MkdirAll(s.stagingDir, 0o700); err != nil {
			return nil, err
		}
	}
	return os.CreateTemp(s.stagingDir, pattern)
}

func cleanupStorageObject(storage Storage, name string) {
	if storage == nil || name == "" {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = storage.Delete(cleanCtx, name)
}

// NewService, Service oluşturur (retention: site başına saklanan yedek sayısı).
func NewService(st *store.Store, storage Storage, key []byte, files FilesSource, dumps DumpEngine, au *audit.Service, retention int) (*Service, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("backup key 32 bayt olmalı")
	}
	if retention <= 0 {
		retention = 7
	}
	return &Service{store: st, storage: storage, key: key, files: files, dumps: dumps, audit: au, retention: retention}, nil
}

// SetS3Storage sets or clears (when nil) the S3 / R2 remote storage backend safely.
func (s *Service) SetS3Storage(s3 Storage) {
	s.s3Mu.Lock()
	s.s3Storage = s3
	s.s3Mu.Unlock()
}

// S3Storage returns the configured S3/R2 storage backend (nil if unconfigured).
func (s *Service) S3Storage() Storage {
	s.s3Mu.RLock()
	defer s.s3Mu.RUnlock()
	return s.s3Storage
}

// SetSigner wires the separated Ed25519 signing keyring used to sign backups
// and verify signatures during automated restore rehearsals.
func (s *Service) SetSigner(signer *SigningKeyring) {
	s.signer = signer
}

// Signer returns the configured Ed25519 signing keyring (nil if unset).
func (s *Service) Signer() *SigningKeyring {
	return s.signer
}

// ListRehearsals returns stored restore rehearsal evidence for a site.
func (s *Service) ListRehearsals(ctx context.Context, siteID string, limit int) ([]store.BackupRehearsal, error) {
	return s.store.ListBackupRehearsals(ctx, siteID, limit)
}

// ErrBackupRunning, aynı site için zaten devam eden bir yedek olduğunda döner.
var ErrBackupRunning = errors.New("a backup is already running for this site")

// Run, site yedeği alır (kind: full | files | db, storageType: local | s3). Akış:
// yedek → şifrele → depola → DB kaydı → retention budaması.
func (s *Service) Run(ctx context.Context, siteID, kind string) (string, error) {
	return s.RunWithStorage(ctx, siteID, kind, "local")
}

// RunWithStorage, belirtilen depoya site yedeği alır ve bitene kadar bekler.
func (s *Service) RunWithStorage(ctx context.Context, siteID, kind, storageType string) (string, error) {
	if !s.tryStartSiteOp(siteID) {
		return "", ErrBackupRunning
	}
	defer s.endSiteOp(siteID)

	st, targetStorage, storageType, err := s.prepare(ctx, siteID, kind, storageType)
	if err != nil {
		return "", err
	}
	name := backupName(siteID, kind)
	recID, err := s.store.InsertBackup(ctx, store.Backup{
		SiteID: siteID, Kind: kind, Storage: storageType, Location: name,
		Encrypted: 1, Status: "running",
	})
	if err != nil {
		return "", err
	}
	if err := s.execute(ctx, st, siteID, kind, storageType, name, targetStorage, recID); err != nil {
		return "", err
	}
	return name, nil
}

// RunAsync, yedeği arka planda başlatır ve hemen döner; ilerleme DB kaydı
// (status: running → success/failed) üzerinden izlenir.
func (s *Service) RunAsync(ctx context.Context, siteID, kind, storageType string) (int64, string, error) {
	if !s.tryStartSiteOp(siteID) {
		return 0, "", ErrBackupRunning
	}
	st, targetStorage, storageType, err := s.prepare(ctx, siteID, kind, storageType)
	if err != nil {
		s.endSiteOp(siteID)
		return 0, "", err
	}
	name := backupName(siteID, kind)
	recID, err := s.store.InsertBackup(ctx, store.Backup{
		SiteID: siteID, Kind: kind, Storage: storageType, Location: name,
		Encrypted: 1, Status: "running",
	})
	if err != nil {
		s.endSiteOp(siteID)
		return 0, "", err
	}
	// HTTP isteği bitse de çalışır; çok büyük siteler için 24 saat tavan.
	go func() {
		defer s.endSiteOp(siteID)
		defer func() {
			if rec := recover(); rec != nil {
				_ = s.store.MarkBackupFailed(context.Background(), recID)
			}
		}()
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 24*time.Hour)
		defer cancel()
		_ = s.execute(bg, st, siteID, kind, storageType, name, targetStorage, recID)
	}()
	return recID, name, nil
}

// prepare, hedef siteyi doğrular, depoyu çözer ve eşzamanlı yedek
// çakışmasını (aynı site için ikinci running kayıt) engeller.
func (s *Service) prepare(ctx context.Context, siteID, kind, storageType string) (*store.Site, Storage, string, error) {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return nil, nil, "", err
	}
	if st == nil {
		return nil, nil, "", fmt.Errorf("site yok: %s", siteID)
	}
	if kind != "full" && kind != "files" && kind != "db" {
		return nil, nil, "", fmt.Errorf("invalid backup kind: %q", kind)
	}
	if (kind == "full" || kind == "db") && s.dumps == nil {
		return nil, nil, "", fmt.Errorf("db döküm motoru bağlı değil")
	}
	if (kind == "full" || kind == "files") && s.files == nil {
		return nil, nil, "", fmt.Errorf("dosya akış motoru bağlı değil")
	}
	running, err := s.store.HasRunningBackup(ctx, siteID)
	if err != nil {
		return nil, nil, "", err
	}
	if running {
		return nil, nil, "", ErrBackupRunning
	}
	targetStorage := s.storage
	if storageType == "s3" {
		s3 := s.S3Storage()
		if s3 == nil {
			return nil, nil, "", fmt.Errorf("S3 / R2 remote storage is not configured")
		}
		targetStorage = s3
	} else {
		storageType = "local"
	}
	return st, targetStorage, storageType, nil
}

// backupName, aynı saniyedeki ardışık yedekler çakışmasın diye nanosaniye
// hassasiyetli benzersiz ad üretir.
func backupName(siteID, kind string) string {
	return fmt.Sprintf("%s-%s-%s.apbk", siteID, kind, time.Now().UTC().Format("20060102T150405.000000000Z"))
}

// execute, şifrele-ve-depola hattını çalıştırır; sonucu DB kaydına ve audit'e işler.
func (s *Service) execute(ctx context.Context, st *store.Site, siteID, kind, storageType, name string, targetStorage Storage, recID int64) error {
	size, keyVersion, err := s.runPipelineWithStorage(ctx, st, kind, storageType, name, targetStorage)
	if err != nil {
		failCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		markErr := s.store.MarkBackupFailed(failCtx, recID)
		cancel()
		extra := map[string]any{"kind": kind, "storage": storageType, "error": err.Error()}
		if markErr != nil {
			extra["mark_failed_error"] = markErr.Error()
		}
		s.writeAudit(ctx, audit.Event{Action: "backup.run", Target: siteID, Result: "failed", Extra: extra})
		return err
	}
	doneCtx, doneCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	doneErr := s.store.MarkBackupDone(doneCtx, recID, size)
	doneCancel()
	if doneErr != nil {
		failCtx, failCancel := context.WithTimeout(context.Background(), 10*time.Second)
		markErr := s.store.MarkBackupFailed(failCtx, recID)
		failCancel()
		extra := map[string]any{"kind": kind, "storage": storageType, "error": doneErr.Error()}
		if markErr != nil {
			extra["mark_failed_error"] = markErr.Error()
		}
		s.writeAudit(context.Background(), audit.Event{Action: "backup.run", Target: siteID, Result: "failed", Extra: extra})
		return doneErr
	}
	extra := map[string]any{"kind": kind, "storage": storageType, "name": name}
	if keyVersion != "" {
		extra["signing_key_version"] = keyVersion
	}
	s.writeAudit(ctx, audit.Event{Action: "backup.run", Target: siteID, Result: "success", Extra: extra})

	// Retention: en eski fazlalıkları buda.
	s.prune(ctx, siteID)
	return nil
}

// runPipelineWithStorage, yedek içeriğini şifreli akıtır, hedef depoya
// kaydeder, Ed25519 imza manifesti üretir ve şifreli dosyanın gerçek boyutunu döndürür.
func (s *Service) runPipelineWithStorage(ctx context.Context, st *store.Site, kind, storageType, name string, storage Storage) (int64, string, error) {
	tmp, err := s.createStagingFile("apbackup-*")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	defer tmp.Close()

	ew, err := EncryptWriter(s.key, tmp)
	if err != nil {
		return 0, "", err
	}
	switch kind {
	case "files", "full":
		// Worker tüm yolları site HOME'una göre çözer (file.op sözleşmesi);
		// bu yüzden tar kökü home'dur — site kökü (logs/tmp dahil) değil.
		if err := s.files.StreamTarGz(ctx, st.ID, []string{"."}, []string{st.HomeDir + "/."}, ew); err != nil {
			return 0, "", fmt.Errorf("dosya akışı: %w", err)
		}
	}
	if kind == "full" || kind == "db" {
		dbs, err := s.store.ListDatabasesBySite(ctx, st.ID)
		if err != nil {
			return 0, "", err
		}
		for _, d := range dbs {
			if _, err := fmt.Fprintf(ew, "%s%s\n", dbDumpStartPrefix, d.Name); err != nil {
				return 0, "", fmt.Errorf("db header %s: %w", d.Name, err)
			}
			if err := s.dumps.DumpDatabase(ctx, d.Name, ew); err != nil {
				return 0, "", fmt.Errorf("db dökümü %s: %w", d.Name, err)
			}
			if _, err := fmt.Fprintf(ew, "\n%s%s\n", dbDumpEndPrefix, d.Name); err != nil {
				return 0, "", fmt.Errorf("db footer %s: %w", d.Name, err)
			}
		}
	}
	if err := ew.Close(); err != nil {
		return 0, "", fmt.Errorf("finalize encrypted stream: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}

	// Gerçek depo boyutu (şifreli) kayda işlenmek üzere ölçülür.
	fi, err := os.Stat(tmpName)
	if err != nil {
		return 0, "", err
	}
	f, err := os.Open(tmpName)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	if err := failpoint.Hit("backup.create.before_upload"); err != nil {
		return 0, "", err
	}
	hasher := sha256.New()
	reader := io.TeeReader(f, hasher)
	if err := storage.Save(ctx, name, reader); err != nil {
		return 0, "", err
	}
	if err := failpoint.Hit("backup.create.after_upload"); err != nil {
		cleanupStorageObject(storage, name)
		return 0, "", err
	}

	var keyVersion string
	if s.signer != nil {
		manifest, err := s.signer.SignManifest(SignedManifest{
			SchemaVersion: 1,
			BackupName:    name,
			SiteID:        st.ID,
			Kind:          kind,
			Storage:       storageType,
			SizeBytes:     fi.Size(),
			SHA256:        hex.EncodeToString(hasher.Sum(nil)),
			CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			cleanupStorageObject(storage, name)
			return 0, "", fmt.Errorf("sign backup manifest: %w", err)
		}
		rawManifest, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			cleanupStorageObject(storage, name)
			return 0, "", err
		}
		if err := storage.Save(ctx, ManifestFileName(name), bytes.NewReader(rawManifest)); err != nil {
			cleanupStorageObject(storage, name)
			return 0, "", fmt.Errorf("save backup manifest: %w", err)
		}
		keyVersion = manifest.KeyVersion
	}
	return fi.Size(), keyVersion, nil
}

// maxRestorePlainBytes caps decrypted staging size during Restore to prevent exhausting /tmp.
const (
	maxRestorePlainBytes     int64 = 16 << 30
	restoreOverallTimeout          = 2 * time.Hour
	storageReadIdleTimeout         = 2 * time.Minute
)

// idleDeadlineReader aborts a stalled remote storage (S3/R2) response body if no bytes
// arrive for idleTimeout while still allowing large backups to stream to completion.
type idleDeadlineReader struct {
	rc          io.ReadCloser
	idleTimeout time.Duration
	timer       *time.Timer
	mu          sync.Mutex
	timedOut    bool
}

func newIdleDeadlineReader(rc io.ReadCloser, cancel context.CancelFunc, idleTimeout time.Duration) *idleDeadlineReader {
	ir := &idleDeadlineReader{rc: rc, idleTimeout: idleTimeout}
	ir.timer = time.AfterFunc(idleTimeout, func() {
		ir.mu.Lock()
		ir.timedOut = true
		ir.mu.Unlock()
		_ = rc.Close()
		if cancel != nil {
			cancel()
		}
	})
	return ir
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		r.timer.Reset(r.idleTimeout)
	}
	if err != nil {
		r.mu.Lock()
		to := r.timedOut
		r.mu.Unlock()
		if to {
			return n, fmt.Errorf("storage transfer stalled for %s", r.idleTimeout)
		}
	}
	return n, err
}

func (r *idleDeadlineReader) Close() error {
	r.timer.Stop()
	return r.rc.Close()
}

type offsetCounterReader struct {
	r io.Reader
	n int64
}

func (c *offsetCounterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// RestoreResult summarizes what a verified live Restore replayed.
type RestoreResult struct {
	FilesRestored bool     `json:"files_restored"`
	FilesCount    int      `json:"files_count"`
	BytesRestored int64    `json:"bytes_restored"`
	DBsRestored   []string `json:"dbs_restored"`
	DurationMS    int64    `json:"duration_ms"`
}

// Restore verifies tenant backup ownership, Ed25519 signature (fail-closed when signer is
// configured), AEAD integrity, and full archive/SQL safety BEFORE mutating live state, then
// extracts site files through the sandboxed FilesRestorer and replays SQL dumps strictly into
// databases owned by siteID.
func (s *Service) Restore(ctx context.Context, siteID, name string) (*RestoreResult, error) {
	started := time.Now()
	if !s.tryStartSiteOp(siteID) {
		return nil, ErrBackupRunning
	}
	defer s.endSiteOp(siteID)

	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("site yok: %s", siteID)
	}
	// Verify backup record belongs strictly to this siteID (prevents cross-tenant name guessing).
	bks, err := s.store.ListBackupsBySite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var rec *store.Backup
	for i := range bks {
		if bks[i].Location == name && bks[i].Status == "success" {
			rec = &bks[i]
			break
		}
	}
	if rec == nil {
		return nil, store.ErrNotFound
	}

	failAudit := func(cause error) (*RestoreResult, error) {
		s.writeAudit(ctx, audit.Event{
			Action: "backup.restore",
			Target: siteID,
			Result: "failed",
			Extra:  map[string]any{"name": name, "kind": rec.Kind, "error": cause.Error()},
		})
		return nil, cause
	}

	targetStorage := s.storage
	if rec.Storage == "s3" {
		s3 := s.S3Storage()
		if s3 == nil {
			return failAudit(errors.New("s3 storage is not configured"))
		}
		targetStorage = s3
	}

	opCtx, opCancel := context.WithTimeout(ctx, restoreOverallTimeout)
	defer opCancel()
	dlCtx, dlCancel := context.WithCancel(opCtx)
	defer dlCancel()

	var manifest SignedManifest
	if s.signer != nil {
		var mErr error
		manifest, mErr = readSignedManifest(opCtx, targetStorage, ManifestFileName(name))
		if mErr != nil {
			return failAudit(fmt.Errorf("restore blocked: signature manifest missing/invalid: %w", mErr))
		}
	}

	rawRC, err := targetStorage.Open(dlCtx, name)
	if err != nil {
		return failAudit(err)
	}
	rc := newIdleDeadlineReader(rawRC, dlCancel, storageReadIdleTimeout)
	defer rc.Close()

	hasher := sha256.New()
	counter := &countingCtxReader{ctx: dlCtx, r: rc, hasher: hasher}

	dr, err := DecryptReader(s.key, counter)
	if err != nil {
		return failAudit(err)
	}
	staging, err := s.createStagingFile("aprestore-*")
	if err != nil {
		return failAudit(err)
	}
	stagingName := staging.Name()
	defer os.Remove(stagingName)
	defer staging.Close()
	_ = staging.Chmod(0o600)

	plainWritten, err := io.Copy(staging, io.LimitReader(dr, maxRestorePlainBytes+1))
	if err != nil {
		return failAudit(fmt.Errorf("backup decrypt failed: %w", err))
	}
	if plainWritten > maxRestorePlainBytes {
		return failAudit(fmt.Errorf("restore blocked: decrypted stream exceeds %d GiB limit", maxRestorePlainBytes>>30))
	}
	// Drain any remaining ciphertext so SHA-256 covers the entire stored blob.
	if _, err := io.Copy(io.Discard, counter); err != nil {
		return failAudit(err)
	}
	if s.signer != nil {
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if err := s.signer.VerifyManifestStrict(manifest, rec.SiteID, rec.Location, rec.Kind, rec.Storage, counter.n, actualSHA); err != nil {
			return failAudit(fmt.Errorf("restore blocked: signature verification failed: %w", err))
		}
	}

	// Phase 1 (Read-Only Preflight): verify tar/gzip/SQL integrity, backend availability, and EVERY
	// database target strictly BEFORE modifying any live files or databases!
	if _, err := staging.Seek(0, io.SeekStart); err != nil {
		return failAudit(err)
	}
	if _, _, decErr, arcErr := verifyDecryptedStream(opCtx, rec.Kind, staging, s.effectiveRehearsalLimits()); decErr != nil || arcErr != nil {
		if decErr != nil {
			return failAudit(fmt.Errorf("restore blocked: stream check failed: %w", decErr))
		}
		return failAudit(fmt.Errorf("restore blocked: archive/sql validation failed: %w", arcErr))
	}

	var filesRestorer FilesRestorer
	if rec.Kind == "files" || rec.Kind == "full" {
		var ok bool
		filesRestorer, ok = s.files.(FilesRestorer)
		if !ok || filesRestorer == nil {
			return failAudit(errors.New("restore failed: file restoration backend not configured"))
		}
	}

	var (
		dbRestorer  DumpRestorer
		sqlSections []sqlSectionSpan
	)
	if rec.Kind == "db" || rec.Kind == "full" {
		sqlStartOffset := int64(0)
		if rec.Kind == "full" {
			if _, err := staging.Seek(0, io.SeekStart); err != nil {
				return failAudit(err)
			}
			oc := &offsetCounterReader{r: staging}
			brGzip := bufio.NewReaderSize(oc, 64<<10)
			gzScan, err := gzip.NewReader(brGzip)
			if err != nil {
				return failAudit(fmt.Errorf("restore gzip header: %w", err))
			}
			gzScan.Multistream(false)
			if _, err := io.Copy(io.Discard, gzScan); err != nil {
				_ = gzScan.Close()
				return failAudit(fmt.Errorf("restore gzip scan: %w", err))
			}
			if err := gzScan.Close(); err != nil {
				return failAudit(fmt.Errorf("restore gzip scan close: %w", err))
			}
			sqlStartOffset = oc.n - int64(brGzip.Buffered())
		}

		if _, err := staging.Seek(sqlStartOffset, io.SeekStart); err != nil {
			return failAudit(err)
		}
		siteDBs, err := s.store.ListDatabasesBySite(opCtx, siteID)
		if err != nil {
			return failAudit(err)
		}
		allowedDBs := make(map[string]bool, len(siteDBs))
		for _, d := range siteDBs {
			allowedDBs[d.Name] = true
		}
		sqlSections, err = scanSQLDumpSections(staging, sqlStartOffset, siteDBs)
		if err != nil {
			return failAudit(fmt.Errorf("parse sql restore sections: %w", err))
		}
		if len(sqlSections) > 0 {
			var ok bool
			dbRestorer, ok = s.dumps.(DumpRestorer)
			if !ok || dbRestorer == nil {
				return failAudit(errors.New("restore failed: database restore engine not configured"))
			}
			for _, sec := range sqlSections {
				if !allowedDBs[sec.dbName] {
					return failAudit(fmt.Errorf("restore blocked: database %q is not owned by site %s", sec.dbName, siteID))
				}
			}
		}
	}

	// Phase 2 (Replay): all files, archive safety, restorer backends, and every DB target are validated.
	var filesRestored int
	var bytesRestored int64
	if rec.Kind == "files" || rec.Kind == "full" {
		if _, err := staging.Seek(0, io.SeekStart); err != nil {
			return failAudit(err)
		}
		br := bufio.NewReaderSize(staging, 64<<10)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return failAudit(fmt.Errorf("restore gzip header: %w", err))
		}
		gz.Multistream(false)
		nFiles, nBytes, extErr := filesRestorer.ExtractTarStream(opCtx, siteID, gz)
		if extErr != nil {
			_ = gz.Close()
			return failAudit(fmt.Errorf("restore files failed: %w", extErr))
		}
		if _, err := io.Copy(io.Discard, gz); err != nil {
			_ = gz.Close()
			return failAudit(fmt.Errorf("restore gzip trailer failed: %w", err))
		}
		if err := gz.Close(); err != nil {
			return failAudit(fmt.Errorf("restore gzip close failed: %w", err))
		}
		filesRestored = nFiles
		bytesRestored = nBytes
	}

	if len(sqlSections) > 0 {
		if err := failpoint.Hit("backup.restore.after_files_before_db"); err != nil {
			return failAudit(err)
		}
	}
	var dbsRestored []string
	for _, sec := range sqlSections {
		sr := io.NewSectionReader(staging, sec.start, sec.end-sec.start)
		if err := dbRestorer.RestoreDatabase(opCtx, sec.dbName, sr); err != nil {
			return failAudit(fmt.Errorf("restore database %s: %w", sec.dbName, err))
		}
		dbsRestored = append(dbsRestored, sec.dbName)
	}

	if dbsRestored == nil {
		dbsRestored = []string{}
	}
	res := &RestoreResult{
		FilesRestored: rec.Kind == "files" || rec.Kind == "full",
		FilesCount:    filesRestored,
		BytesRestored: bytesRestored,
		DBsRestored:   dbsRestored,
		DurationMS:    time.Since(started).Milliseconds(),
	}
	s.writeAudit(ctx, audit.Event{
		Action: "backup.restore",
		Target: siteID,
		Result: "success",
		Extra: map[string]any{
			"name":           name,
			"kind":           rec.Kind,
			"files_restored": filesRestored,
			"bytes_restored": bytesRestored,
			"dbs_restored":   dbsRestored,
			"duration_ms":    res.DurationMS,
		},
	})
	return res, nil
}

type sqlDumpSection struct {
	dbName string
	sql    []byte
}

type sqlSectionSpan struct {
	dbName string
	start  int64
	end    int64
}

// scanSQLDumpSections scans a decrypted SQL stream starting at baseOffset in O(1) RAM,
// returning exact byte ranges [start, end) for each database section so Restore can replay
// directly via io.NewSectionReader without buffering multi-gigabyte dumps in memory.
func scanSQLDumpSections(r io.Reader, baseOffset int64, siteDBs []store.Database) ([]sqlSectionSpan, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	pos := baseOffset
	var (
		out         []sqlSectionSpan
		hasMarkers  bool
		hasNonSpace bool
		curName     string
		curStart    int64
	)

	for {
		lineBytes, readErr := br.ReadBytes('\n')
		lineStart := pos
		lineLen := int64(len(lineBytes))
		pos += lineLen

		if lineLen > 0 {
			if pos-baseOffset > defaultRehearsalMaxPlainBytes {
				return nil, errors.New("sql restore stream exceeds size limit")
			}
			if !hasNonSpace && len(bytes.TrimSpace(lineBytes)) > 0 {
				hasNonSpace = true
			}
			trimmedLine := bytes.TrimRight(lineBytes, "\r\n")
			if bytes.HasPrefix(trimmedLine, []byte(dbDumpStartPrefix)) {
				hasMarkers = true
				if curName != "" {
					return nil, fmt.Errorf("nested db dump section inside %q", curName)
				}
				curName = strings.TrimSpace(string(trimmedLine[len(dbDumpStartPrefix):]))
				if curName == "" {
					return nil, errors.New("empty db dump start marker")
				}
				curStart = pos
			} else if bytes.HasPrefix(trimmedLine, []byte(dbDumpEndPrefix)) {
				hasMarkers = true
				endName := strings.TrimSpace(string(trimmedLine[len(dbDumpEndPrefix):]))
				if curName == "" || endName != curName {
					return nil, fmt.Errorf("mismatched db dump end marker %q (active %q)", endName, curName)
				}
				out = append(out, sqlSectionSpan{dbName: curName, start: curStart, end: lineStart})
				curName = ""
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, readErr
		}
	}
	if curName != "" {
		return nil, fmt.Errorf("unterminated db dump section %q", curName)
	}
	if !hasNonSpace {
		return nil, nil
	}
	if !hasMarkers {
		// Backward compatibility with legacy backups without per-DB markers.
		if len(siteDBs) == 0 {
			return nil, errors.New("backup contains SQL dump but site has no registered database")
		}
		if len(siteDBs) > 1 {
			return nil, errors.New("legacy unmarked SQL dump is ambiguous for multi-database site")
		}
		return []sqlSectionSpan{{dbName: siteDBs[0].Name, start: baseOffset, end: pos}}, nil
	}
	return out, nil
}

// parseSQLDumpSections is a convenience helper over scanSQLDumpSections for in-memory buffers/tests.
func parseSQLDumpSections(raw []byte, siteDBs []store.Database) ([]sqlDumpSection, error) {
	spans, err := scanSQLDumpSections(bytes.NewReader(raw), 0, siteDBs)
	if err != nil {
		return nil, err
	}
	out := make([]sqlDumpSection, 0, len(spans))
	for _, sp := range spans {
		out = append(out, sqlDumpSection{
			dbName: sp.dbName,
			sql:    append([]byte(nil), raw[sp.start:sp.end]...),
		})
	}
	return out, nil
}

// prune, retention aşan en eski yedekleri siler.
func (s *Service) prune(ctx context.Context, siteID string) {
	backups, err := s.store.ListBackupsBySite(ctx, siteID)
	if err != nil {
		return
	}
	if len(backups) <= s.retention {
		return
	}
	// En yeni s.retention korunur; kalanlar (ID sırasıyla en eski) silinir.
	for _, b := range backups[:len(backups)-s.retention] {
		st := s.storage
		if b.Storage == "s3" {
			s3 := s.S3Storage()
			if s3 == nil {
				// Never fall back to local storage when pruning an S3 backup while S3 is disabled.
				continue
			}
			st = s3
		}
		if err := st.Delete(ctx, b.Location); err != nil {
			s.writeAudit(ctx, audit.Event{Action: "backup.prune", Target: siteID, Result: "failed",
				Extra: map[string]any{"name": b.Location, "error": err.Error()}})
			continue
		}
		_ = st.Delete(ctx, ManifestFileName(b.Location))
		if err := s.store.DeleteBackup(ctx, b.ID); err != nil {
			s.writeAudit(ctx, audit.Event{Action: "backup.prune", Target: siteID, Result: "failed",
				Extra: map[string]any{"name": b.Location, "error": "db delete: " + err.Error()}})
		}
	}
}
