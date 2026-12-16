package backup

import (
	"archive/tar"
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
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	// Hard upper bounds during sandbox rehearsal to prevent zip/tar bombs.
	rehearsalMaxFiles      = 200000
	rehearsalMaxPlainBytes = 4 << 30 // 4 GiB
	rehearsalMaxManifest   = 64 << 10
	rehearsalTimeout       = 3 * time.Minute
)

// ErrRehearsalRunning is returned when a restore rehearsal is already running for the site.
var ErrRehearsalRunning = errors.New("a restore rehearsal is already in progress for this site")

// RehearseRestore performs an automated non-destructive restore rehearsal of a
// stored backup in a SINGLE streaming pass (eliminating read-to-decrypt TOCTOU):
//  1. Enforces tenant ownership (backup.SiteID == siteID) and per-site concurrency lock.
//  2. Requires signing keyring to be configured (fail-closed) and reads the sidecar manifest.
//  3. Streams the encrypted backup blob ONCE through TeeReader(SHA-256 + byte counter)
//     into AEAD DecryptReader -> tar.gz (including full gzip CRC32 verification) and/or SQL stream.
//  4. Verifies Ed25519 signature over the exact bytes decrypted in step 3 (site/name/kind/storage/size/sha256).
//  5. Records measurable RPO (seconds) and RTO (ms) in backup_rehearsals + audit_logs.
func (s *Service) RehearseRestore(ctx context.Context, siteID string, backupID int64) (*store.BackupRehearsal, error) {
	if s.signer == nil {
		return nil, errors.New("backup signing keyring is not configured")
	}
	started := time.Now()
	b, err := s.store.GetBackupByID(ctx, backupID)
	if err != nil {
		return nil, err
	}
	if b == nil || b.SiteID != siteID {
		return nil, store.ErrNotFound
	}
	if b.Status != "success" {
		return nil, fmt.Errorf("backup %d is not in success state (status=%s)", backupID, b.Status)
	}

	if !s.tryStartRehearsal(siteID) {
		return nil, ErrRehearsalRunning
	}
	defer s.endRehearsal(siteID)

	runCtx, cancel := context.WithTimeout(ctx, rehearsalTimeout)
	defer cancel()

	targetStorage := s.storage
	if b.Storage == "s3" {
		if s.s3Storage == nil {
			return nil, errors.New("s3 storage is not configured")
		}
		targetStorage = s.s3Storage
	}

	res := store.BackupRehearsal{
		SiteID:         siteID,
		BackupID:       b.ID,
		BackupLocation: b.Location,
		RPOSeconds:     computeRPOSeconds(b.CreatedAt, b.FinishedAt, started),
		Status:         "failed",
	}

	// Read sidecar manifest before opening the backup stream.
	manifest, mErr := readSignedManifest(runCtx, targetStorage, ManifestFileName(b.Location))
	if mErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature manifest missing/invalid: %w", mErr))
	}
	res.KeyVersion = manifest.KeyVersion

	// Single-pass streaming open: hash + count exact ciphertext bytes fed to DecryptReader.
	dlCtx, dlCancel := context.WithCancel(runCtx)
	defer dlCancel()
	rawRC, err := targetStorage.Open(dlCtx, b.Location)
	if err != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("open backup blob: %w", err))
	}
	rc := newIdleDeadlineReader(rawRC, dlCancel, storageReadIdleTimeout)
	defer rc.Close()

	hasher := sha256.New()
	counter := &countingCtxReader{ctx: dlCtx, r: rc, hasher: hasher}

	dr, decInitErr := DecryptReader(s.key, counter)
	if decInitErr != nil {
		// Drain remaining ciphertext so SHA-256 reflects complete blob before signature check.
		_, _ = io.Copy(io.Discard, counter)
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if vErr := s.signer.VerifyManifestStrict(manifest, b.SiteID, b.Location, b.Kind, b.Storage, counter.n, actualSHA); vErr != nil {
			return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature verification failed: %w", vErr))
		}
		res.SignatureValid = true
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("decrypt header failed: %w", decInitErr))
	}

	filesVerified, bytesVerified, decErr, arcErr := verifyDecryptedStream(runCtx, b.Kind, dr)

	// Drain any remaining unread ciphertext bytes so SHA-256 covers the entire stored object
	// (e.g. if archive validation returned early on a bad tar entry).
	if _, drainErr := io.Copy(io.Discard, counter); drainErr != nil && decErr == nil {
		decErr = drainErr
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if vErr := s.signer.VerifyManifestStrict(manifest, b.SiteID, b.Location, b.Kind, b.Storage, counter.n, actualSHA); vErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature verification failed: %w", vErr))
	}
	res.SignatureValid = true

	if decErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("decrypt stream failed: %w", decErr))
	}
	res.DecryptValid = true
	res.FilesVerified = filesVerified
	res.BytesVerified = bytesVerified
	if arcErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("archive/sql verification failed: %w", arcErr))
	}
	res.ArchiveValid = true
	res.Status = "passed"

	return s.finalizeRehearsal(ctx, res, started, nil)
}

func (s *Service) tryStartRehearsal(siteID string) bool {
	s.rehearseMu.Lock()
	defer s.rehearseMu.Unlock()
	if s.rehearsing == nil {
		s.rehearsing = map[string]bool{}
	}
	if s.rehearsing[siteID] {
		return false
	}
	s.rehearsing[siteID] = true
	return true
}

func (s *Service) endRehearsal(siteID string) {
	s.rehearseMu.Lock()
	delete(s.rehearsing, siteID)
	s.rehearseMu.Unlock()
}

type countingCtxReader struct {
	ctx    context.Context
	r      io.Reader
	hasher io.Writer
	n      int64
}

func (c *countingCtxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		_, _ = c.hasher.Write(p[:n])
	}
	return n, err
}

func (s *Service) finalizeRehearsal(ctx context.Context, res store.BackupRehearsal, started time.Time, runErr error) (*store.BackupRehearsal, error) {
	res.RTOMS = time.Since(started).Milliseconds()
	if res.RTOMS < 1 {
		res.RTOMS = 1
	}
	if runErr != nil {
		res.Status = "failed"
		res.ErrorMessage = runErr.Error()
	}

	// Persist evidence even if caller ctx was close to deadline.
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	id, dbErr := s.store.InsertBackupRehearsal(dbCtx, res)
	if dbErr != nil {
		return nil, dbErr
	}
	res.ID = id
	res.CreatedAt = time.Now().UTC().Format(time.RFC3339)

	auditResult := "success"
	if res.Status != "passed" {
		auditResult = "failed"
	}
	s.writeAudit(dbCtx, audit.Event{
		Action: "backup.rehearse",
		Target: res.SiteID,
		Result: auditResult,
		Extra: map[string]any{
			"backup_id":       res.BackupID,
			"location":        res.BackupLocation,
			"signature_valid": res.SignatureValid,
			"decrypt_valid":   res.DecryptValid,
			"archive_valid":   res.ArchiveValid,
			"files_verified":  res.FilesVerified,
			"bytes_verified":  res.BytesVerified,
			"rpo_seconds":     res.RPOSeconds,
			"rto_ms":          res.RTOMS,
			"key_version":     res.KeyVersion,
			"error":           res.ErrorMessage,
		},
	})
	return &res, runErr
}

func readSignedManifest(ctx context.Context, st Storage, name string) (SignedManifest, error) {
	rc, err := st.Open(ctx, name)
	if err != nil {
		return SignedManifest{}, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, rehearsalMaxManifest+1))
	if err != nil {
		return SignedManifest{}, err
	}
	if len(raw) > rehearsalMaxManifest {
		return SignedManifest{}, errors.New("signed manifest exceeds maximum allowed size")
	}
	var m SignedManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return SignedManifest{}, err
	}
	return m, nil
}

// decryptTrackingReader distinguishes AEAD decryption errors from archive format errors.
type decryptTrackingReader struct {
	ctx       context.Context
	r         io.Reader
	failedErr error
}

func (d *decryptTrackingReader) Read(p []byte) (int, error) {
	if err := d.ctx.Err(); err != nil {
		d.failedErr = err
		return 0, err
	}
	n, err := d.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		d.failedErr = err
	}
	return n, err
}

func verifyDecryptedStream(ctx context.Context, kind string, dr io.Reader) (files int, totalBytes int64, decryptErr error, archiveErr error) {
	tracker := &decryptTrackingReader{ctx: ctx, r: dr}
	br := bufio.NewReaderSize(tracker, 64<<10)

	if kind == "db" {
		n, err := verifySQLDumpStream(ctx, br)
		if tracker.failedErr != nil {
			return 0, n, tracker.failedErr, nil
		}
		if err != nil {
			return 0, n, nil, err
		}
		return 1, n, nil, nil
	}

	// "files" or "full": first segment must be a valid gzip-compressed tar archive.
	gz, err := gzip.NewReader(br)
	if err != nil {
		if tracker.failedErr != nil {
			return 0, 0, tracker.failedErr, nil
		}
		return 0, 0, nil, fmt.Errorf("invalid gzip header: %w", err)
	}
	// Disable multistream so trailing SQL dumps in "full" backups remain unread in br.
	gz.Multistream(false)

	tr := tar.NewReader(gz)
	for {
		if err := ctx.Err(); err != nil {
			_ = gz.Close()
			return files, totalBytes, err, nil
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gz.Close()
			if tracker.failedErr != nil {
				return files, totalBytes, tracker.failedErr, nil
			}
			return files, totalBytes, nil, fmt.Errorf("corrupt tar entry: %w", err)
		}
		if err := validateTarEntryPath(hdr); err != nil {
			_ = gz.Close()
			return files, totalBytes, nil, err
		}
		files++
		if files > rehearsalMaxFiles {
			_ = gz.Close()
			return files, totalBytes, nil, fmt.Errorf("archive exceeds max entry limit (%d)", rehearsalMaxFiles)
		}
		if hdr.Typeflag == tar.TypeReg {
			if hdr.Size < 0 || totalBytes+hdr.Size > rehearsalMaxPlainBytes {
				_ = gz.Close()
				return files, totalBytes, nil, errors.New("archive exceeds maximum allowed uncompressed size")
			}
			copied, cErr := io.Copy(io.Discard, io.LimitReader(tr, rehearsalMaxPlainBytes-totalBytes+1))
			totalBytes += copied
			if cErr != nil {
				_ = gz.Close()
				if tracker.failedErr != nil {
					return files, totalBytes, tracker.failedErr, nil
				}
				return files, totalBytes, nil, fmt.Errorf("read tar entry %q: %w", hdr.Name, cErr)
			}
			if totalBytes > rehearsalMaxPlainBytes {
				_ = gz.Close()
				return files, totalBytes, nil, errors.New("archive exceeds maximum allowed uncompressed size")
			}
		}
	}

	// Drain gzip stream completely to io.EOF so gzip CRC32 & ISIZE trailer are strictly verified
	// and never leak into the trailing SQL stream!
	if _, err := io.Copy(io.Discard, gz); err != nil {
		_ = gz.Close()
		if tracker.failedErr != nil {
			return files, totalBytes, tracker.failedErr, nil
		}
		return files, totalBytes, nil, fmt.Errorf("gzip trailer checksum mismatch: %w", err)
	}
	if err := gz.Close(); err != nil {
		if tracker.failedErr != nil {
			return files, totalBytes, tracker.failedErr, nil
		}
		return files, totalBytes, nil, fmt.Errorf("gzip close error: %w", err)
	}

	if kind == "full" {
		// Drain appended SQL dumps in "full" backups so every AEAD chunk is verified.
		remBytes, remErr := verifySQLDumpStream(ctx, br)
		if tracker.failedErr != nil {
			return files, totalBytes + remBytes, tracker.failedErr, nil
		}
		if remErr != nil {
			return files, totalBytes + remBytes, nil, remErr
		}
		totalBytes += remBytes
	} else {
		// For "files" backups, verify stream ends cleanly at AEAD final chunk with zero unexpected trailing plaintext.
		extra, err := io.Copy(io.Discard, io.LimitReader(br, 64))
		if tracker.failedErr != nil {
			return files, totalBytes, tracker.failedErr, nil
		}
		if err != nil {
			return files, totalBytes, nil, fmt.Errorf("trailing stream read error: %w", err)
		}
		if extra > 0 {
			return files, totalBytes, nil, errors.New("unexpected trailing data after tar.gz archive in files backup")
		}
	}
	return files, totalBytes, nil, nil
}

func isUnsafeRelPath(p string) bool {
	if p == "" || strings.ContainsRune(p, 0) {
		return true
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || strings.Contains(p, "\\") {
		return true
	}
	// Reject Windows drive-letter style paths (e.g. C:/...)
	if len(p) >= 2 && p[1] == ':' {
		return true
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	return clean == ".." || strings.HasPrefix(clean, "../")
}

func validateTarEntryPath(hdr *tar.Header) error {
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
		// Allowed entry types (matches fm.ArchiveService.ExtractTarStream which rejects symlinks/hardlinks)
	case tar.TypeSymlink, tar.TypeLink:
		return fmt.Errorf("disallowed symlink/hardlink entry %q in backup archive", hdr.Name)
	default:
		return fmt.Errorf("disallowed special tar entry type %q for %q", hdr.Typeflag, hdr.Name)
	}
	if hdr.Mode&0o6000 != 0 {
		return fmt.Errorf("disallowed setuid/setgid mode %04o in archive entry %q", hdr.Mode, hdr.Name)
	}
	if isUnsafeRelPath(hdr.Name) {
		return fmt.Errorf("unsafe archive entry path: %q", hdr.Name)
	}
	return nil
}

func verifySQLDumpStream(ctx context.Context, r io.Reader) (int64, error) {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > rehearsalMaxPlainBytes {
				return total, errors.New("decrypted stream exceeds maximum allowed rehearsal size")
			}
			if bytes.IndexByte(buf[:n], 0) >= 0 {
				return total, errors.New("unexpected NUL byte in SQL dump stream")
			}
		}
		if errors.Is(err, io.EOF) {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func computeRPOSeconds(createdAt string, finishedAt *string, now time.Time) int64 {
	ts := createdAt
	if finishedAt != nil && *finishedAt != "" {
		ts = *finishedAt
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, ts); err == nil {
			sec := int64(now.UTC().Sub(parsed.UTC()).Seconds())
			if sec < 0 {
				return 0
			}
			return sec
		}
	}
	return 0
}
