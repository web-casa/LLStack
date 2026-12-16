package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

// RehearseRestoreL2 performs a Tier-2 (L2_extract) backup restoration rehearsal:
//  1. Verifies Ed25519 manifest signature & AEAD decryption over exact stored ciphertext.
//  2. Extracts tar.gz contents into an isolated temporary sandbox using os.OpenRoot,
//     rejecting path traversal, absolute paths, and unsafe device/symlink escapes.
//  3. Measures verify_ms (cryptographic integrity) and extract_ms (real disk extraction)
//     separately and cleans up the sandbox before returning.
func (s *Service) RehearseRestoreL2(ctx context.Context, siteID string, backupID int64) (*store.BackupRehearsal, error) {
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

	limits := s.effectiveRehearsalLimits()
	runCtx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	targetStorage := s.storage
	if b.Storage == "s3" {
		s3 := s.S3Storage()
		if s3 == nil {
			return nil, errors.New("s3 storage is not configured")
		}
		targetStorage = s3
	}

	res := store.BackupRehearsal{
		SiteID:         siteID,
		BackupID:       b.ID,
		BackupLocation: b.Location,
		Tier:           "L2_extract",
		RPOSeconds:     computeRPOSeconds(b.CreatedAt, b.FinishedAt, started),
		Status:         "failed",
	}

	manifest, mErr := readSignedManifest(runCtx, targetStorage, ManifestFileName(b.Location))
	if mErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature manifest missing/invalid: %w", mErr))
	}
	res.KeyVersion = manifest.KeyVersion

	sandboxDir, err := os.MkdirTemp("", "llstack-rehearse-l2-*")
	if err != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("create L2 sandbox: %w", err))
	}
	defer os.RemoveAll(sandboxDir)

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
		_, _ = io.Copy(io.Discard, counter)
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if vErr := s.signer.VerifyManifestStrict(manifest, b.SiteID, b.Location, b.Kind, b.Storage, counter.n, actualSHA); vErr != nil {
			return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature verification failed: %w", vErr))
		}
		res.SignatureValid = true
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("decrypt header failed: %w", decInitErr))
	}

	extractStart := time.Now()
	filesExtracted, bytesExtracted, extractErr := extractBackupIntoSandbox(runCtx, b.Kind, dr, sandboxDir, limits)
	extractElapsed := time.Since(extractStart).Milliseconds()
	if extractElapsed < 1 {
		extractElapsed = 1
	}
	res.ExtractMS = extractElapsed

	if _, drainErr := io.Copy(io.Discard, counter); drainErr != nil && extractErr == nil {
		extractErr = drainErr
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if vErr := s.signer.VerifyManifestStrict(manifest, b.SiteID, b.Location, b.Kind, b.Storage, counter.n, actualSHA); vErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("signature verification failed: %w", vErr))
	}
	res.SignatureValid = true
	res.DecryptValid = true
	res.FilesVerified = filesExtracted
	res.BytesVerified = bytesExtracted

	if extractErr != nil {
		return s.finalizeRehearsal(ctx, res, started, fmt.Errorf("L2 sandbox extraction failed: %w", extractErr))
	}
	res.ArchiveValid = true
	res.Status = "passed"
	return s.finalizeRehearsal(ctx, res, started, nil)
}

func extractBackupIntoSandbox(ctx context.Context, kind string, r io.Reader, sandboxDir string, lim RehearsalLimits) (int, int64, error) {
	if kind == "db" {
		// Validate SQL stream cleanly into sandbox/dump.sql
		outPath := filepath.Join(sandboxDir, "dump.sql")
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return 0, 0, err
		}
		defer f.Close()
		n, err := io.Copy(f, io.LimitReader(r, lim.MaxPlainBytes+1))
		if err != nil {
			return 0, n, err
		}
		if n > lim.MaxPlainBytes {
			return 0, n, fmt.Errorf("L2 SQL stream exceeded max plain bytes (%d)", lim.MaxPlainBytes)
		}
		if n == 0 {
			return 0, 0, errors.New("empty SQL backup stream")
		}
		if head, rErr := os.ReadFile(outPath); rErr == nil && bytes.IndexByte(head, 0) >= 0 {
			return 0, n, errors.New("SQL backup stream contains NUL bytes")
		}
		return 1, n, nil
	}

	root, err := os.OpenRoot(sandboxDir)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()

	br := bufio.NewReader(r)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return 0, 0, fmt.Errorf("gzip open: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := 0
	var totalBytes int64

	for {
		if err := ctx.Err(); err != nil {
			return files, totalBytes, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, totalBytes, fmt.Errorf("tar header: %w", err)
		}
		files++
		if files > lim.MaxFiles {
			return files, totalBytes, fmt.Errorf("archive entry count exceeded limit (%d)", lim.MaxFiles)
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if clean == "." || clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return files, totalBytes, fmt.Errorf("unsafe archive entry path: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(root, clean); err != nil {
				return files, totalBytes, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if parent := path.Dir(clean); parent != "." && parent != "" {
				if err := mkdirAllRoot(root, parent); err != nil {
					return files, totalBytes, err
				}
			}
			f, err := root.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return files, totalBytes, err
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, lim.MaxPlainBytes-totalBytes+1))
			f.Close()
			totalBytes += n
			if copyErr != nil {
				return files, totalBytes, copyErr
			}
			if totalBytes > lim.MaxPlainBytes {
				return files, totalBytes, fmt.Errorf("extracted bytes exceeded limit (%d)", lim.MaxPlainBytes)
			}
		case tar.TypeSymlink, tar.TypeLink:
			// Verify link target cannot escape sandbox (reject absolute targets or .. escapes)
			if strings.HasPrefix(hdr.Linkname, "/") || strings.Contains(hdr.Linkname, "..") {
				return files, totalBytes, fmt.Errorf("unsafe archive link target %q -> %q", hdr.Name, hdr.Linkname)
			}
		default:
			return files, totalBytes, fmt.Errorf("unsupported archive entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return files, totalBytes, nil
}

func mkdirAllRoot(root *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(cur, 0o750); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}
