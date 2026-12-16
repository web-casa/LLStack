package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
)

// ExternalRestoreRequest describes an L3 cross-node disaster recovery restore from
// an exported encrypted backup blob, its signed Ed25519 manifest, and offline key material.
type ExternalRestoreRequest struct {
	TargetSiteID string
	SourceSiteID string            // optional: if non-empty, manifest.SiteID MUST match
	BackupPath   string            // local path to exported .apbk ciphertext blob
	ManifestPath string            // local path to exported .apbk.sig.json (required, fail-closed)
	MasterKey    []byte            // 32-byte AES-256 master key from source node (defaults to Service key if nil)
	Verifier     *SigningKeyring   // source node's Ed25519 public keyring (required, fail-closed)
	DBMap        map[string]string // optional source DB -> target DB mapping (all target DBs must belong to TargetSiteID)
}

// DRRestoreResult reports phase timings and verified counts for an L3 cross-VM DR restore.
// TotalRTOMS measures true end-to-end recovery duration (distinct from L1 integrity verify_ms).
type DRRestoreResult struct {
	Tier          string   `json:"tier"`
	SourceSiteID  string   `json:"source_site_id"`
	TargetSiteID  string   `json:"target_site_id"`
	BackupName    string   `json:"backup_name"`
	Kind          string   `json:"kind"`
	KeyVersion    string   `json:"key_version"`
	FilesRestored bool     `json:"files_restored"`
	FilesCount    int      `json:"files_count"`
	BytesRestored int64    `json:"bytes_restored"`
	DBsRestored   []string `json:"dbs_restored"`
	VerifyMS      int64    `json:"verify_ms"`
	FilesMS       int64    `json:"files_ms"`
	DBMS          int64    `json:"db_ms"`
	TotalRTOMS    int64    `json:"total_rto_ms"`
}

// RestoreExternal performs a fail-closed L3 Disaster Recovery restore of an external encrypted
// backup into TargetSiteID on an independent server:
//  1. Requires a signed manifest and Ed25519 verifier keyring (fail-closed).
//  2. Verifies TargetSiteID exists in SQLite and acquires per-site concurrency lock.
//  3. Streams ciphertext ONCE through SHA-256 + AEAD DecryptReader into 0600 temp staging.
//  4. Verifies Ed25519 signature over the exact decrypted ciphertext bytes and metadata.
//  5. Performs read-only preflight over tar/gzip + SQL sections and verifies EVERY mapped
//     target database belongs to TargetSiteID BEFORE mutating live files or databases.
//  6. Replays files via sandboxed FilesRestorer and SQL via DumpRestorer, reporting true RTO.
func (s *Service) RestoreExternal(ctx context.Context, req ExternalRestoreRequest) (*DRRestoreResult, error) {
	started := time.Now()
	if strings.TrimSpace(req.TargetSiteID) == "" {
		return nil, errors.New("dr-restore: target site_id is required")
	}
	if strings.TrimSpace(req.BackupPath) == "" || strings.TrimSpace(req.ManifestPath) == "" {
		return nil, errors.New("dr-restore: backup and manifest paths are required")
	}
	if req.Verifier == nil {
		return nil, errors.New("dr-restore: Ed25519 signing verifier keyring is required (fail-closed)")
	}

	key := req.MasterKey
	if len(key) == 0 {
		key = s.key
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("dr-restore: master key must be 32 bytes (got %d)", len(key))
	}

	if !s.tryStartSiteOp(req.TargetSiteID) {
		return nil, ErrBackupRunning
	}
	defer s.endSiteOp(req.TargetSiteID)

	st, err := s.store.GetSite(ctx, req.TargetSiteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("dr-restore: target site not found: %s", req.TargetSiteID)
	}

	failAudit := func(cause error) (*DRRestoreResult, error) {
		s.writeAudit(ctx, audit.Event{
			Action: "backup.dr_restore",
			Target: req.TargetSiteID,
			Result: "failed",
			Extra:  map[string]any{"source_site": req.SourceSiteID, "error": cause.Error()},
		})
		return nil, cause
	}

	// Refuse symlink/non-regular input files.
	for label, p := range map[string]string{"manifest": req.ManifestPath, "backup": req.BackupPath} {
		fi, lErr := os.Lstat(p)
		if lErr != nil {
			return failAudit(fmt.Errorf("dr-restore stat %s: %w", label, lErr))
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return failAudit(fmt.Errorf("dr-restore refusing symlink or non-regular %s file", label))
		}
	}

	rawManifest, err := os.ReadFile(req.ManifestPath)
	if err != nil {
		return failAudit(fmt.Errorf("dr-restore read manifest: %w", err))
	}
	if int64(len(rawManifest)) > rehearsalMaxManifest {
		return failAudit(errors.New("dr-restore: manifest exceeds maximum allowed size"))
	}
	var manifest SignedManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return failAudit(fmt.Errorf("dr-restore parse manifest: %w", err))
	}
	expectedSource := strings.TrimSpace(req.SourceSiteID)
	if expectedSource == "" {
		expectedSource = manifest.SiteID
	}
	if expectedSource == "" {
		return failAudit(errors.New("dr-restore: manifest missing site_id"))
	}
	if manifest.Kind != "full" && manifest.Kind != "files" && manifest.Kind != "db" {
		return failAudit(fmt.Errorf("dr-restore: unsupported backup kind %q", manifest.Kind))
	}

	opCtx, opCancel := context.WithTimeout(ctx, restoreOverallTimeout)
	defer opCancel()

	// Phase 1: Single-pass hash + decrypt + Ed25519 signature verification + read-only archive/SQL preflight.
	verifyStart := time.Now()
	bf, err := os.Open(req.BackupPath)
	if err != nil {
		return failAudit(fmt.Errorf("dr-restore open backup: %w", err))
	}
	defer bf.Close()

	hasher := sha256.New()
	counter := &countingCtxReader{ctx: opCtx, r: bf, hasher: hasher}
	dr, err := DecryptReader(key, counter)
	if err != nil {
		return failAudit(fmt.Errorf("dr-restore decrypt header: %w", err))
	}

	staging, err := os.CreateTemp("", "llstack-dr-*")
	if err != nil {
		return failAudit(err)
	}
	stagingName := staging.Name()
	defer os.Remove(stagingName)
	defer staging.Close()
	_ = staging.Chmod(0o600)

	plainWritten, err := io.Copy(staging, io.LimitReader(dr, maxRestorePlainBytes+1))
	if err != nil {
		return failAudit(fmt.Errorf("dr-restore decrypt payload: %w", err))
	}
	if plainWritten > maxRestorePlainBytes {
		return failAudit(fmt.Errorf("dr-restore blocked: decrypted stream exceeds %d GiB limit", maxRestorePlainBytes>>30))
	}
	if _, err := io.Copy(io.Discard, counter); err != nil {
		return failAudit(err)
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if err := req.Verifier.VerifyManifestStrict(
		manifest,
		expectedSource,
		manifest.BackupName,
		manifest.Kind,
		manifest.Storage,
		counter.n,
		actualSHA,
	); err != nil {
		return failAudit(fmt.Errorf("dr-restore blocked: signature verification failed: %w", err))
	}

	if _, err := staging.Seek(0, io.SeekStart); err != nil {
		return failAudit(err)
	}
	if _, _, decErr, arcErr := verifyDecryptedStream(opCtx, manifest.Kind, staging, s.effectiveRehearsalLimits()); decErr != nil || arcErr != nil {
		if decErr != nil {
			return failAudit(fmt.Errorf("dr-restore blocked: stream check failed: %w", decErr))
		}
		return failAudit(fmt.Errorf("dr-restore blocked: archive/sql check failed: %w", arcErr))
	}

	var filesRestorer FilesRestorer
	if manifest.Kind == "files" || manifest.Kind == "full" {
		var ok bool
		filesRestorer, ok = s.files.(FilesRestorer)
		if !ok || filesRestorer == nil {
			return failAudit(errors.New("dr-restore failed: file restoration backend not configured"))
		}
	}

	type mappedSQLSection struct {
		sourceDB string
		targetDB string
		start    int64
		end      int64
	}
	var (
		dbRestorer     DumpRestorer
		mappedSections []mappedSQLSection
	)
	if manifest.Kind == "db" || manifest.Kind == "full" {
		sqlStartOffset := int64(0)
		if manifest.Kind == "full" {
			if _, err := staging.Seek(0, io.SeekStart); err != nil {
				return failAudit(err)
			}
			oc := &offsetCounterReader{r: staging}
			brGzip := bufio.NewReaderSize(oc, 64<<10)
			gzScan, err := gzip.NewReader(brGzip)
			if err != nil {
				return failAudit(fmt.Errorf("dr-restore gzip header: %w", err))
			}
			gzScan.Multistream(false)
			if _, err := io.Copy(io.Discard, gzScan); err != nil {
				_ = gzScan.Close()
				return failAudit(fmt.Errorf("dr-restore gzip scan: %w", err))
			}
			if err := gzScan.Close(); err != nil {
				return failAudit(fmt.Errorf("dr-restore gzip scan close: %w", err))
			}
			sqlStartOffset = oc.n - int64(brGzip.Buffered())
		}
		if _, err := staging.Seek(sqlStartOffset, io.SeekStart); err != nil {
			return failAudit(err)
		}
		targetDBs, err := s.store.ListDatabasesBySite(opCtx, req.TargetSiteID)
		if err != nil {
			return failAudit(err)
		}
		allowedTargetDBs := make(map[string]bool, len(targetDBs))
		for _, d := range targetDBs {
			allowedTargetDBs[d.Name] = true
		}
		rawSections, err := scanSQLDumpSections(staging, sqlStartOffset, targetDBs)
		if err != nil {
			return failAudit(fmt.Errorf("dr-restore parse sql sections: %w", err))
		}
		if len(rawSections) > 0 {
			var ok bool
			dbRestorer, ok = s.dumps.(DumpRestorer)
			if !ok || dbRestorer == nil {
				return failAudit(errors.New("dr-restore failed: database restore engine not configured"))
			}
			for _, sec := range rawSections {
				targetName := sec.dbName
				if mapped, exists := req.DBMap[sec.dbName]; exists && strings.TrimSpace(mapped) != "" {
					targetName = strings.TrimSpace(mapped)
				}
				if !allowedTargetDBs[targetName] {
					return failAudit(fmt.Errorf("dr-restore blocked: target database %q (from source %q) is not owned by target site %s", targetName, sec.dbName, req.TargetSiteID))
				}
				mappedSections = append(mappedSections, mappedSQLSection{
					sourceDB: sec.dbName,
					targetDB: targetName,
					start:    sec.start,
					end:      sec.end,
				})
			}
		}
	}
	verifyMS := time.Since(verifyStart).Milliseconds()

	// Phase 2a: Files replay into target site sandbox.
	var filesCount int
	var bytesRestored int64
	var filesMS int64
	if manifest.Kind == "files" || manifest.Kind == "full" {
		fStart := time.Now()
		if _, err := staging.Seek(0, io.SeekStart); err != nil {
			return failAudit(err)
		}
		br := bufio.NewReaderSize(staging, 64<<10)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return failAudit(fmt.Errorf("dr-restore gzip header: %w", err))
		}
		gz.Multistream(false)
		nFiles, nBytes, extErr := filesRestorer.ExtractTarStream(opCtx, req.TargetSiteID, gz)
		if extErr != nil {
			_ = gz.Close()
			return failAudit(fmt.Errorf("dr-restore files failed: %w", extErr))
		}
		if _, err := io.Copy(io.Discard, gz); err != nil {
			_ = gz.Close()
			return failAudit(fmt.Errorf("dr-restore gzip trailer: %w", err))
		}
		if err := gz.Close(); err != nil {
			return failAudit(fmt.Errorf("dr-restore gzip close: %w", err))
		}
		filesCount = nFiles
		bytesRestored = nBytes
		filesMS = time.Since(fStart).Milliseconds()
	}

	// Phase 2b: SQL replay into authorized target databases.
	dbStart := time.Now()
	dbsRestored := make([]string, 0, len(mappedSections))
	for _, sec := range mappedSections {
		sr := io.NewSectionReader(staging, sec.start, sec.end-sec.start)
		if err := dbRestorer.RestoreDatabase(opCtx, sec.targetDB, sr); err != nil {
			return failAudit(fmt.Errorf("dr-restore database %s: %w", sec.targetDB, err))
		}
		dbsRestored = append(dbsRestored, sec.targetDB)
	}
	dbMS := time.Since(dbStart).Milliseconds()

	totalMS := time.Since(started).Milliseconds()
	if totalMS <= 0 {
		totalMS = 1
	}
	res := &DRRestoreResult{
		Tier:          "L3_disaster_recovery",
		SourceSiteID:  expectedSource,
		TargetSiteID:  req.TargetSiteID,
		BackupName:    manifest.BackupName,
		Kind:          manifest.Kind,
		KeyVersion:    manifest.KeyVersion,
		FilesRestored: manifest.Kind == "files" || manifest.Kind == "full",
		FilesCount:    filesCount,
		BytesRestored: bytesRestored,
		DBsRestored:   dbsRestored,
		VerifyMS:      verifyMS,
		FilesMS:       filesMS,
		DBMS:          dbMS,
		TotalRTOMS:    totalMS,
	}
	s.writeAudit(ctx, audit.Event{
		Action: "backup.dr_restore",
		Target: req.TargetSiteID,
		Result: "success",
		Extra: map[string]any{
			"tier":           res.Tier,
			"source_site":    expectedSource,
			"backup_name":    manifest.BackupName,
			"files_count":    filesCount,
			"bytes_restored": bytesRestored,
			"dbs_restored":   dbsRestored,
			"verify_ms":      verifyMS,
			"total_rto_ms":   totalMS,
		},
	})
	return res, nil
}
