package store

import (
	"context"
	"database/sql"
	"fmt"
)

// --- WordPress Toolkit Store Models ---

type WPInstance struct {
	SiteID        string `json:"site_id"`
	WPPath        string `json:"wp_path"`
	WPVersion     string `json:"wp_version"`
	SiteURL       string `json:"site_url"`
	TablePrefix   string `json:"table_prefix"`
	AutoUpdate    string `json:"auto_update"`
	SecurityScore int    `json:"security_score"`
	LastScanJSON  string `json:"last_scan_json"`
	LastScanAt    string `json:"last_scan_at"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

func (s *Store) UpsertWPInstance(ctx context.Context, w WPInstance) error {
	if w.TablePrefix == "" {
		w.TablePrefix = "wp_"
	}
	insertAuto := w.AutoUpdate
	if insertAuto == "" {
		insertAuto = `{"core":"minor","plugins":false,"themes":false}`
	}
	if w.LastScanJSON == "" {
		w.LastScanJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO wp_instances
		(site_id, wp_path, wp_version, site_url, table_prefix, auto_update, security_score, last_scan_json, last_scan_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(site_id) DO UPDATE SET
			wp_path = excluded.wp_path,
			wp_version = excluded.wp_version,
			site_url = excluded.site_url,
			table_prefix = excluded.table_prefix,
			auto_update = CASE WHEN ? != '' THEN ? ELSE wp_instances.auto_update END,
			security_score = excluded.security_score,
			last_scan_json = excluded.last_scan_json,
			last_scan_at = excluded.last_scan_at,
			updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`,
		w.SiteID, w.WPPath, w.WPVersion, w.SiteURL, w.TablePrefix, insertAuto, w.SecurityScore, w.LastScanJSON, w.LastScanAt,
		w.AutoUpdate, w.AutoUpdate)
	if err != nil {
		return fmt.Errorf("upsert wp_instance: %w", err)
	}
	return nil
}

func (s *Store) GetWPInstance(ctx context.Context, siteID string) (*WPInstance, error) {
	var w WPInstance
	err := s.db.QueryRowContext(ctx, `SELECT site_id, wp_path, wp_version, site_url, table_prefix, auto_update, security_score, last_scan_json, last_scan_at, created_at, updated_at
		FROM wp_instances WHERE site_id = ?`, siteID).Scan(
		&w.SiteID, &w.WPPath, &w.WPVersion, &w.SiteURL, &w.TablePrefix, &w.AutoUpdate,
		&w.SecurityScore, &w.LastScanJSON, &w.LastScanAt, &w.CreatedAt, &w.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get wp_instance: %w", err)
	}
	return &w, nil
}

func (s *Store) ListWPInstances(ctx context.Context) ([]WPInstance, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT site_id, wp_path, wp_version, site_url, table_prefix, auto_update, security_score, last_scan_json, last_scan_at, created_at, updated_at
		FROM wp_instances ORDER BY site_id`)
	if err != nil {
		return nil, fmt.Errorf("list wp_instances: %w", err)
	}
	defer rows.Close()
	out := []WPInstance{}
	for rows.Next() {
		var w WPInstance
		if err := rows.Scan(&w.SiteID, &w.WPPath, &w.WPVersion, &w.SiteURL, &w.TablePrefix, &w.AutoUpdate,
			&w.SecurityScore, &w.LastScanJSON, &w.LastScanAt, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWPAutoUpdate(ctx context.Context, siteID, policyJSON string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE wp_instances SET auto_update = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE site_id = ?`, policyJSON, siteID)
	if err != nil {
		return fmt.Errorf("update wp auto_update: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type WPVulnerability struct {
	ID              string  `json:"id"`
	SoftwareType    string  `json:"software_type"`
	Slug            string  `json:"slug"`
	Title           string  `json:"title"`
	CVE             string  `json:"cve"`
	CVSSScore       float64 `json:"cvss_score"`
	Severity        string  `json:"severity"`
	AffectedFrom    string  `json:"affected_from"`
	AffectedTo      string  `json:"affected_to"`
	PatchedVersions string  `json:"patched_versions"`
	ReferenceURL    string  `json:"reference_url"`
	UpdatedAt       string  `json:"updated_at"`
}

func (s *Store) ReplaceWPVulnerabilities(ctx context.Context, items []WPVulnerability) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM wp_vulnerabilities`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO wp_vulnerabilities
		(id, software_type, slug, title, cve, cvss_score, severity, affected_from, affected_to, patched_versions, reference_url)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, v := range items {
		if _, err := stmt.ExecContext(ctx, v.ID, v.SoftwareType, v.Slug, v.Title, v.CVE,
			v.CVSSScore, v.Severity, v.AffectedFrom, v.AffectedTo, v.PatchedVersions, v.ReferenceURL); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) FindWPVulnerabilities(ctx context.Context, softwareType, slug string) ([]WPVulnerability, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, software_type, slug, title, cve, cvss_score, severity, affected_from, affected_to, patched_versions, reference_url, updated_at
		FROM wp_vulnerabilities WHERE software_type = ? AND slug = ? ORDER BY cvss_score DESC`, softwareType, slug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WPVulnerability{}
	for rows.Next() {
		var v WPVulnerability
		if err := rows.Scan(&v.ID, &v.SoftwareType, &v.Slug, &v.Title, &v.CVE,
			&v.CVSSScore, &v.Severity, &v.AffectedFrom, &v.AffectedTo, &v.PatchedVersions, &v.ReferenceURL, &v.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) CountWPVulnerabilities(ctx context.Context) (int, string, error) {
	var count int
	var lastUpdated sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(updated_at) FROM wp_vulnerabilities`).Scan(&count, &lastUpdated); err != nil {
		return 0, "", err
	}
	return count, lastUpdated.String, nil
}

// --- Optimizer Snapshots ---

type OptimizerSnapshot struct {
	ID          int64  `json:"id"`
	Service     string `json:"service"`
	Tier        string `json:"tier"`
	TargetPath  string `json:"target_path"`
	PrevContent string `json:"prev_content"`
	NewContent  string `json:"new_content"`
	DiffSummary string `json:"diff_summary"`
	Status      string `json:"status"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   string `json:"created_at"`
}

func (s *Store) InsertOptimizerSnapshot(ctx context.Context, snap OptimizerSnapshot) (int64, error) {
	if snap.Status == "" {
		snap.Status = "applied"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO optimizer_snapshots
		(service, tier, target_path, prev_content, new_content, diff_summary, status, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.Service, snap.Tier, snap.TargetPath, snap.PrevContent, snap.NewContent, snap.DiffSummary, snap.Status, snap.CreatedBy)
	if err != nil {
		return 0, fmt.Errorf("insert optimizer snapshot: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetOptimizerSnapshot(ctx context.Context, id int64) (*OptimizerSnapshot, error) {
	var snap OptimizerSnapshot
	err := s.db.QueryRowContext(ctx, `SELECT id, service, tier, target_path, prev_content, new_content, diff_summary, status, created_by, created_at
		FROM optimizer_snapshots WHERE id = ?`, id).Scan(
		&snap.ID, &snap.Service, &snap.Tier, &snap.TargetPath, &snap.PrevContent,
		&snap.NewContent, &snap.DiffSummary, &snap.Status, &snap.CreatedBy, &snap.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get optimizer snapshot: %w", err)
	}
	return &snap, nil
}

func (s *Store) ListOptimizerSnapshots(ctx context.Context, limit int) ([]OptimizerSnapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, service, tier, target_path, prev_content, new_content, diff_summary, status, created_by, created_at
		FROM optimizer_snapshots ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list optimizer snapshots: %w", err)
	}
	defer rows.Close()
	out := []OptimizerSnapshot{}
	for rows.Next() {
		var snap OptimizerSnapshot
		if err := rows.Scan(&snap.ID, &snap.Service, &snap.Tier, &snap.TargetPath, &snap.PrevContent,
			&snap.NewContent, &snap.DiffSummary, &snap.Status, &snap.CreatedBy, &snap.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

func (s *Store) UpdateOptimizerSnapshotStatus(ctx context.Context, id int64, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE optimizer_snapshots SET status = ? WHERE id = ?`, status, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Backup Restore Rehearsals ---

type BackupRehearsal struct {
	ID             int64  `json:"id"`
	SiteID         string `json:"site_id"`
	BackupID       int64  `json:"backup_id"`
	BackupLocation string `json:"backup_location"`
	Tier           string `json:"tier"` // "L1_integrity" (streaming signature/decrypt/archive check; not L2/L3 full business restore)
	SignatureValid bool   `json:"signature_valid"`
	DecryptValid   bool   `json:"decrypt_valid"`
	ArchiveValid   bool   `json:"archive_valid"`
	FilesVerified  int    `json:"files_verified"`
	BytesVerified  int64  `json:"bytes_verified"`
	RPOSeconds     int64  `json:"rpo_seconds"`
	VerifyMS       int64  `json:"verify_ms"`  // L1 integrity verification elapsed ms
	ExtractMS      int64  `json:"extract_ms"` // L2 real sandbox extraction elapsed ms
	RTOMS          int64  `json:"rto_ms"`     // Deprecated alias of verify_ms for legacy compatibility
	KeyVersion     string `json:"key_version"`
	Status         string `json:"status"`
	ErrorMessage   string `json:"error_message,omitempty"`
	CreatedAt      string `json:"created_at"`
}

func (s *Store) InsertBackupRehearsal(ctx context.Context, r BackupRehearsal) (int64, error) {
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	if r.Tier == "" {
		r.Tier = "L1_integrity"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO backup_rehearsals
		(site_id, backup_id, backup_location, tier, signature_valid, decrypt_valid, archive_valid, files_verified, bytes_verified, rpo_seconds, verify_ms, extract_ms, rto_ms, key_version, status, error_message)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.SiteID, r.BackupID, r.BackupLocation, r.Tier,
		b2i(r.SignatureValid), b2i(r.DecryptValid), b2i(r.ArchiveValid),
		r.FilesVerified, r.BytesVerified, r.RPOSeconds, r.VerifyMS, r.ExtractMS, r.RTOMS,
		r.KeyVersion, r.Status, r.ErrorMessage)
	if err != nil {
		return 0, fmt.Errorf("insert backup rehearsal: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) ListBackupRehearsals(ctx context.Context, siteID string, limit int) ([]BackupRehearsal, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, backup_id, backup_location, tier, signature_valid, decrypt_valid, archive_valid, files_verified, bytes_verified, rpo_seconds, verify_ms, extract_ms, rto_ms, key_version, status, error_message, created_at
		FROM backup_rehearsals WHERE site_id = ? ORDER BY id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, fmt.Errorf("list backup rehearsals: %w", err)
	}
	defer rows.Close()
	out := []BackupRehearsal{}
	for rows.Next() {
		var r BackupRehearsal
		var sigV, decV, arcV int
		if err := rows.Scan(&r.ID, &r.SiteID, &r.BackupID, &r.BackupLocation, &r.Tier, &sigV, &decV, &arcV,
			&r.FilesVerified, &r.BytesVerified, &r.RPOSeconds, &r.VerifyMS, &r.ExtractMS, &r.RTOMS, &r.KeyVersion, &r.Status, &r.ErrorMessage, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.SignatureValid = sigV == 1
		r.DecryptValid = decV == 1
		r.ArchiveValid = arcV == 1
		if r.Tier == "" {
			r.Tier = "L1_integrity"
		}
		if r.VerifyMS == 0 {
			r.VerifyMS = r.RTOMS
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- External Signed Audit Checkpoints ---

type AuditCheckpoint struct {
	ID             int64  `json:"id"`
	ChainHead      string `json:"chain_head"`
	AnchorID       int64  `json:"anchor_id"`
	TotalEntries   int    `json:"total_entries"`
	ChainedEntries int    `json:"chained_entries"`
	KeyVersion     string `json:"key_version"`
	SignatureB64   string `json:"signature_b64"`
	PayloadJSON    string `json:"payload_json"`
	Destination    string `json:"destination"`
	RemoteRef      string `json:"remote_ref"`
	Status         string `json:"status"`
	ErrorMessage   string `json:"error_message,omitempty"`
	CreatedAt      string `json:"created_at"`
}

func (s *Store) InsertAuditCheckpoint(ctx context.Context, cp AuditCheckpoint) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO audit_checkpoints
		(chain_head, anchor_id, total_entries, chained_entries, key_version, signature_b64, payload_json, destination, remote_ref, status, error_message)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cp.ChainHead, cp.AnchorID, cp.TotalEntries, cp.ChainedEntries, cp.KeyVersion,
		cp.SignatureB64, cp.PayloadJSON, cp.Destination, cp.RemoteRef, cp.Status, cp.ErrorMessage)
	if err != nil {
		return 0, fmt.Errorf("insert audit checkpoint: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) ListAuditCheckpoints(ctx context.Context, limit int) ([]AuditCheckpoint, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, chain_head, anchor_id, total_entries, chained_entries, key_version, signature_b64, payload_json, destination, remote_ref, status, error_message, created_at
		FROM audit_checkpoints ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit checkpoints: %w", err)
	}
	defer rows.Close()
	out := []AuditCheckpoint{}
	for rows.Next() {
		var cp AuditCheckpoint
		if err := rows.Scan(&cp.ID, &cp.ChainHead, &cp.AnchorID, &cp.TotalEntries, &cp.ChainedEntries,
			&cp.KeyVersion, &cp.SignatureB64, &cp.PayloadJSON, &cp.Destination, &cp.RemoteRef, &cp.Status, &cp.ErrorMessage, &cp.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}
