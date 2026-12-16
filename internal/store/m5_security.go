package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// SitePolicyIntegrity persists per-site Ed25519 .htaccess signing state and monotonic version.
type SitePolicyIntegrity struct {
	SiteID         string `json:"site_id"`
	Mode           string `json:"mode"` // off | verify | enforce-root
	OnError        string `json:"on_error"` // last-known-good | fail-closed
	KeyID          string `json:"key_id"`
	PolicyVersion  int64  `json:"policy_version"`
	LastSignedAt   string `json:"last_signed_at"`
	ExpiresAt      string `json:"expires_at"`
	HtaccessSHA256 string `json:"htaccess_sha256"`
	ManifestPath   string `json:"manifest_path"`
	UpdatedAt      string `json:"updated_at"`
}

// TerminalSession records metadata (never keystrokes or terminal contents) for sandboxed Web Terminal sessions.
type TerminalSession struct {
	ID         string `json:"id"`
	SiteID     string `json:"site_id"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	RemoteIP   string `json:"remote_ip"`
	Status     string `json:"status"` // active | closed | terminated | failed
	PID        int    `json:"pid"`
	UnitName   string `json:"unit_name"`
	CgroupPath string `json:"cgroup_path"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	BytesIn    int64  `json:"bytes_in"`
	BytesOut   int64  `json:"bytes_out"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at"`
}

// GetSitePolicyIntegrity fetches Ed25519 policy integrity metadata for a site.
// Returns default "off" record when not yet configured.
func (s *Store) GetSitePolicyIntegrity(ctx context.Context, siteID string) (SitePolicyIntegrity, error) {
	rec := SitePolicyIntegrity{
		SiteID:  siteID,
		Mode:    "off",
		OnError: "last-known-good",
	}
	err := s.db.QueryRowContext(ctx, `
		SELECT site_id, mode, on_error, key_id, policy_version, last_signed_at,
		       expires_at, htaccess_sha256, manifest_path, updated_at
		FROM site_policy_integrity WHERE site_id = ?`, siteID).Scan(
		&rec.SiteID, &rec.Mode, &rec.OnError, &rec.KeyID, &rec.PolicyVersion,
		&rec.LastSignedAt, &rec.ExpiresAt, &rec.HtaccessSHA256, &rec.ManifestPath, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, nil
	}
	if err != nil {
		return rec, fmt.Errorf("get site policy integrity: %w", err)
	}
	return rec, nil
}

// UpsertSitePolicyIntegrity saves or updates per-site Ed25519 policy integrity metadata.
// PolicyVersion is monotonically non-decreasing unless explicitly reset by emergency unlock.
func (s *Store) UpsertSitePolicyIntegrity(ctx context.Context, rec SitePolicyIntegrity) error {
	if rec.Mode == "" {
		rec.Mode = "off"
	}
	if rec.OnError == "" {
		rec.OnError = "last-known-good"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO site_policy_integrity (
			site_id, mode, on_error, key_id, policy_version, last_signed_at,
			expires_at, htaccess_sha256, manifest_path, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		ON CONFLICT(site_id) DO UPDATE SET
			mode            = excluded.mode,
			on_error        = excluded.on_error,
			key_id          = excluded.key_id,
			policy_version  = MAX(site_policy_integrity.policy_version, excluded.policy_version),
			last_signed_at  = excluded.last_signed_at,
			expires_at      = excluded.expires_at,
			htaccess_sha256 = excluded.htaccess_sha256,
			manifest_path   = excluded.manifest_path,
			updated_at      = strftime('%Y-%m-%dT%H:%M:%fZ','now')
	`, rec.SiteID, rec.Mode, rec.OnError, rec.KeyID, rec.PolicyVersion,
		rec.LastSignedAt, rec.ExpiresAt, rec.HtaccessSHA256, rec.ManifestPath)
	if err != nil {
		return fmt.Errorf("upsert site policy integrity: %w", err)
	}
	return nil
}

// AllocateNextPolicyVersion atomically reserves and increments the site's monotonic
// Ed25519 policy version in SQLite so concurrent signing calls never reuse a version number.
func (s *Store) AllocateNextPolicyVersion(ctx context.Context, siteID string) (int64, error) {
	var ver int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO site_policy_integrity (site_id, mode, on_error, policy_version, updated_at)
		VALUES (?, 'off', 'last-known-good', 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		ON CONFLICT(site_id) DO UPDATE SET
			policy_version = site_policy_integrity.policy_version + 1,
			updated_at     = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		RETURNING policy_version
	`, siteID).Scan(&ver)
	if err != nil {
		return 0, fmt.Errorf("allocate next policy version: %w", err)
	}
	return ver, nil
}

// ExecTx runs fn inside a single SQLite transaction, rolling back automatically on error.
func (s *Store) ExecTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// CreateTerminalSession inserts a new sandboxed Web Terminal session metadata row.
func (s *Store) CreateTerminalSession(ctx context.Context, sess TerminalSession) error {
	if sess.Status == "" {
		sess.Status = "active"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO terminal_sessions (
			id, site_id, user_id, username, remote_ip, status,
			pid, unit_name, cgroup_path, bytes_in, bytes_out
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sess.ID, sess.SiteID, sess.UserID, sess.Username, sess.RemoteIP, sess.Status,
		sess.PID, sess.UnitName, sess.CgroupPath, sess.BytesIn, sess.BytesOut)
	if err != nil {
		return fmt.Errorf("create terminal session: %w", err)
	}
	return nil
}

// UpdateTerminalSessionProcess records the verified sandbox process PID and cgroup path.
func (s *Store) UpdateTerminalSessionProcess(ctx context.Context, id string, pid int, unitName, cgroupPath string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE terminal_sessions
		SET pid = ?, unit_name = ?, cgroup_path = ?
		WHERE id = ?
	`, pid, unitName, cgroupPath, id)
	if err != nil {
		return fmt.Errorf("update terminal session process: %w", err)
	}
	return nil
}

// CloseTerminalSession marks a sandboxed Web Terminal session ended with final counters (no keystrokes).
func (s *Store) CloseTerminalSession(ctx context.Context, id, status string, exitCode *int, bytesIn, bytesOut int64) error {
	if status == "" {
		status = "closed"
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE terminal_sessions
		SET status = ?, exit_code = ?, bytes_in = ?, bytes_out = ?,
		    ended_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		WHERE id = ?
	`, status, exitCode, bytesIn, bytesOut, id)
	if err != nil {
		return fmt.Errorf("close terminal session: %w", err)
	}
	return nil
}

// ListTerminalSessions returns recent Web Terminal session metadata rows, optionally filtered by site.
func (s *Store) ListTerminalSessions(ctx context.Context, siteID string, limit int) ([]TerminalSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var (
		rows *sql.Rows
		err  error
	)
	if siteID != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, site_id, user_id, username, remote_ip, status, pid, unit_name,
			       cgroup_path, exit_code, bytes_in, bytes_out, started_at, ended_at
			FROM terminal_sessions
			WHERE site_id = ?
			ORDER BY started_at DESC
			LIMIT ?
		`, siteID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, site_id, user_id, username, remote_ip, status, pid, unit_name,
			       cgroup_path, exit_code, bytes_in, bytes_out, started_at, ended_at
			FROM terminal_sessions
			ORDER BY started_at DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list terminal sessions: %w", err)
	}
	defer rows.Close()

	out := make([]TerminalSession, 0)
	for rows.Next() {
		var rec TerminalSession
		var exitCode sql.NullInt64
		if err := rows.Scan(
			&rec.ID, &rec.SiteID, &rec.UserID, &rec.Username, &rec.RemoteIP, &rec.Status,
			&rec.PID, &rec.UnitName, &rec.CgroupPath, &exitCode, &rec.BytesIn, &rec.BytesOut,
			&rec.StartedAt, &rec.EndedAt,
		); err != nil {
			return nil, fmt.Errorf("scan terminal session: %w", err)
		}
		if exitCode.Valid {
			v := int(exitCode.Int64)
			rec.ExitCode = &v
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate terminal sessions: %w", err)
	}
	return out, nil
}
