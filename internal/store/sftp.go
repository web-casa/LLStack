package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SFTPAccount represents a virtual SFTP account isolated to a single site's home directory.
type SFTPAccount struct {
	ID           int64  `json:"id"`
	SiteID       string `json:"site_id"`
	Username     string `json:"username"`
	JailPath     string `json:"jail_path"`
	PasswordHash string `json:"-"`
	SSHPubKey    string `json:"ssh_pubkey,omitempty"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
}

// InsertSFTPAccount inserts a new virtual SFTP account with Argon2id password hash.
func (s *Store) InsertSFTPAccount(ctx context.Context, a SFTPAccount) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO sftp_accounts (site_id, username, jail_path, password_hash, ssh_pubkey, status) VALUES (?, ?, ?, ?, ?, ?)`,
		a.SiteID, a.Username, a.JailPath, a.PasswordHash, a.SSHPubKey, a.Status)
	if err != nil {
		return 0, fmt.Errorf("sftp insert: %w", err)
	}
	return res.LastInsertId()
}

// GetSFTPAccountByName looks up an SFTP account by username (nil if not found).
func (s *Store) GetSFTPAccountByName(ctx context.Context, username string) (*SFTPAccount, error) {
	var a SFTPAccount
	err := s.db.QueryRowContext(ctx,
		`SELECT id, site_id, username, jail_path, password_hash, ssh_pubkey, status, created_at FROM sftp_accounts WHERE username = ?`, username).
		Scan(&a.ID, &a.SiteID, &a.Username, &a.JailPath, &a.PasswordHash, &a.SSHPubKey, &a.Status, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sftp get: %w", err)
	}
	return &a, nil
}

// GetSFTPAccountBySiteAndName looks up an SFTP account strictly scoped to (site_id, username).
func (s *Store) GetSFTPAccountBySiteAndName(ctx context.Context, siteID, username string) (*SFTPAccount, error) {
	var a SFTPAccount
	err := s.db.QueryRowContext(ctx,
		`SELECT id, site_id, username, jail_path, password_hash, ssh_pubkey, status, created_at FROM sftp_accounts WHERE site_id = ? AND username = ?`,
		siteID, username).
		Scan(&a.ID, &a.SiteID, &a.Username, &a.JailPath, &a.PasswordHash, &a.SSHPubKey, &a.Status, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sftp get by site: %w", err)
	}
	return &a, nil
}

// ListSFTPAccountsBySite returns all SFTP accounts belonging to siteID.
func (s *Store) ListSFTPAccountsBySite(ctx context.Context, siteID string) ([]SFTPAccount, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, site_id, username, jail_path, password_hash, ssh_pubkey, status, created_at FROM sftp_accounts WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, fmt.Errorf("sftp list: %w", err)
	}
	defer rows.Close()

	out := []SFTPAccount{}
	for rows.Next() {
		var a SFTPAccount
		if err := rows.Scan(&a.ID, &a.SiteID, &a.Username, &a.JailPath, &a.PasswordHash, &a.SSHPubKey, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAllSFTPAccounts returns all SFTP accounts across all sites.
func (s *Store) ListAllSFTPAccounts(ctx context.Context) ([]SFTPAccount, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, site_id, username, jail_path, password_hash, ssh_pubkey, status, created_at FROM sftp_accounts ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("sftp list all: %w", err)
	}
	defer rows.Close()

	out := []SFTPAccount{}
	for rows.Next() {
		var a SFTPAccount
		if err := rows.Scan(&a.ID, &a.SiteID, &a.Username, &a.JailPath, &a.PasswordHash, &a.SSHPubKey, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateSFTPAccountPassword rotates the Argon2id password hash for an SFTP account.
func (s *Store) UpdateSFTPAccountPassword(ctx context.Context, id int64, passwordHash string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE sftp_accounts SET password_hash = ? WHERE id = ?`, passwordHash, id); err != nil {
		return fmt.Errorf("sftp update password: %w", err)
	}
	return nil
}

// DeleteSFTPAccount removes an SFTP account by ID.
func (s *Store) DeleteSFTPAccount(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sftp_accounts WHERE id = ?`, id); err != nil {
		return fmt.Errorf("sftp delete: %w", err)
	}
	return nil
}
