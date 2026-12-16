package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SiteRedis tracks a per-site isolated Valkey/Redis instance bound to the site's UID & slice.
type SiteRedis struct {
	SiteID      string `json:"site_id"`
	Backend     string `json:"backend"` // valkey | redis
	SocketPath  string `json:"socket_path"`
	MaxMemoryMB int    `json:"max_memory_mb"`
	PasswordEnc string `json:"-"`
	ServiceName string `json:"service_name"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// UpsertSiteRedis persists or updates a site's per-user Valkey/Redis record.
func (s *Store) UpsertSiteRedis(ctx context.Context, r SiteRedis) error {
	if r.Backend == "" {
		r.Backend = "valkey"
	}
	if r.Status == "" {
		r.Status = "active"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO site_redis
		(site_id, backend, socket_path, max_memory_mb, password_enc, service_name, status)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(site_id) DO UPDATE SET
			backend = excluded.backend,
			socket_path = excluded.socket_path,
			max_memory_mb = excluded.max_memory_mb,
			password_enc = excluded.password_enc,
			service_name = excluded.service_name,
			status = excluded.status,
			updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`,
		r.SiteID, r.Backend, r.SocketPath, r.MaxMemoryMB, r.PasswordEnc, r.ServiceName, r.Status)
	if err != nil {
		return fmt.Errorf("upsert site_redis: %w", err)
	}
	return nil
}

// GetSiteRedis returns the per-site Valkey/Redis record or nil if disabled.
func (s *Store) GetSiteRedis(ctx context.Context, siteID string) (*SiteRedis, error) {
	var r SiteRedis
	err := s.db.QueryRowContext(ctx, `SELECT site_id, backend, socket_path, max_memory_mb, password_enc, service_name, status, created_at, updated_at
		FROM site_redis WHERE site_id = ?`, siteID).Scan(
		&r.SiteID, &r.Backend, &r.SocketPath, &r.MaxMemoryMB, &r.PasswordEnc, &r.ServiceName, &r.Status, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get site_redis: %w", err)
	}
	return &r, nil
}

// DeleteSiteRedis removes a site's per-user Valkey/Redis record.
func (s *Store) DeleteSiteRedis(ctx context.Context, siteID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM site_redis WHERE site_id = ?`, siteID)
	return err
}
