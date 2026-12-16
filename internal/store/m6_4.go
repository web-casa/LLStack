package store

import (
	"context"
	"database/sql"
	"fmt"
)

// ServicePlan represents a multi-tenant resource template assignable to users.
type ServicePlan struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	DiskMB       uint64 `json:"disk_mb"`
	MemoryMB     uint64 `json:"memory_mb"`
	CPUQuotaPct  int    `json:"cpu_quota_pct"`
	PIDsMax      uint64 `json:"pids_max"`
	MaxSites     int    `json:"max_sites"`
	MaxDBs       int    `json:"max_dbs"`
	AllowSSHSFTP bool   `json:"allow_ssh_sftp"`
	AllowNodeJS  bool   `json:"allow_nodejs"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// AlertChannel represents an encrypted outbound notification target (webhook/telegram/smtp).
type AlertChannel struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	ConfigEnc  string `json:"-"`
	EventsJSON string `json:"events_json"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// AlertDelivery represents a recorded outbound alert attempt.
type AlertDelivery struct {
	ID           int64  `json:"id"`
	ChannelID    int64  `json:"channel_id"`
	EventType    string `json:"event_type"`
	Severity     string `json:"severity"`
	Summary      string `json:"summary"`
	Status       string `json:"status"`
	ErrorMessage string `json:"error_message,omitempty"`
	CreatedAt    string `json:"created_at"`
}

// --- Service Plans ---

func (s *Store) ListServicePlans(ctx context.Context) ([]ServicePlan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, disk_mb, memory_mb, cpu_quota_pct, pids_max, max_sites, max_dbs, allow_ssh_sftp, allow_nodejs, created_at, updated_at
		FROM service_plans ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServicePlan{}
	for rows.Next() {
		var p ServicePlan
		var sftp, node int
		if err := rows.Scan(&p.ID, &p.Name, &p.DiskMB, &p.MemoryMB, &p.CPUQuotaPct, &p.PIDsMax, &p.MaxSites, &p.MaxDBs, &sftp, &node, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.AllowSSHSFTP = sftp == 1
		p.AllowNodeJS = node == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetServicePlan(ctx context.Context, id int64) (*ServicePlan, error) {
	var p ServicePlan
	var sftp, node int
	err := s.db.QueryRowContext(ctx, `SELECT id, name, disk_mb, memory_mb, cpu_quota_pct, pids_max, max_sites, max_dbs, allow_ssh_sftp, allow_nodejs, created_at, updated_at
		FROM service_plans WHERE id = ?`, id).Scan(
		&p.ID, &p.Name, &p.DiskMB, &p.MemoryMB, &p.CPUQuotaPct, &p.PIDsMax, &p.MaxSites, &p.MaxDBs, &sftp, &node, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.AllowSSHSFTP = sftp == 1
	p.AllowNodeJS = node == 1
	return &p, nil
}

func (s *Store) InsertServicePlan(ctx context.Context, p ServicePlan) (int64, error) {
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO service_plans (name, disk_mb, memory_mb, cpu_quota_pct, pids_max, max_sites, max_dbs, allow_ssh_sftp, allow_nodejs)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.DiskMB, p.MemoryMB, p.CPUQuotaPct, p.PIDsMax, p.MaxSites, p.MaxDBs, b2i(p.AllowSSHSFTP), b2i(p.AllowNodeJS))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateServicePlan(ctx context.Context, p ServicePlan) (bool, error) {
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	res, err := s.db.ExecContext(ctx, `UPDATE service_plans
		SET name = ?, disk_mb = ?, memory_mb = ?, cpu_quota_pct = ?, pids_max = ?, max_sites = ?, max_dbs = ?,
		    allow_ssh_sftp = ?, allow_nodejs = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		WHERE id = ?`,
		p.Name, p.DiskMB, p.MemoryMB, p.CPUQuotaPct, p.PIDsMax, p.MaxSites, p.MaxDBs, b2i(p.AllowSSHSFTP), b2i(p.AllowNodeJS), p.ID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DeleteServicePlan(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM service_plans WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CountUsersByPlan returns how many panel users are currently assigned to the plan.
func (s *Store) CountUsersByPlan(ctx context.Context, planID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE plan_id = ?`, planID).Scan(&n)
	return n, err
}

// CountSitesByUser counts active/creating/suspended sites owned by a user.
func (s *Store) CountSitesByUser(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites WHERE user_id = ? AND status NOT IN ('failed','deleting')`, userID).Scan(&n)
	return n, err
}

// CountDatabasesByUser counts databases across all sites owned by a user.
func (s *Store) CountDatabasesByUser(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM databases d JOIN sites s ON s.id = d.site_id WHERE s.user_id = ?`, userID).Scan(&n)
	return n, err
}

// UpdateUserAdmin updates role, status, and optional plan_id for a panel user.
func (s *Store) UpdateUserAdmin(ctx context.Context, id, roleID int64, status string, planID sql.NullInt64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users
		SET role_id = ?, status = ?, plan_id = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		WHERE id = ?`, roleID, status, planID, id)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	return nil
}

// RevokeAllUserAuth removes all sessions, PAT tokens, and pending MCP proposals for a disabled/revoked user.
func (s *Store) RevokeAllUserAuth(ctx context.Context, userID int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pat_tokens WHERE user_id = ?`, userID); err != nil {
		return err
	}
	_ = s.RevokePendingMCPProposalsByUser(ctx, userID)
	return nil
}

// --- Alert Channels & Deliveries ---

func (s *Store) ListAlertChannels(ctx context.Context) ([]AlertChannel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, kind, config_enc, events_json, enabled, created_at, updated_at
		FROM alert_channels ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertChannel{}
	for rows.Next() {
		var c AlertChannel
		var en int
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.ConfigEnc, &c.EventsJSON, &en, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetAlertChannel(ctx context.Context, id int64) (*AlertChannel, error) {
	var c AlertChannel
	var en int
	err := s.db.QueryRowContext(ctx, `SELECT id, name, kind, config_enc, events_json, enabled, created_at, updated_at
		FROM alert_channels WHERE id = ?`, id).Scan(
		&c.ID, &c.Name, &c.Kind, &c.ConfigEnc, &c.EventsJSON, &en, &c.CreatedAt, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.Enabled = en == 1
	return &c, nil
}

func (s *Store) InsertAlertChannel(ctx context.Context, c AlertChannel) (int64, error) {
	en := 0
	if c.Enabled {
		en = 1
	}
	if c.EventsJSON == "" {
		c.EventsJSON = `["*"]`
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO alert_channels (name, kind, config_enc, events_json, enabled)
		VALUES (?, ?, ?, ?, ?)`, c.Name, c.Kind, c.ConfigEnc, c.EventsJSON, en)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteAlertChannel(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) InsertAlertDelivery(ctx context.Context, d AlertDelivery) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO alert_deliveries (channel_id, event_type, severity, summary, status, error_message)
		VALUES (?, ?, ?, ?, ?, ?)`, d.ChannelID, d.EventType, d.Severity, d.Summary, d.Status, d.ErrorMessage)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListAlertDeliveries(ctx context.Context, limit int) ([]AlertDelivery, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, channel_id, event_type, severity, summary, status, error_message, created_at
		FROM alert_deliveries ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertDelivery{}
	for rows.Next() {
		var d AlertDelivery
		if err := rows.Scan(&d.ID, &d.ChannelID, &d.EventType, &d.Severity, &d.Summary, &d.Status, &d.ErrorMessage, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
