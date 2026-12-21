package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SiteRedirect represents a 301/302 HTTP redirect rule on a site.
type SiteRedirect struct {
	ID            int64  `json:"id"`
	SiteID        string `json:"site_id"`
	SourcePath    string `json:"source_path"`
	TargetURL     string `json:"target_url"`
	StatusCode    int    `json:"status_code"`
	PreserveQuery bool   `json:"preserve_query"`
	Enabled       bool   `json:"enabled"`
	CreatedAt     string `json:"created_at"`
}

// SiteDirAuth represents a directory Basic Auth entry synced to sites/<id>/auth/.htpasswd.
type SiteDirAuth struct {
	ID           int64  `json:"id"`
	SiteID       string `json:"site_id"`
	PathPrefix   string `json:"path_prefix"`
	Realm        string `json:"realm"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	CreatedAt    string `json:"created_at"`
}

// SiteIPRule represents a per-site allow/deny CIDR rule.
type SiteIPRule struct {
	ID        int64  `json:"id"`
	SiteID    string `json:"site_id"`
	Mode      string `json:"mode"`
	CIDR      string `json:"cidr"`
	Note      string `json:"note"`
	CreatedAt string `json:"created_at"`
}

// SiteErrorPage represents a custom HTTP error page mapping on a site.
type SiteErrorPage struct {
	SiteID     string `json:"site_id"`
	StatusCode int    `json:"status_code"`
	TargetPath string `json:"target_path"`
	UpdatedAt  string `json:"updated_at"`
}

// SiteProxy represents a generic local loopback reverse proxy rule on a site.
type SiteProxy struct {
	ID               int64  `json:"id"`
	SiteID           string `json:"site_id"`
	Name             string `json:"name"`
	PathPrefix       string `json:"path_prefix"`
	UpstreamAddr     string `json:"upstream_addr"`
	WebSocket        bool   `json:"websocket"`
	ExtraHeadersJSON string `json:"extra_headers_json"`
	Profile          string `json:"profile"`
	Streaming        bool   `json:"streaming"`
	InitTimeout      int    `json:"init_timeout"`
	StripPrefix      bool   `json:"strip_prefix"`
	BackendsJSON     string `json:"backends_json"`
	Enabled          bool   `json:"enabled"`
	CreatedAt        string `json:"created_at"`
}

// SiteDBRemoteHost represents an allowlisted remote DB client host pattern.
type SiteDBRemoteHost struct {
	ID          int64  `json:"id"`
	SiteID      string `json:"site_id"`
	DBUser      string `json:"db_user"`
	HostPattern string `json:"host_pattern"`
	CreatedAt   string `json:"created_at"`
}

// SiteGitDeploy represents one Git deployment execution history record.
type SiteGitDeploy struct {
	ID            int64  `json:"id"`
	SiteID        string `json:"site_id"`
	TriggerSource string `json:"trigger_source"`
	Branch        string `json:"branch"`
	CommitSHA     string `json:"commit_sha"`
	Status        string `json:"status"`
	Output        string `json:"output"`
	StartedAt     string `json:"started_at"`
	FinishedAt    string `json:"finished_at"`
}

// UpdateSiteGovernance updates doc_root_rel and maintenance_mode on sites.
func (s *Store) UpdateSiteGovernance(ctx context.Context, siteID, docRootRel string, maintenance bool) error {
	m := 0
	if maintenance {
		m = 1
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE sites SET doc_root_rel = ?, maintenance_mode = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?`,
		docRootRel, m, siteID)
	return err
}

// DeleteDomainByID deletes a non-main domain record belonging to siteID.
func (s *Store) DeleteDomainByID(ctx context.Context, siteID string, domainID int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM domains WHERE id = ? AND site_id = ? AND kind != 'main'`, domainID, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SwapPrimaryDomain atomically promotes an existing alias domain of siteID to main and demotes the previous main to alias.
func (s *Store) SwapPrimaryDomain(ctx context.Context, siteID string, newPrimaryID int64) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var domName string
	if err := tx.QueryRowContext(ctx, `SELECT domain FROM domains WHERE id = ? AND site_id = ?`, newPrimaryID, siteID).Scan(&domName); err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("domain not found for site")
		}
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE domains SET kind = 'alias' WHERE site_id = ? AND kind = 'main'`, siteID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE domains SET kind = 'main' WHERE id = ? AND site_id = ?`, newPrimaryID, siteID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sites SET name = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?`, domName, siteID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return domName, nil
}

// --- Redirects ---

func (s *Store) ListSiteRedirects(ctx context.Context, siteID string) ([]SiteRedirect, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, source_path, target_url, status_code, preserve_query, enabled, created_at
		FROM site_redirects WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteRedirect{}
	for rows.Next() {
		var r SiteRedirect
		var pq, en int
		if err := rows.Scan(&r.ID, &r.SiteID, &r.SourcePath, &r.TargetURL, &r.StatusCode, &pq, &en, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.PreserveQuery = pq == 1
		r.Enabled = en == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertSiteRedirect(ctx context.Context, r SiteRedirect) (int64, error) {
	pq, en := 0, 0
	if r.PreserveQuery {
		pq = 1
	}
	if r.Enabled {
		en = 1
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_redirects (site_id, source_path, target_url, status_code, preserve_query, enabled)
		VALUES (?, ?, ?, ?, ?, ?)`, r.SiteID, r.SourcePath, r.TargetURL, r.StatusCode, pq, en)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteSiteRedirect(ctx context.Context, siteID string, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM site_redirects WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Directory Privacy (.htpasswd) ---

func (s *Store) ListSiteDirAuth(ctx context.Context, siteID string) ([]SiteDirAuth, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, path_prefix, realm, username, password_hash, created_at
		FROM site_dir_auth WHERE site_id = ? ORDER BY path_prefix, username`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteDirAuth{}
	for rows.Next() {
		var a SiteDirAuth
		if err := rows.Scan(&a.ID, &a.SiteID, &a.PathPrefix, &a.Realm, &a.Username, &a.PasswordHash, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSiteDirAuth(ctx context.Context, a SiteDirAuth) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_dir_auth (site_id, path_prefix, realm, username, password_hash)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(site_id, path_prefix, username) DO UPDATE SET realm = excluded.realm, password_hash = excluded.password_hash`,
		a.SiteID, a.PathPrefix, a.Realm, a.Username, a.PasswordHash)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteSiteDirAuth(ctx context.Context, siteID string, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM site_dir_auth WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Per-Site IP Rules ---

func (s *Store) ListSiteIPRules(ctx context.Context, siteID string) ([]SiteIPRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, mode, cidr, note, created_at
		FROM site_ip_rules WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteIPRule{}
	for rows.Next() {
		var r SiteIPRule
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Mode, &r.CIDR, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertSiteIPRule(ctx context.Context, r SiteIPRule) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_ip_rules (site_id, mode, cidr, note) VALUES (?, ?, ?, ?)`,
		r.SiteID, r.Mode, r.CIDR, r.Note)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteSiteIPRule(ctx context.Context, siteID string, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM site_ip_rules WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Custom Error Pages ---

func (s *Store) ListSiteErrorPages(ctx context.Context, siteID string) ([]SiteErrorPage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT site_id, status_code, target_path, updated_at
		FROM site_error_pages WHERE site_id = ? ORDER BY status_code`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteErrorPage{}
	for rows.Next() {
		var p SiteErrorPage
		if err := rows.Scan(&p.SiteID, &p.StatusCode, &p.TargetPath, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ReplaceSiteErrorPages(ctx context.Context, siteID string, pages []SiteErrorPage) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM site_error_pages WHERE site_id = ?`, siteID); err != nil {
		return err
	}
	for _, p := range pages {
		if _, err := tx.ExecContext(ctx, `INSERT INTO site_error_pages (site_id, status_code, target_path) VALUES (?, ?, ?)`,
			siteID, p.StatusCode, p.TargetPath); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Generic Local Loopback Reverse Proxies ---

func normalizeSiteProxyDefaults(p *SiteProxy) {
	if p.ExtraHeadersJSON == "" {
		p.ExtraHeadersJSON = "{}"
	}
	if p.Profile == "" {
		p.Profile = "custom"
	}
	if p.InitTimeout <= 0 {
		p.InitTimeout = 60
	}
	if p.BackendsJSON == "" {
		p.BackendsJSON = "[]"
	}
}

func (s *Store) ListSiteProxies(ctx context.Context, siteID string) ([]SiteProxy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, name, path_prefix, upstream_addr, websocket, extra_headers_json, profile, streaming, init_timeout, strip_prefix, backends_json, enabled, created_at
		FROM site_proxies WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteProxy{}
	for rows.Next() {
		var p SiteProxy
		var ws, streaming, stripPrefix, en int
		if err := rows.Scan(&p.ID, &p.SiteID, &p.Name, &p.PathPrefix, &p.UpstreamAddr, &ws, &p.ExtraHeadersJSON, &p.Profile, &streaming, &p.InitTimeout, &stripPrefix, &p.BackendsJSON, &en, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.WebSocket = ws == 1
		p.Streaming = streaming == 1
		p.StripPrefix = stripPrefix == 1
		p.Enabled = en == 1
		normalizeSiteProxyDefaults(&p)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetSiteProxy(ctx context.Context, siteID string, id int64) (*SiteProxy, error) {
	var p SiteProxy
	var ws, streaming, stripPrefix, en int
	err := s.db.QueryRowContext(ctx, `SELECT id, site_id, name, path_prefix, upstream_addr, websocket, extra_headers_json, profile, streaming, init_timeout, strip_prefix, backends_json, enabled, created_at
		FROM site_proxies WHERE id = ? AND site_id = ?`, id, siteID).Scan(
		&p.ID, &p.SiteID, &p.Name, &p.PathPrefix, &p.UpstreamAddr, &ws, &p.ExtraHeadersJSON, &p.Profile, &streaming, &p.InitTimeout, &stripPrefix, &p.BackendsJSON, &en, &p.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get site proxy: %w", err)
	}
	p.WebSocket = ws == 1
	p.Streaming = streaming == 1
	p.StripPrefix = stripPrefix == 1
	p.Enabled = en == 1
	normalizeSiteProxyDefaults(&p)
	return &p, nil
}

func (s *Store) InsertSiteProxy(ctx context.Context, p SiteProxy) (int64, error) {
	ws, streaming, stripPrefix, en := 0, 0, 0, 0
	if p.WebSocket {
		ws = 1
	}
	if p.Streaming {
		streaming = 1
	}
	if p.StripPrefix {
		stripPrefix = 1
	}
	if p.Enabled {
		en = 1
	}
	normalizeSiteProxyDefaults(&p)
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_proxies (site_id, name, path_prefix, upstream_addr, websocket, extra_headers_json, profile, streaming, init_timeout, strip_prefix, backends_json, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.SiteID, p.Name, p.PathPrefix, p.UpstreamAddr, ws, p.ExtraHeadersJSON, p.Profile, streaming, p.InitTimeout, stripPrefix, p.BackendsJSON, en)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateSiteProxy(ctx context.Context, p SiteProxy) (bool, error) {
	ws, streaming, stripPrefix, en := 0, 0, 0, 0
	if p.WebSocket {
		ws = 1
	}
	if p.Streaming {
		streaming = 1
	}
	if p.StripPrefix {
		stripPrefix = 1
	}
	if p.Enabled {
		en = 1
	}
	normalizeSiteProxyDefaults(&p)
	res, err := s.db.ExecContext(ctx, `UPDATE site_proxies
		SET name = ?, path_prefix = ?, upstream_addr = ?, websocket = ?, extra_headers_json = ?, profile = ?, streaming = ?, init_timeout = ?, strip_prefix = ?, backends_json = ?, enabled = ?
		WHERE id = ? AND site_id = ?`,
		p.Name, p.PathPrefix, p.UpstreamAddr, ws, p.ExtraHeadersJSON, p.Profile, streaming, p.InitTimeout, stripPrefix, p.BackendsJSON, en, p.ID, p.SiteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DeleteSiteProxy(ctx context.Context, siteID string, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM site_proxies WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListAllNodeAppPorts returns a map of port -> siteID across all sites so generic reverse proxies
// cannot cross-wire into another tenant's local Node.js runtime port.
func (s *Store) ListAllNodeAppPorts(ctx context.Context) (map[int]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT port, site_id FROM node_apps WHERE port > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var port int
		var sid string
		if err := rows.Scan(&port, &sid); err != nil {
			return nil, err
		}
		out[port] = sid
	}
	return out, rows.Err()
}

// --- Remote DB Host Allowlist ---

func (s *Store) ListSiteDBRemoteHosts(ctx context.Context, siteID string) ([]SiteDBRemoteHost, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, db_user, host_pattern, created_at
		FROM site_db_remote_hosts WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteDBRemoteHost{}
	for rows.Next() {
		var h SiteDBRemoteHost
		if err := rows.Scan(&h.ID, &h.SiteID, &h.DBUser, &h.HostPattern, &h.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) InsertSiteDBRemoteHost(ctx context.Context, h SiteDBRemoteHost) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_db_remote_hosts (site_id, db_user, host_pattern) VALUES (?, ?, ?)`,
		h.SiteID, h.DBUser, h.HostPattern)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteSiteDBRemoteHost(ctx context.Context, siteID string, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM site_db_remote_hosts WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Git Deploy History ---

func (s *Store) InsertSiteGitDeploy(ctx context.Context, d SiteGitDeploy) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO site_git_deploys (site_id, trigger_source, branch, commit_sha, status, output, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, d.SiteID, d.TriggerSource, d.Branch, d.CommitSHA, d.Status, d.Output, d.FinishedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListSiteGitDeploys(ctx context.Context, siteID string, limit int) ([]SiteGitDeploy, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, site_id, trigger_source, branch, commit_sha, status, output, started_at, finished_at
		FROM site_git_deploys WHERE site_id = ? ORDER BY id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteGitDeploy{}
	for rows.Next() {
		var d SiteGitDeploy
		if err := rows.Scan(&d.ID, &d.SiteID, &d.TriggerSource, &d.Branch, &d.CommitSHA, &d.Status, &d.Output, &d.StartedAt, &d.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// --- Active Login Sessions ---

// ListSessionsByUser returns active (non-expired) login sessions for a user.
func (s *Store) ListSessionsByUser(ctx context.Context, userID int64, nowISO string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, ip, user_agent, csrf_token, expires_at, created_at, last_seen_at
		FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`, userID, nowISO)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var se Session
		if err := rows.Scan(&se.ID, &se.UserID, &se.IP, &se.UserAgent, &se.CSRFToken, &se.ExpiresAt, &se.CreatedAt, &se.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, se)
	}
	return out, rows.Err()
}

// TouchSession updates last_seen_at for a session.
func (s *Store) TouchSession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?`, sessionID)
	return err
}

// DeleteUserSession deletes a single session owned by userID.
func (s *Store) DeleteUserSession(ctx context.Context, userID int64, sessionID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ? AND user_id = ?`, sessionID, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
