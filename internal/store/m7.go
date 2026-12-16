package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
)

func hashMCPProposalToken(tok string) string {
	t := strings.TrimSpace(tok)
	if strings.HasPrefix(t, "sha256:") {
		return t
	}
	sum := sha256.Sum256([]byte(t))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MCPProposal represents a single two-phase Propose-then-Confirm MCP write operation.
type MCPProposal struct {
	Token          string `json:"token"`
	UserID         int64  `json:"user_id"`
	PATID          int64  `json:"pat_id"`
	Tool           string `json:"tool"`
	ArgsJSON       string `json:"args_json"`
	ArgsSHA256     string `json:"args_sha256"`
	Summary        string `json:"summary"`
	State          string `json:"state"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
	ConsumedAtUnix int64  `json:"consumed_at_unix"`
	CreatedAt      string `json:"created_at"`
}

// PanelDomainConfig holds the panel console's own domain & Auto-HTTPS configuration.
type PanelDomainConfig struct {
	Domain       string `json:"domain"`
	HTTPSEnabled bool   `json:"https_enabled"`
	HSTSEnabled  bool   `json:"hsts_enabled"`
	ACMEEmail    string `json:"acme_email"`
	Status       string `json:"status"`
	LastError    string `json:"last_error,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

// --- MCP Proposals (Atomic Claim — Hard Constraint #10) ---

func (s *Store) InsertMCPProposal(ctx context.Context, p MCPProposal) error {
	tokHash := hashMCPProposalToken(p.Token)
	_, err := s.db.ExecContext(ctx, `INSERT INTO mcp_proposals
		(token, user_id, pat_id, tool, args_json, args_sha256, summary, state, expires_at_unix)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
		tokHash, p.UserID, p.PATID, p.Tool, p.ArgsJSON, p.ArgsSHA256, p.Summary, p.ExpiresAtUnix)
	return err
}

func (s *Store) GetMCPProposal(ctx context.Context, token string) (*MCPProposal, error) {
	tokHash := hashMCPProposalToken(token)
	var p MCPProposal
	err := s.db.QueryRowContext(ctx, `SELECT token, user_id, pat_id, tool, args_json, args_sha256, summary, state, expires_at_unix, consumed_at_unix, created_at
		FROM mcp_proposals WHERE token = ?`, tokHash).Scan(
		&p.Token, &p.UserID, &p.PATID, &p.Tool, &p.ArgsJSON, &p.ArgsSHA256, &p.Summary, &p.State, &p.ExpiresAtUnix, &p.ConsumedAtUnix, &p.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ClaimMCPProposal atomically transitions a pending proposal to 'claimed' ONLY IF
// token, user_id, pat_id, tool, args_sha256, state='pending', and expires_at_unix > nowUnix ALL match.
// Returns (proposal, true, nil) to EXACTLY ONE caller even under concurrent replay attacks.
func (s *Store) ClaimMCPProposal(ctx context.Context, token string, userID, patID int64, tool, argsSHA256 string, nowUnix int64) (*MCPProposal, bool, error) {
	tokHash := hashMCPProposalToken(token)
	res, err := s.db.ExecContext(ctx, `UPDATE mcp_proposals
		SET state = 'claimed', consumed_at_unix = ?
		WHERE token = ? AND user_id = ? AND pat_id = ? AND tool = ? AND args_sha256 = ? AND state = 'pending' AND expires_at_unix > ?`,
		nowUnix, tokHash, userID, patID, tool, argsSHA256, nowUnix)
	if err != nil {
		return nil, false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, false, nil
	}
	prop, err := s.GetMCPProposal(ctx, tokHash)
	if err != nil {
		return nil, false, err
	}
	return prop, true, nil
}

func (s *Store) FinalizeMCPProposal(ctx context.Context, token, finalState string) error {
	if finalState != "executed" && finalState != "failed" && finalState != "revoked" {
		return fmt.Errorf("invalid final MCP proposal state %q", finalState)
	}
	tokHash := hashMCPProposalToken(token)
	_, err := s.db.ExecContext(ctx, `UPDATE mcp_proposals SET state = ? WHERE token = ?`, finalState, tokHash)
	return err
}

func (s *Store) CountRecentMCPProposalsByPAT(ctx context.Context, patID int64, sinceISO string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_proposals WHERE pat_id = ? AND created_at >= ?`, patID, sinceISO).Scan(&n)
	return n, err
}

func (s *Store) ListMCPProposals(ctx context.Context, userID int64, limit int) ([]MCPProposal, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	query := `SELECT token, user_id, pat_id, tool, args_json, args_sha256, summary, state, expires_at_unix, consumed_at_unix, created_at FROM mcp_proposals`
	var args []any
	if userID > 0 {
		query += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MCPProposal{}
	for rows.Next() {
		var p MCPProposal
		if err := rows.Scan(&p.Token, &p.UserID, &p.PATID, &p.Tool, &p.ArgsJSON, &p.ArgsSHA256, &p.Summary, &p.State, &p.ExpiresAtUnix, &p.ConsumedAtUnix, &p.CreatedAt); err != nil {
			return nil, err
		}
		// Never expose raw or full token hashes via listing APIs.
		if len(p.Token) > 16 {
			p.Token = p.Token[:16] + "…"
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RevokePendingMCPProposalsByUser revokes all unconsumed proposals when a user is disabled.
func (s *Store) RevokePendingMCPProposalsByUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mcp_proposals SET state = 'revoked' WHERE user_id = ? AND state = 'pending'`, userID)
	return err
}

// --- Panel Domain & Auto-HTTPS ---

func (s *Store) GetPanelDomainConfig(ctx context.Context) (*PanelDomainConfig, error) {
	var c PanelDomainConfig
	var httpsOn, hstsOn int
	err := s.db.QueryRowContext(ctx, `SELECT domain, https_enabled, hsts_enabled, acme_email, status, last_error, updated_at
		FROM panel_domain_config WHERE id = 1`).Scan(
		&c.Domain, &httpsOn, &hstsOn, &c.ACMEEmail, &c.Status, &c.LastError, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		return &PanelDomainConfig{Status: "unbound"}, nil
	}
	if err != nil {
		return nil, err
	}
	c.HTTPSEnabled = httpsOn == 1
	c.HSTSEnabled = hstsOn == 1
	return &c, nil
}

func (s *Store) SavePanelDomainConfig(ctx context.Context, c PanelDomainConfig) error {
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	_, err := s.db.ExecContext(ctx, `UPDATE panel_domain_config
		SET domain = ?, https_enabled = ?, hsts_enabled = ?, acme_email = ?, status = ?, last_error = ?,
		    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		WHERE id = 1`,
		strings.ToLower(strings.TrimSpace(c.Domain)), b2i(c.HTTPSEnabled), b2i(c.HSTSEnabled),
		strings.TrimSpace(c.ACMEEmail), c.Status, c.LastError)
	return err
}

// HasScope reports whether comma-separated scopes string includes targetScope (or api:full).
func HasScope(scopesCSV, targetScope string) bool {
	if scopesCSV == "" {
		scopesCSV = "api:full"
	}
	for _, part := range strings.Split(scopesCSV, ",") {
		p := strings.TrimSpace(part)
		if p == targetScope || p == "api:full" {
			return true
		}
	}
	return false
}
