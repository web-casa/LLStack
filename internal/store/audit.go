package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

const (
	auditGenesisHash   = "GENESIS"
	auditAnchorIDKey   = "audit.chain.anchor_id"
	auditChainHeadKey  = "audit.chain.head"
)

// AuditLog is a tamper-evident, append-only audit entry chained via SHA-256.
// File contents are NEVER stored in Extra.
type AuditLog struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	User      string `json:"user"`
	IP        string `json:"ip"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Result    string `json:"result"`
	RequestID string `json:"request_id"`
	Extra     string `json:"extra"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
}

// AuditChainReport summarizes full-chain SHA-256 integrity verification.
type AuditChainReport struct {
	Valid          bool   `json:"valid"`
	TotalEntries   int    `json:"total_entries"`
	ChainedEntries int    `json:"chained_entries"`
	HeadHash       string `json:"head_hash"`
	BrokenAtID     int64  `json:"broken_at_id,omitempty"`
	Detail         string `json:"detail"`
}

// computeAuditHash computes SHA-256 over a canonical JSON array of all fields
// so delimiters inside any field value can never create boundary ambiguity.
func computeAuditHash(prevHash string, e AuditLog) string {
	payload, _ := json.Marshal([]string{
		prevHash, e.Timestamp, e.User, e.IP, e.Action, e.Target, e.Result, e.RequestID, e.Extra,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// InsertAuditLog atomically chains the new entry to the latest entry_hash and updates
// the chain anchor/head metadata inside the same BEGIN IMMEDIATE transaction.
func (s *Store) InsertAuditLog(ctx context.Context, e AuditLog) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	prev := auditGenesisHash
	var lastHash string
	err = tx.QueryRowContext(ctx, `SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&lastHash)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if err == nil && lastHash != "" {
		prev = lastHash
	}

	e.PrevHash = prev
	e.EntryHash = computeAuditHash(prev, e)

	res, err := tx.ExecContext(ctx, `INSERT INTO audit_logs
		(timestamp, user, ip, action, target, result, request_id, extra, prev_hash, entry_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Timestamp, e.User, e.IP, e.Action, e.Target, e.Result, e.RequestID, e.Extra, e.PrevHash, e.EntryHash)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	// Persist anchor ID once (first chained entry) and keep chain head synchronized
	// so clearing hashes or truncating trailing rows is immediately detected.
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)`,
		auditAnchorIDKey, strconv.FormatInt(id, 10)); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO system_settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value,
		updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`,
		auditChainHeadKey, e.EntryHash); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// ListAuditLogs returns the newest audit entries (descending ID).
func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, timestamp, user, ip, action, target, result, request_id, extra, prev_hash, entry_hash
		FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuditLog, 0, limit)
	for rows.Next() {
		var e AuditLog
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.User, &e.IP, &e.Action, &e.Target, &e.Result, &e.RequestID, &e.Extra, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAuditChain walks every audit_logs row in ascending ID order and verifies
// the SHA-256 hash chain against both row integrity and the persisted anchor/head metadata.
func (s *Store) VerifyAuditChain(ctx context.Context) (AuditChainReport, error) {
	var anchorID int64
	hasAnchor := false
	if raw, ok, err := s.GetSetting(ctx, auditAnchorIDKey); err == nil && ok && raw != "" {
		if id, pErr := strconv.ParseInt(raw, 10, 64); pErr == nil && id > 0 {
			anchorID = id
			hasAnchor = true
		}
	}
	expectedHead, hasExpectedHead, _ := s.GetSetting(ctx, auditChainHeadKey)

	rows, err := s.db.QueryContext(ctx, `SELECT id, timestamp, user, ip, action, target, result, request_id, extra, prev_hash, entry_hash
		FROM audit_logs ORDER BY id ASC`)
	if err != nil {
		return AuditChainReport{}, err
	}
	defer rows.Close()

	rep := AuditChainReport{Valid: true, HeadHash: auditGenesisHash, Detail: "ok"}
	expectedPrev := auditGenesisHash
	chainStarted := false

	for rows.Next() {
		var e AuditLog
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.User, &e.IP, &e.Action, &e.Target, &e.Result, &e.RequestID, &e.Extra, &e.PrevHash, &e.EntryHash); err != nil {
			return AuditChainReport{}, err
		}
		rep.TotalEntries++

		if !chainStarted && e.EntryHash == "" {
			if hasAnchor && e.ID >= anchorID {
				rep.Valid = false
				rep.BrokenAtID = e.ID
				rep.Detail = fmt.Sprintf("missing entry_hash at or after chain anchor id=%d", e.ID)
				return rep, nil
			}
			// Legacy pre-0026 row before anchor.
			continue
		}
		if e.EntryHash == "" {
			rep.Valid = false
			rep.BrokenAtID = e.ID
			rep.Detail = fmt.Sprintf("cleared entry_hash detected at audit id=%d", e.ID)
			return rep, nil
		}
		chainStarted = true
		rep.ChainedEntries++

		if e.PrevHash != expectedPrev {
			rep.Valid = false
			rep.BrokenAtID = e.ID
			rep.Detail = fmt.Sprintf("chain discontinuity at audit id=%d: prev_hash mismatch", e.ID)
			return rep, nil
		}
		want := computeAuditHash(expectedPrev, e)
		if e.EntryHash != want {
			rep.Valid = false
			rep.BrokenAtID = e.ID
			rep.Detail = fmt.Sprintf("tampered content detected at audit id=%d: entry_hash mismatch", e.ID)
			return rep, nil
		}
		expectedPrev = e.EntryHash
		rep.HeadHash = e.EntryHash
	}
	if err := rows.Err(); err != nil {
		return AuditChainReport{}, err
	}
	if hasAnchor && rep.ChainedEntries == 0 {
		rep.Valid = false
		rep.BrokenAtID = anchorID
		rep.Detail = "audit chain anchor exists but zero chained entries found (table truncated or hashes cleared)"
		return rep, nil
	}
	if hasExpectedHead && expectedHead != "" && rep.HeadHash != expectedHead {
		rep.Valid = false
		rep.Detail = "chain head mismatch against recorded head anchor (possible tail truncation)"
		return rep, nil
	}
	return rep, nil
}
