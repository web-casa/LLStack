package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SetSetting, system_settings anahtarını yazar (JSON değer metni).
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO system_settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value,
		updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`, key, value); err != nil {
		return fmt.Errorf("setting set: %w", err)
	}
	return nil
}

// SetSettingsBatch atomically persists multiple system_settings keys inside a single transaction.
func (s *Store) SetSettingsBatch(ctx context.Context, kv map[string]string) error {
	if len(kv) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("settings batch begin: %w", err)
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO system_settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value,
		updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`)
	if err != nil {
		return fmt.Errorf("settings batch prepare: %w", err)
	}
	defer stmt.Close()
	for k, v := range kv {
		if _, err := stmt.ExecContext(ctx, k, v); err != nil {
			return fmt.Errorf("settings batch exec %s: %w", k, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("settings batch commit: %w", err)
	}
	return nil
}

// CreateSettingIfAbsent inserts key=value only if key does not exist yet, then returns the winning stored value.
func (s *Store) CreateSettingIfAbsent(ctx context.Context, key, value string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("setting create-if-absent begin: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)`, key, value); err != nil {
		return "", fmt.Errorf("setting create-if-absent insert: %w", err)
	}
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, key).Scan(&current); err != nil {
		return "", fmt.Errorf("setting create-if-absent read: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("setting create-if-absent commit: %w", err)
	}
	return current, nil
}

// SetSettingCAS atomically checks inside a SQLite transaction that key's current value
// matches (expectedPrev, expectedExisted) and writes newValue only on match.
// Returns (true, nil) when written and (false, nil) on concurrent modification conflict.
func (s *Store) SetSettingCAS(ctx context.Context, key, expectedPrev string, expectedExisted bool, newValue string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("setting cas begin: %w", err)
	}
	defer tx.Rollback()

	var res sql.Result
	if !expectedExisted {
		res, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)`, key, newValue)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE system_settings
			SET value = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			WHERE key = ? AND value = ?`, newValue, key, expectedPrev)
	}
	if err != nil {
		return false, fmt.Errorf("setting cas exec: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("setting cas rows: %w", err)
	}
	if affected != 1 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("setting cas commit: %w", err)
	}
	return true, nil
}

// GetSetting, system_settings anahtarını döndürür (yoksa ok=false).
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("setting get: %w", err)
	}
	return v, true, nil
}

// GetSettings fetches multiple system_settings keys in a single SQLite query.
func (s *Store) GetSettings(ctx context.Context, keys ...string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(keys))
	args := make([]any, len(keys))
	for i, k := range keys {
		placeholders[i] = "?"
		args[i] = k
	}
	q := fmt.Sprintf("SELECT key, value FROM system_settings WHERE key IN (%s)", strings.Join(placeholders, ","))
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("settings get batch: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("settings scan: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}

// ConsumeAltchaChallenge atomically records an ALTCHA challenge as consumed in SQLite so replay protection
// survives restarts and never evicts unexpired entries (fail-closed when active count reaches maxActive).
// Returns (true, false, nil) on first-time consumption, (false, true, nil) on capacity saturation,
// and (false, false, nil) on duplicate replay.
func (s *Store) ConsumeAltchaChallenge(ctx context.Context, challenge string, expiresAt int64, maxActive int) (consumed bool, capacityFull bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("altcha consume begin: %w", err)
	}
	defer tx.Rollback()

	nowUnix := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM altcha_consumed WHERE expires_at <= ?`, nowUnix); err != nil {
		return false, false, fmt.Errorf("altcha consume prune: %w", err)
	}

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM altcha_consumed WHERE challenge = ?`, challenge).Scan(&exists); err == nil {
		return false, false, nil
	} else if err != sql.ErrNoRows {
		return false, false, fmt.Errorf("altcha consume lookup: %w", err)
	}

	if maxActive > 0 {
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM altcha_consumed`).Scan(&active); err != nil {
			return false, false, fmt.Errorf("altcha consume count: %w", err)
		}
		if active >= maxActive {
			return false, true, nil
		}
	}

	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO altcha_consumed (challenge, expires_at) VALUES (?, ?)`, challenge, expiresAt)
	if err != nil {
		return false, false, fmt.Errorf("altcha consume insert: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, false, fmt.Errorf("altcha consume rows: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, false, fmt.Errorf("altcha consume commit: %w", err)
	}
	return affected == 1, false, nil
}
