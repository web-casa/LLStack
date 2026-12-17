-- Persistent one-time ALTCHA v1 replay protection across panel restarts.
CREATE TABLE IF NOT EXISTS altcha_consumed (
    challenge  TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_altcha_consumed_expires
    ON altcha_consumed(expires_at);
