-- M5: High-Sensitivity Independent Features (Opt-In Feature Flags + Dedicated Security Gates)

CREATE TABLE IF NOT EXISTS site_policy_integrity (
    site_id         TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    mode            TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'verify', 'enforce-root')),
    on_error        TEXT NOT NULL DEFAULT 'last-known-good' CHECK (on_error IN ('last-known-good', 'fail-closed')),
    key_id          TEXT NOT NULL DEFAULT '',
    policy_version  INTEGER NOT NULL DEFAULT 0 CHECK (policy_version >= 0),
    last_signed_at  TEXT NOT NULL DEFAULT '',
    expires_at      TEXT NOT NULL DEFAULT '',
    htaccess_sha256 TEXT NOT NULL DEFAULT '',
    manifest_path   TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS terminal_sessions (
    id          TEXT PRIMARY KEY,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL,
    username    TEXT NOT NULL,
    remote_ip   TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active',
    pid         INTEGER NOT NULL DEFAULT 0,
    unit_name   TEXT NOT NULL DEFAULT '',
    cgroup_path TEXT NOT NULL DEFAULT '',
    exit_code   INTEGER,
    bytes_in    INTEGER NOT NULL DEFAULT 0,
    bytes_out   INTEGER NOT NULL DEFAULT 0,
    started_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ended_at    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_terminal_sessions_site_started
    ON terminal_sessions(site_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_terminal_sessions_status
    ON terminal_sessions(status);
