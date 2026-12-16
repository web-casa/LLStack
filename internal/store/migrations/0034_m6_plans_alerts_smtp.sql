-- M6-4: Multi-tenant Service Plans, Alerting & Outbound SMTP Relay, and Backup L2 Rehearsal telemetry.
-- Note: users already has status ('active'|'disabled') from 0001_init.sql — reused without duplication.

CREATE TABLE IF NOT EXISTS service_plans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    disk_mb         INTEGER NOT NULL DEFAULT 5120,
    memory_mb       INTEGER NOT NULL DEFAULT 1024,
    cpu_quota_pct   INTEGER NOT NULL DEFAULT 100,
    pids_max        INTEGER NOT NULL DEFAULT 256,
    max_sites       INTEGER NOT NULL DEFAULT 5,
    max_dbs         INTEGER NOT NULL DEFAULT 10,
    allow_ssh_sftp  INTEGER NOT NULL DEFAULT 1,
    allow_nodejs    INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

INSERT OR IGNORE INTO service_plans (name, disk_mb, memory_mb, cpu_quota_pct, pids_max, max_sites, max_dbs, allow_ssh_sftp, allow_nodejs)
VALUES
    ('Starter',    5120,  1024, 100, 128, 3,  5,  1, 0),
    ('Pro',        20480, 2048, 200, 256, 15, 30, 1, 1),
    ('Enterprise', 102400, 8192, 400, 512, 100, 200, 1, 1);

ALTER TABLE users ADD COLUMN plan_id INTEGER REFERENCES service_plans(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS alert_channels (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK(kind IN ('webhook', 'telegram', 'smtp')),
    config_enc  TEXT NOT NULL,
    events_json TEXT NOT NULL DEFAULT '["*"]',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id    INTEGER NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    event_type    TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'info',
    summary       TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'sent',
    error_message TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_channel ON alert_deliveries(channel_id, id DESC);

ALTER TABLE backup_rehearsals ADD COLUMN tier TEXT NOT NULL DEFAULT 'L1_integrity';
ALTER TABLE backup_rehearsals ADD COLUMN verify_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_rehearsals ADD COLUMN extract_ms INTEGER NOT NULL DEFAULT 0;
