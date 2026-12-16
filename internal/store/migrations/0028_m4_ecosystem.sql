-- Migration 0028: M4 ecosystem depth tables
-- 1. WordPress Toolkit instances & Wordfence vulnerability cache
-- 2. 5-service Optimizer snapshots (with diff/rollback history)
-- 3. Backup Ed25519 signing metadata & automated Restore Rehearsal RPO/RTO evidence
-- 4. External tamper-evident Audit Chain signed checkpoints

CREATE TABLE IF NOT EXISTS wp_instances (
    site_id        TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    wp_path        TEXT NOT NULL DEFAULT '',
    wp_version     TEXT NOT NULL DEFAULT '',
    site_url       TEXT NOT NULL DEFAULT '',
    table_prefix   TEXT NOT NULL DEFAULT 'wp_',
    auto_update    TEXT NOT NULL DEFAULT '{"core":"minor","plugins":false,"themes":false}',
    security_score INTEGER NOT NULL DEFAULT 0,
    last_scan_json TEXT NOT NULL DEFAULT '{}',
    last_scan_at   TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS wp_vulnerabilities (
    id                 TEXT PRIMARY KEY,
    software_type      TEXT NOT NULL, -- core | plugin | theme
    slug               TEXT NOT NULL,
    title              TEXT NOT NULL,
    cve                TEXT NOT NULL DEFAULT '',
    cvss_score         REAL NOT NULL DEFAULT 0,
    severity           TEXT NOT NULL DEFAULT 'medium',
    affected_from      TEXT NOT NULL DEFAULT '',
    affected_to        TEXT NOT NULL DEFAULT '',
    patched_versions   TEXT NOT NULL DEFAULT '',
    reference_url      TEXT NOT NULL DEFAULT '',
    updated_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_wp_vuln_type_slug ON wp_vulnerabilities(software_type, slug);

CREATE TABLE IF NOT EXISTS optimizer_snapshots (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    service      TEXT NOT NULL, -- php | mariadb | postgresql | redis | litehttpd
    tier         TEXT NOT NULL, -- micro | small | medium | large | xxlarge | custom
    target_path  TEXT NOT NULL,
    prev_content TEXT NOT NULL DEFAULT '',
    new_content  TEXT NOT NULL DEFAULT '',
    diff_summary TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'applied', -- applied | rolled_back | failed
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_opt_snap_svc ON optimizer_snapshots(service, id DESC);

CREATE TABLE IF NOT EXISTS backup_rehearsals (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    backup_id       INTEGER NOT NULL,
    backup_location TEXT NOT NULL,
    signature_valid INTEGER NOT NULL DEFAULT 0,
    decrypt_valid   INTEGER NOT NULL DEFAULT 0,
    archive_valid   INTEGER NOT NULL DEFAULT 0,
    files_verified  INTEGER NOT NULL DEFAULT 0,
    bytes_verified  INTEGER NOT NULL DEFAULT 0,
    rpo_seconds     INTEGER NOT NULL DEFAULT 0,
    rto_ms          INTEGER NOT NULL DEFAULT 0,
    key_version     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'passed', -- passed | failed
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_rehearsals_site ON backup_rehearsals(site_id, id DESC);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_head      TEXT NOT NULL,
    anchor_id       INTEGER NOT NULL DEFAULT 0,
    total_entries   INTEGER NOT NULL DEFAULT 0,
    chained_entries INTEGER NOT NULL DEFAULT 0,
    key_version     TEXT NOT NULL DEFAULT '',
    signature_b64   TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    destination     TEXT NOT NULL DEFAULT 'local', -- local | s3 | webhook
    remote_ref      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pushed', -- pushed | failed | local_only
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_cp_id ON audit_checkpoints(id DESC);
