-- M3: Multi-engine database support (MariaDB/MySQL/Percona/PostgreSQL) and Per-User Valkey/Redis.
ALTER TABLE databases ADD COLUMN engine TEXT NOT NULL DEFAULT 'mariadb';
ALTER TABLE database_users ADD COLUMN engine TEXT NOT NULL DEFAULT 'mariadb';

CREATE TABLE IF NOT EXISTS site_redis (
    site_id       TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    backend       TEXT NOT NULL DEFAULT 'valkey',
    socket_path   TEXT NOT NULL,
    max_memory_mb INTEGER NOT NULL DEFAULT 128,
    password_enc  TEXT NOT NULL,
    service_name  TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
