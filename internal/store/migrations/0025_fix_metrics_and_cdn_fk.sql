-- Corrective migration for databases that already recorded 0006 or 0022:
-- 1) Ensure metrics has the full resource-usage schema (ephemeral 25h retention).
-- 2) Ensure cdn_stats and cdn_cache_rules enforce ON DELETE CASCADE FK to sites(id).

DROP TABLE IF EXISTS metrics;
CREATE TABLE metrics (
    id          INTEGER PRIMARY KEY,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    ts          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    cpu_pct     REAL NOT NULL DEFAULT 0,
    mem_mb      REAL NOT NULL DEFAULT 0,
    disk_mb     REAL NOT NULL DEFAULT 0,
    disk_inodes INTEGER NOT NULL DEFAULT 0,
    pids        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_metrics_site_ts ON metrics(site_id, ts);

CREATE TABLE cdn_stats_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     TEXT    NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source      TEXT    NOT NULL DEFAULT 'ols',
    hits        INTEGER NOT NULL DEFAULT 0,
    misses      INTEGER NOT NULL DEFAULT 0,
    purges      INTEGER NOT NULL DEFAULT 0,
    recorded_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
INSERT INTO cdn_stats_new (id, site_id, source, hits, misses, purges, recorded_at)
SELECT id, site_id, source, hits, misses, purges, recorded_at
FROM cdn_stats
WHERE site_id IN (SELECT id FROM sites);
DROP TABLE cdn_stats;
ALTER TABLE cdn_stats_new RENAME TO cdn_stats;
CREATE INDEX IF NOT EXISTS idx_cdn_stats ON cdn_stats(site_id, id DESC);

CREATE TABLE cdn_cache_rules_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     TEXT    NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    pattern     TEXT    NOT NULL,
    cache_level TEXT    NOT NULL DEFAULT 'standard',
    ttl         INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
INSERT INTO cdn_cache_rules_new (id, site_id, pattern, cache_level, ttl, enabled, created_at)
SELECT id, site_id, pattern, cache_level, ttl, enabled, created_at
FROM cdn_cache_rules
WHERE site_id IN (SELECT id FROM sites);
DROP TABLE cdn_cache_rules;
ALTER TABLE cdn_cache_rules_new RENAME TO cdn_cache_rules;
CREATE INDEX IF NOT EXISTS idx_cdn_cache_rules_site ON cdn_cache_rules(site_id, id);
