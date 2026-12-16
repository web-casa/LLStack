-- Per-site CDN cache statistics (cascade-deleted with owning site)
CREATE TABLE IF NOT EXISTS cdn_stats (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     TEXT    NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source      TEXT    NOT NULL DEFAULT 'ols',
    hits        INTEGER NOT NULL DEFAULT 0,
    misses      INTEGER NOT NULL DEFAULT 0,
    purges      INTEGER NOT NULL DEFAULT 0,
    recorded_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_cdn_stats ON cdn_stats(site_id, id DESC);

-- Per-site CDN / Cloudflare cache rules (cascade-deleted with owning site)
CREATE TABLE IF NOT EXISTS cdn_cache_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     TEXT    NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    pattern     TEXT    NOT NULL,
    cache_level TEXT    NOT NULL DEFAULT 'standard',
    ttl         INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_cdn_cache_rules_site ON cdn_cache_rules(site_id, id);
