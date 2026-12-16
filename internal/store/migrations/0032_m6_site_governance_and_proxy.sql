-- M6-3: Site governance (doc_root_rel, maintenance_mode), redirects, directory privacy,
-- IP access rules, custom error pages, generic loopback reverse proxies, remote DB hosts,
-- and Git deployment history.
-- Hard invariant: doc_root_rel defaults to '' (existing /srv/llstack/sites/<id>/home) so
-- existing sites are 100% unaffected.

ALTER TABLE sites ADD COLUMN doc_root_rel TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN maintenance_mode INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS site_redirects (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source_path     TEXT NOT NULL,
    target_url      TEXT NOT NULL,
    status_code     INTEGER NOT NULL DEFAULT 301,
    preserve_query  INTEGER NOT NULL DEFAULT 1,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(site_id, source_path)
);
CREATE INDEX IF NOT EXISTS idx_site_redirects_site ON site_redirects(site_id);

CREATE TABLE IF NOT EXISTS site_dir_auth (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    path_prefix     TEXT NOT NULL,
    realm           TEXT NOT NULL DEFAULT 'Restricted Area',
    username        TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(site_id, path_prefix, username)
);
CREATE INDEX IF NOT EXISTS idx_site_dir_auth_site ON site_dir_auth(site_id);

CREATE TABLE IF NOT EXISTS site_ip_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    mode            TEXT NOT NULL CHECK(mode IN ('allow', 'deny')),
    cidr            TEXT NOT NULL,
    note            TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(site_id, mode, cidr)
);
CREATE INDEX IF NOT EXISTS idx_site_ip_rules_site ON site_ip_rules(site_id);

CREATE TABLE IF NOT EXISTS site_error_pages (
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    status_code     INTEGER NOT NULL,
    target_path     TEXT NOT NULL,
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (site_id, status_code)
);

CREATE TABLE IF NOT EXISTS site_proxies (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id             TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    path_prefix         TEXT NOT NULL,
    upstream_addr       TEXT NOT NULL,
    websocket           INTEGER NOT NULL DEFAULT 0,
    extra_headers_json  TEXT NOT NULL DEFAULT '{}',
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(site_id, path_prefix),
    UNIQUE(site_id, name)
);
CREATE INDEX IF NOT EXISTS idx_site_proxies_site ON site_proxies(site_id);

CREATE TABLE IF NOT EXISTS site_db_remote_hosts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    db_user         TEXT NOT NULL,
    host_pattern    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(site_id, db_user, host_pattern)
);
CREATE INDEX IF NOT EXISTS idx_site_db_remote_hosts_site ON site_db_remote_hosts(site_id);

CREATE TABLE IF NOT EXISTS site_git_deploys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    trigger_source  TEXT NOT NULL DEFAULT 'manual',
    branch          TEXT NOT NULL DEFAULT '',
    commit_sha      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'running',
    output          TEXT NOT NULL DEFAULT '',
    started_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_site_git_deploys_site ON site_git_deploys(site_id, id DESC);
