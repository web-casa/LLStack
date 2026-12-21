-- LiteHTTPD v3.4.1 proxy presets, streaming timeouts, strip_prefix, and weighted loadbalancer backends.
-- All columns carry safe defaults so existing single-backend rules remain 100% backward compatible.

ALTER TABLE site_proxies ADD COLUMN profile TEXT NOT NULL DEFAULT 'custom';
ALTER TABLE site_proxies ADD COLUMN streaming INTEGER NOT NULL DEFAULT 0;
ALTER TABLE site_proxies ADD COLUMN init_timeout INTEGER NOT NULL DEFAULT 60;
ALTER TABLE site_proxies ADD COLUMN strip_prefix INTEGER NOT NULL DEFAULT 0;
ALTER TABLE site_proxies ADD COLUMN backends_json TEXT NOT NULL DEFAULT '[]';
