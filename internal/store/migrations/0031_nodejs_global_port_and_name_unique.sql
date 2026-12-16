-- Global port uniqueness prevents cross-tenant localhost port hijacking across Node.js apps;
-- per-site app_name uniqueness prevents duplicate LiteHTTPD extprocessor/context blocks.
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_apps_global_port ON node_apps(port);
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_apps_site_name ON node_apps(site_id, app_name);
