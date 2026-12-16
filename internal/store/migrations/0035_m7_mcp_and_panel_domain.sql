-- M7: PAT Scopes, Native MCP Server two-phase Propose-then-Confirm ledger, and Panel Auto-HTTPS domain config.

ALTER TABLE pat_tokens ADD COLUMN scopes TEXT NOT NULL DEFAULT 'api:full';

CREATE TABLE IF NOT EXISTS mcp_proposals (
    token            TEXT PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pat_id           INTEGER NOT NULL,
    tool             TEXT NOT NULL,
    args_json        TEXT NOT NULL,
    args_sha256      TEXT NOT NULL,
    summary          TEXT NOT NULL,
    state            TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','claimed','executed','failed','expired','revoked')),
    expires_at_unix  INTEGER NOT NULL,
    consumed_at_unix INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_mcp_proposals_user_state ON mcp_proposals(user_id, state, expires_at_unix);
CREATE INDEX IF NOT EXISTS idx_mcp_proposals_pat_created ON mcp_proposals(pat_id, created_at);

CREATE TABLE IF NOT EXISTS panel_domain_config (
    id             INTEGER PRIMARY KEY CHECK(id = 1),
    domain         TEXT NOT NULL DEFAULT '',
    https_enabled  INTEGER NOT NULL DEFAULT 0,
    hsts_enabled   INTEGER NOT NULL DEFAULT 0,
    acme_email     TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'unbound', -- unbound | http_ready | https_active | error
    last_error     TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT OR IGNORE INTO panel_domain_config (id, domain, https_enabled, hsts_enabled, status) VALUES (1, '', 0, 0, 'unbound');
