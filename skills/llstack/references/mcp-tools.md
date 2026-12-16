# LLStack v2 MCP Tools Reference

## Read-Only Tools (`mcp:read`)

| Tool | Group | Description |
|---|---|---|
| `get_system_status` | system | Panel version, health summary, site counts, MCP status |
| `get_advisor_report` | advisor | Live 0–100 security & reliability scorecard (admin) |
| `list_sites` | sites | List sites visible to the PAT owner |
| `get_site_detail` | sites | Full site metadata, runtime, doc_root_rel, maintenance state |
| `list_site_domains` | domains | Primary and alias domains bound to a site |
| `get_site_hosting` | domains | Document Root, maintenance mode, force HTTPS status |
| `list_site_redirects` | domains | 301/302 HTTP redirects configured on a site |
| `list_site_proxies` | domains | Local loopback reverse proxy rules on a site |
| `list_site_databases` | backups_db | MariaDB/MySQL/PostgreSQL databases owned by a site |
| `list_site_backups` | backups_db | Encrypted signed backup inventory for a site |
| `list_backup_rehearsals` | backups_db | L1/L2 restore rehearsal evidence (RPO/verify_ms/extract_ms) |
| `get_ssl_status` | ssl | Active TLS certificate metadata for a site |
| `ssl_dns_precheck` | ssl | Live DNS A/AAAA preflight check for site domains |
| `list_drift_events` | system | Open configuration drift findings (admin) |
| `verify_audit_chain` | system | Cryptographic Ed25519 audit hash-chain verification (admin) |
| `list_jobs` | system | Durable background job ledger (admin) |
| `list_service_plans` | system | Multi-tenant resource plan templates (admin) |

## Write Tools (`mcp:write` — Two-Phase Propose-then-Confirm)

| Tool | Description |
|---|---|
| `create_site` | Propose provisioning a new isolated site |
| `add_site_domain` | Propose binding a new alias domain + vhost reconcile |
| `update_site_hosting` | Propose updating `doc_root_rel`, `maintenance_mode`, `force_https` |
| `toggle_site_suspension` | Propose suspending or resuming a site |
| `create_site_redirect` | Propose creating a 301/302 redirect rule |
| `create_site_proxy` | Propose creating a loopback reverse proxy rule (admin/owned port) |
| `purge_lscache` | Propose purging origin LiteHTTPD LSCache via `llstack-priv` |
| `apply_advisor_fix` | Propose running a safe Advisor remediation (admin) |
| `confirm_action` | Atomically claim and execute a pending proposal token |
