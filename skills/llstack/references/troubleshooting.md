# Troubleshooting & Disaster Recovery Playbook

## First-Response Triage via MCP
1. `get_system_status` — verify overall panel state and site inventory.
2. `get_advisor_report` — check for SSL, audit chain, drift, backup freshness, or interrupted upgrade alerts.
3. `list_drift_events` — verify host files match SQLite desired state.
4. `verify_audit_chain` — confirm zero unauthorized tampering in the Ed25519 ledger.
5. `list_backup_rehearsals` — verify recent L1 integrity or L2 sandbox extraction pass proof.

## Host CLI Emergency Commands
- `sudo -u llstack llstack-ctl doctor` — full host diagnostics
- `sudo -u llstack llstack-ctl audit-verify` — offline audit chain check
- `sudo llstack-ctl upgrade --recover` — recover interrupted atomic RPM upgrade
- `sudo llstack-ctl mcp status` — check MCP server state and generate Claude Code / Codex config snippets
