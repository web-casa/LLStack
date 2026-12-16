---
name: llstack
description: Operate and audit LLStack v2 Enterprise Linux 9/10 hosting servers via its native MCP Streamable HTTP endpoint (sites, LiteHTTPD, MultiPHP, SSL, backups, Advisor, drift, audit chain). Use whenever managing a server running LLStack v2 with Claude Code, Codex, or Antigravity.
---

# LLStack v2 Agent Operations Skill

LLStack v2 is a security-first hosting control plane built with Go, LiteHTTPD, REMI MultiPHP LSAPI, MariaDB/PostgreSQL, Valkey/Redis, systemd cgroup v2, XFS quotas, and SELinux Enforcing on Enterprise Linux 9/10.

## Connection & Authentication

- **Endpoint**: `https://<panel-domain>/mcp` (or `http://127.0.0.1:8080/mcp` over SSH tunnel).
- **Transport**: MCP Streamable HTTP (`2025-03-26`).
- **Authentication**: Dedicated scoped Personal Access Token via `Authorization: Bearer ap_<token>`.
  - Default recommended scope: `mcp:read` (read-only observability & diagnostics).
  - Mutating operations require an explicit `mcp:read,mcp:write` PAT.
  - Cookie authentication is strictly rejected (`401`) on `/mcp`.

## Mandatory Two-Phase Safety Protocol (Propose-then-Confirm)

ALL mutating MCP tools in LLStack v2 enforce **two-phase Propose-then-Confirm**:

1. **Phase 1 — Propose**: Calling any write tool (e.g. `create_site`, `add_site_domain`, `set_site_maintenance`, `create_site_proxy`, `run_site_backup`, `purge_lscache`) **does NOT modify server state**. It validates inputs/permissions and returns:
   - `proposal_token` (160-bit single-use token, 5-minute TTL)
   - `tool` and `args_sha256`
   - Human-readable `summary` of the exact planned change
2. **Phase 2 — Confirm**: Review the `summary` with the operator (or verify against the user's explicit request), then invoke `confirm_action` with `{ "proposal_token": "...", "tool": "...", "args_sha256": "..." }`.
   - The server atomically claims the proposal (bound to exact `user_id`, `pat_id`, `tool`, `args_sha256`), re-verifies RBAC & site ownership, executes the stored normalized arguments, and records an Ed25519-chained audit entry.

## Never Bypass Security Boundaries

- Never weaken SELinux (`setenforce 0` is forbidden).
- Never ask for or print raw PATs, passwords, or master keys.
- Never target reserved system ports (`8080`, `7080`, `2222`, `22`, `3306`, `5432`, `6379`) in reverse proxies.
- Always run `get_advisor_report` and `verify_audit_chain` before/after major server maintenance.

## Reference Guides

- [MCP Tools Catalog](references/mcp-tools.md)
- [Security & Isolation Model](references/security-and-isolation.md)
- [Site Lifecycle & Hosting Operations](references/site-operations.md)
- [Troubleshooting & DR Playbook](references/troubleshooting.md)
