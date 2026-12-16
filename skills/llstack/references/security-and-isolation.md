# LLStack v2 Security & Isolation Model

- **Unprivileged Control Plane**: `llstack` runs as unprivileged user `llstack` bound to `127.0.0.1:8080`.
- **Privileged Helper (`llstack-priv`)**: Root helper listening on Unix domain socket with `SO_PEERCRED` peer UID verification, strict op allowlist, and Go `os.OpenRoot` confinement.
- **Per-Site Isolation**: Dedicated Linux UID `www-<site>`, systemd slice cgroup v2 (`CPUQuota`, `MemoryMax`, `TasksMax`), XFS project/user quota, isolated `lsphp` Unix socket, and SELinux Enforcing.
- **MCP Four-Layer Defense**:
  1. `Authorization: Bearer ap_...` PAT-only auth (Cookie sessions rejected `401`).
  2. Strict PAT scopes (`mcp:read` vs `mcp:write`; `mcp:*` PATs cannot call Web Terminal or self-mint new PATs).
  3. `Origin` header check defeating DNS Rebinding.
  4. Atomic single-use `proposal_token` claim bound to `(token, user_id, pat_id, tool, args_sha256, state='pending', expires_at_unix > now)`.
