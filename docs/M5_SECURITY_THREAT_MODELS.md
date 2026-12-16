# LLStack Panel v2 — M5 High-Sensitivity Feature Threat Models & Security Gates

> **Scope**: This document defines the threat model, trust boundaries, opt-in feature flags, rollback/recovery procedures, and EL9/EL10 adversarial verification criteria for the three M5 high-sensitivity modules.

---

## 1. Opt-In Feature Flag Architecture (Default Closed)

All M5 high-sensitivity features ship **disabled by default** in SQLite `system_settings` and require explicit strict-administrator (`admin`) activation via `PUT /api/v1/features/m5`:

| Feature Flag | Default | Rollback Guarantee |
| --- | --- | --- |
| `feature.litehttpd_advanced.enabled` | `"0"` (OFF) | Disabling blocks all M5-1 mutating endpoints (`HTTP 403`) while keeping read-only status/metrics and emergency policy unlock (`POST /api/v1/sites/{id}/litehttpd/policy/unlock` and `llstack ctl policy-unlock`) available. |
| `feature.web_terminal.enabled` | `"0"` (OFF) | Disabling immediately terminates **all** active WebSocket/PTY sessions (`TerminateAll()`) and returns `HTTP 403` on ticket and WebSocket routes. |
| `feature.web_terminal.private_network` | `"1"` (ON) | Enforces systemd `PrivateNetwork=yes` inside sandboxed terminal transient units unless explicitly relaxed by a strict admin. |

---

## 2. M5-1: LiteHTTPD Advanced Security & AI Policy Center

### 2.1 Trust Boundaries & Assets
- **Assets**: `/etc/litehttpd/policy.key` (Ed25519 private key, `0600 root:root`), `/etc/litehttpd/policy-pubkeys.txt` (`0644 root:root`), `/etc/litehttpd/manifests/<site>.manifest.txt` (`0644 root:root`), `/etc/litehttpd/verified-bots.conf` (`0644 root:root`), `/run/litehttpd/metrics.shm` (`0640 root:<worker_group>`), `/run/litehttpd-firewalld/firewall.sock` (`0660 root:<worker_group>`), per-site `.htaccess` files.
- **Boundary**: The unprivileged `llstack` web process (`llstack_t`) **never** reads `/etc/litehttpd/policy.key`, **never** mounts/reads `/run/litehttpd/metrics.shm` directly, and is **never** added to the OLS worker group. All privileged operations execute through allowlisted `llstack-priv` (`llstack_priv_t`) ops authenticated by `SO_PEERCRED (UID == llstack)`.

### 2.2 Threats & Mitigations
1. **ModSecurity Bridge Misconfiguration (`SecRuleEngine DetectionOnly` Silent Blocking)**
   - *Threat*: Per upstream `modsec-bridge.md`, LiteHTTPD treats `.htaccess` `SecRuleEngine DetectionOnly` as `On` with a warning, risking silent production traffic blocking if operators expect monitor-only mode.
   - *Mitigation*: Panel strictly separates directory `.htaccess` bridge (`inherit | on | off` only) from OLS native vhost/global ModSecurity + OWASP CRS (marked `experimental`). Any attempt to set or preserve `SecRuleEngine DetectionOnly` in `.htaccess` is rejected (`HTTP 400`).
2. **Fail-Closed HTTP 500 Outage via `AIPolicyVerify` + Missing/Tampered `verified-bots.conf`**
   - *Threat*: Enabling `VerifiedBot` or `AIPolicyVerify` when `/etc/litehttpd/verified-bots.conf` is missing, symlinked, group/world-writable, empty, or contains only expired keys causes LiteHTTPD to fail closed with `HTTP 500`.
   - *Mitigation*: `litehttpd.verified_bots_check` walks every path component from `/` checking zero symlinks (`O_NOFOLLOW`), root ownership, `mode & 0o022 == 0`, non-empty active keys/CIDRs, and runs `litehttpd-policy bot-verify-bundle`. `SaveAIPolicy` refuses (`HTTP 412`) unless preflight passes. Supply-chain sync (`litehttpd.verified_bots_update`) backs up the last verified bundle and rolls back atomically on download/validation failure. UI explicitly warns about `Cache-Control: private, no-store` / LSCache impact.
3. **`.htaccess` Tampering / Dual-Deletion / Rollback Attacks**
   - *Threat*: Compromised tenant PHP/WP process modifies `.htaccess`, deletes `.htaccess` + `.htaccess.sig`, or restores an older signed policy.
   - *Mitigation*: `litehttpd-policy` signs with root-only Ed25519 private key and monotonically increasing `policy_version`, writes root-owned `0644` `.htaccess.sig` and anti-deletion/anti-rollback `/etc/litehttpd/manifests/<site>.manifest.txt`. Zero-downtime key rotation appends the new public key before swapping the private key and supports revoking obsolete `kid`s (refusing removal of the last key). LKG (`last-known-good`) is explicitly documented as runtime-only protection after startup (cold restarts require valid signatures/manifest). Emergency unlock is available via both API (`confirm="UNLOCK-POLICY-<site>"`) and offline root CLI (`llstack ctl policy-unlock`).
4. **Firewalld Self-Lockout & SHM Privilege Escalation**
   - *Threat*: Compromised panel process flushes all active bans, bans loopback/admin interfaces, or joins OLS worker group to access OLS runtime state.
   - *Mitigation*: `llstack-priv` validates every IP/CIDR via `net/netip`, rejects loopback/unspecified/link-local/multicast/broadcast and overly broad prefixes (IPv4 `< /8`, IPv6 `< /24`), requires `confirm="FLUSH-ALL-BANS"` + strict admin for `flush --all --yes`, and proxies `litehttpd-firewalld metrics --json` via a read-only op without granting `llstack` user access to `/run/litehttpd/metrics.shm`.

---

## 3. M5-2: Sandboxed Web Terminal (Default OFF)

### 3.1 Trust Boundaries & Assets
- **Threat**: Web Terminal is an interactive command execution surface. If enabled carelessly or compromised via CSRF/CSWSH, an attacker could escape tenant boundaries, exhaust server CPU/RAM/PIDs, or leak credentials into audit logs.

### 3.2 Defense-in-Depth Controls
1. **Default Closed + Instant Kill-Switch**: Disabled by default (`feature.web_terminal.enabled="0"`). Toggling OFF immediately kills every live session (`TerminateAll()`) and stops its transient systemd unit.
2. **CSWSH & Replay Prevention**:
   - Session/PAT auth + strict `admin` role required.
   - `POST /api/v1/sites/{id}/terminal/ticket` (CSRF-protected) mints a 32-byte CSPRNG single-use ticket with a 30-second TTL bound to `site_id`.
   - `GET /api/v1/sites/{id}/terminal/ws` enforces strict same-origin `Origin` == `Host` validation BEFORE consuming the ticket or upgrading via `coder/websocket`.
3. **OS / Cgroup / Namespace Sandbox (`systemd-run` via `llstack-priv`)**:
   - Launches transient unit `llstack-term-<session_id>.service` bound to `Slice=llstack-site-<site>.slice` (enforcing the site's CPU/Memory/Tasks/IO limits).
   - Executes strictly as non-root `User=www-<site>`, `Group=www-<site>`, `WorkingDirectory=/srv/llstack/sites/<site>/home`, PTY slave `0600 www-<site>:www-<site>`.
   - Kernel hardening: `NoNewPrivileges=yes`, `PrivateTmp=yes` (mount namespace), `ProtectSystem=strict`, `ReadWritePaths=<home> <tmp>`, `CapabilityBoundingSet=` (all capabilities dropped, `CapEff=0000000000000000`), `AmbientCapabilities=`, `RestrictSUIDSGID=yes`, `RestrictNamespaces=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `PrivateNetwork=yes` (default ON), `HISTFILE=/dev/null`.
   - Verifies live `/proc/<pid>/cgroup` and `/proc/<pid>/status` (`CapEff`, `NoNewPrivs`) at startup and guarantees `systemctl stop llstack-term-<id>.service` on disconnect/timeout.
4. **Resource & Concurrency Caps**: Max 2 concurrent sessions per site, 8 globally; 10-minute idle timeout; 60-minute hard session cap; 32 KiB per WebSocket frame cap.
5. **Redacted Audit Logging**: `priv.log`, `terminal_sessions`, and tamper-evident `audit_logs` record **only metadata** (`session_id`, `site_id`, `user`, `remote_ip`, `unit_name`, `pid`, `cgroup_path`, `bytes_in`, `bytes_out`, `duration_ms`, `exit_code`, `redacted: true`). Keystrokes and terminal output are **never** logged.

---

## 4. M5-3: LLStack v1 Standalone Migration Tool (`llstack ctl migrate-v1`)

### 4.1 Threats & Mitigations
1. **Partial/Corrupt WAL Snapshot**: Copying a live SQLite `.db` without its `-wal` loses recent commits or corrupts pages. *Mitigation*: `SnapshotV1DB` rejects symlinked DB/sidecars and runs SQLite `VACUUM INTO` to capture an atomic WAL-consistent snapshot; source v1 DB is never mutated.
2. **AES-256-GCM Ciphertext Corruption / Silent Key Fabrication**: LLStack v1 (`PyCryptodome`) encodes `"enc:" + base64(nonce[12] || tag[16] || ciphertext)`, whereas Go `cipher.AEAD.Open` expects `ciphertext || tag[16]`. *Mitigation*: `DecryptV1` explicitly reorders `[nonce|tag|ct]` → `[ct|tag]` using `SHA256(secret)` resolved by exact v1 precedence (`--secret`, `LLSTACK_JWT_SECRET`, `--secret-file`, `LLSTACK_JWT_SECRET_FILE`, `<db_dir>/.llstack_jwt_secret`, `/opt/llstack/.llstack_jwt_secret`). Missing or invalid secrets fail closed (`Ready=false`, apply aborted) and never fabricate keys or emit plaintext.
3. **Irreversible Target DB Mutation**: *Mitigation*: `inspect` and `dry-run` perform zero writes. `apply` takes and independently integrity-checks a pre-migration snapshot of the target v2 SQLite DB before any write, re-encrypts decrypted v1 secrets under v2's `master.key`, and prints the exact offline rollback command (`llstack ctl db-restore --in <snapshot>`).
