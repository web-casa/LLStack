<div align="center">
  <img src="logo/logo.svg" alt="LLStack" width="96" />
  <h1>LLStack Panel v2</h1>
  <p><strong>Security-first, pure-Go + Vue 3 server control panel built on LiteHTTPD for EL9 / EL10</strong></p>
  <p>Apache-level <code>.htaccess</code> compatibility · LiteSpeed-level performance · Native SELinux Enforcing</p>
  <p>
    <a href="https://llstack.com">Website &amp; Docs</a> ·
    <a href="https://demo.llstack.com">Live Demo</a> ·
    <a href="docs/M5_SECURITY_THREAT_MODELS.md">Security Threat Models</a> ·
    <a href="https://github.com/web-casa/LLStack/tree/v1">v1 Legacy</a> ·
    <a href="README_CN.md">简体中文</a> ·
    <a href="README_TW.md">繁體中文</a>
  </p>
</div>

---

> **Branch notice**: `v2` is now the active development branch (Go 1.27 + Vue 3 + Vite 8, AGPL-3.0-or-later, EL9/EL10 native RPMs). The archived Python/Flask v1 release lives on the [`v1`](https://github.com/web-casa/LLStack/tree/v1) branch.

## Supported Platforms

- **OS**: Enterprise Linux 9 & 10 — AlmaLinux, Rocky Linux, RHEL, CentOS Stream (`el9` / `el10`)
- **Architectures**: `x86_64` (`amd64`) and `aarch64` (`arm64`)
- **Security**: SELinux **Enforcing** (`llstack-selinux` policy module) + `firewalld` + systemd cgroup v2 slices

## Quick Start

### Install from GPG-signed RPM packages

```bash
sudo dnf install -y llstack llstack-selinux
sudo systemctl enable --now llstack-priv llstack
```

On first start, LLStack initializes `/etc/llstack/llstack.yaml` (`0640 root:llstack`), `/var/lib/llstack/llstack.db` (pure-Go SQLite in WAL mode), the encryption master key & separated Ed25519 backup signing keyring, the SFTP Ed25519 host key, and a one-time bootstrap credential file at `/var/lib/llstack/.initial-admin-credentials` (`0600`).

Open `http://<your-server-ip>:8080` (for production, place behind HTTPS termination and configure `listen.trusted_proxies`), change the initial password immediately, and enable TOTP 2FA.

### Verify installation health

```bash
sudo -u llstack llstack-ctl doctor
sudo -u llstack llstack-ctl audit-verify
```

### Build from source (Go 1.27 + Node 24)

```bash
make web          # builds Vue 3 + Vite 8 SPA into internal/webui/dist (embedded via go:embed)
make build        # produces CGO_ENABLED=0 static binaries: bin/llstack and bin/llstack-priv
make test         # runs pure-Go unit tests
```

## Architecture

```text
Browser / CLI / SFTP Client
  ├── :8080   → llstack (Go 1.27 unprivileged daemon, embedded Vue 3 SPA + /api/v1)
  │               └── /run/llstack/priv.sock (0660 root:llstack, SO_PEERCRED verified)
  │                     └── llstack-priv (minimal root helper, os.Root + setuid www-<site>)
  ├── :2222   → Built-in standalone pure-Go SFTP daemon (Argon2id + SSH pubkey, zero sshd edits)
  └── :80/443 → LiteHTTPD (openlitespeed-litehttpd + lsphp + 5D BotChallenge)
```

- **Backend**: Pure-Go (`CGO_ENABLED=0`) static binaries (`llstack`, `llstack-priv`), `modernc.org/sqlite` (WAL mode), durable job runner, zero `sudo` shell scripts.
- **Frontend**: Vue 3 + Pinia + Vue Router + Vite 8 (`vue-i18n` in English / 简体中文 / 繁體中文), embedded directly into the `llstack` binary.
- **Packaging**: Native RPM (`llstack` + `llstack-selinux`) with GPG-signed DNF repository metadata and atomic rollback upgrades (`llstack-ctl upgrade`).

## Key Capabilities

| Area | Highlights |
|------|------------|
| **LiteHTTPD Engine** | Apache `.htaccess` compatibility (80+ directives), `litehttpd-audit`, `litehttpd-explain`, Ed25519 policy signing, 5D BotChallenge, AI crawler policy, Apache migration (`litehttpd-confconv`) |
| **Multi-PHP (LSAPI)** | REMI PHP 8.0–8.5 (8.5 default, 8.0 marked EOL), `php-litespeed` SAPI managed under per-site `llstack-lsphp@.service` systemd slices |
| **Databases & Cache** | MariaDB (12.3 LTS default), MySQL (8.0 / 8.4 / 9.7 / 26.10), Percona, PostgreSQL (16–19, 18 default), read-only SQL explorer, per-site Valkey / Redis instances |
| **WordPress & Optimizer** | One-click install, plugins/themes, passwordless SSO, Wordfence CVE scanning, staging/clone, 5-service config optimizer (LiteHTTPD, PHP, MariaDB, PostgreSQL, Valkey/Redis) |
| **Encrypted Signed Backups (`APBK2`)** | XChaCha20-Poly1305 AEAD encryption + separated Ed25519 signing keyring, streaming S3 / Cloudflare R2 uploads, non-destructive restore rehearsal (RPO/RTO), verified live restore |
| **Standalone SFTP & File Manager** | Built-in pure-Go SFTP server (`:2222`) that never modifies host `sshd_config.d`, `os.Root`-confined file manager, sandboxed Web Terminal (`xterm.js` + transient systemd units) |
| **Security & Isolation** | Privilege-separated IPC (`llstack` ↔ `llstack-priv`), per-site `www-<site>` UIDs, SELinux Enforcing policy, XFS/ext4 quotas, firewalld rules, RBAC, TOTP 2FA, hash-chained tamper-evident audit log with signed checkpoints |
| **Migration & Operations** | `llstack-ctl migrate-v1` (`inspect` / `dry-run` / `apply`) for LLStack v1, SSL / Let's Encrypt auto-renewal, Cloudflare DNS/CDN, systemd slice Cron & Node.js apps, drift detection |

## Documentation

- Online documentation: **[llstack.com](https://llstack.com)**
- Threat models & security verification: [docs/M5_SECURITY_THREAT_MODELS.md](docs/M5_SECURITY_THREAT_MODELS.md)
- CLI reference (`llstack-ctl`): `doctor`, `audit-verify`, `db-backup`, `db-restore`, `db-check`, `site-create`, `site-list`, `upgrade`, `migrate-v1`, `policy-unlock`

## Related Projects & Attribution

- [LiteHTTPD](https://litehttpd.com) — Lightweight web server with first-class Apache `.htaccess` compatibility (invoked as a separate system service)
- [WebCasa](https://web.casa) — AI-native open-source server control panel
- Upstream attribution & third-party licenses (including MIT-licensed portions derived from [AuraPanel](https://github.com/mkoyazilim/aurapanel)): see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## License

GNU Affero General Public License v3.0 or later (**AGPL-3.0-or-later**) — see [LICENSE](LICENSE).
