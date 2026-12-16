# LLStack v2 Dual-PVE Real-OS Test Lab

Reusable real-OS verification harness supporting both:
- **`bendi-pve`** (local Hangzhou Proxmox VE 9, isolated `vmbr2`, VMIDs `400–899`, auto-enabling and verifying **`CT 110 (mihomo-gw)` `proxy-gw`** acceleration for overseas repos/downloads), and
- **`ovh-pve`** (online OVH bare-metal Proxmox VE 9, isolated `vmbr1` + ZFS `zfs-data`, direct overseas network, strictly protecting `VM 914`).

## Quick Start

```bash
python3 -m venv tests/.venv
tests/.venv/bin/pip install -r tests/requirements.txt

# 1. Core EL9/EL10 System & M5 Security Acceptance (25 tests)
./tests/infrastructure/pve_lab.sh --pve bendi --action full --suite acceptance --vmid 510 --rpm-dir /path/to/rpms-el9

# 2. Real-App Compatibility Matrix (WordPress + WooCommerce + Laravel)
./tests/infrastructure/pve_lab.sh --pve bendi --action test --suite compatibility --vmid 510

# 3. Real-VM Chaos Fault Injection (SIGKILL llstack-priv, bad config, firewalld restart, cgroup stress)
./tests/infrastructure/pve_lab.sh --pve bendi --action test --suite chaos --vmid 510

# 4. Deterministic Go Failpoint Suite (zero overhead in default production builds)
make test-failpoint

# 5. L3 Independent-VM Cross-OS Disaster Recovery (EL9 VM 510 -> EL10 VM 511)
LLSTACK_SRC_SSH_CONFIG=... LLSTACK_DST_SSH_CONFIG=... LLSTACK_EVIDENCE_DIR=... \
  tests/.venv/bin/pytest -v tests/dr/

# 6. Real-OS Lifecycle Suite (RPM Upgrade/Rollback, v1 Migration, XFS/ext4 Kernel Quota, Pebble ACME HTTPS & Renew)
./tests/infrastructure/pve_lab.sh --pve bendi --action test --suite lifecycle --vmid 510

# 7. Web Vitest Unit & Playwright Dual-Mode E2E (Mode A local binary / Mode B live PVE VM)
make test-web-unit
make test-web-e2e
./tests/infrastructure/pve_lab.sh --pve bendi --action test --suite e2e --vmid 510
```

> **Standalone Test Lab CLI (`webcasa-testlab`)**: When `webcasa-testlab` is installed in `tests/.venv`, `pve_lab.sh` automatically delegates PVE lifecycle, 4-port SSH tunneling (`8080/2222/80/443`), fail-closed evidence collection, and report generation via [`tests/testlab.yaml`](testlab.yaml), while keeping a zero-coupling self-contained fallback when not installed.

## Suites & Coverage

- **`tests/acceptance/` (25 tests)**: EL9/EL10 RPM lifecycle, tampered GPG rejection, systemd hardening, SELinux Enforcing + domain separation, `SO_PEERCRED` IPC rejection, live PHP/LiteHTTPD HTTP, WAF live sync, SSE `logs.read_chunk`, standalone pure-Go SFTP jail, Git injection/encryption, M5 Web Terminal CSWSH/sandbox/kill-switch, Firewalld anti-lockout, L1 rehearsal + real restore, fail-closed `ausearch --input-logs` zero-AVC & SHA-256 audit chain.
- **`tests/lifecycle/` (4 tests)**:
  - `test_01_rpm_upgrade_rollback.py`: `INS-008/009` atomic RPM upgrade, synthetic crash `--recover`, degraded rollback (`-2 -> -1 -> -2`), and `llstack_acme_t` preservation.
  - `test_02_v1_migration.py`: `INS-012` realistic WAL v1 SQLite + PyCryptodome AES-256-GCM fixture (`inspect` -> `dry-run` -> `apply` -> XChaCha20-Poly1305 v2 re-encryption verify -> `db-restore` rollback).
  - `test_03_real_disk_quota.py`: 512 MiB sparse loopback XFS (`uquota` / `xfs_quota`) + ext4 (`usrquota` / `setquota`) mounts verifying real kernel `EDQUOT` enforcement via panel `PUT /limits`.
  - `test_04_pebble_acme_https.py`: Local Let's Encrypt Pebble (`httpPort: 80`, `tlsPort: 443`, `PEBBLE_VA_ALWAYS_VALID=0`) with strict dual-CA separation (`ssl.acme_ca_bundle` vs Pebble issuance root), real HTTP-01 via `/srv/llstack/acme` (`llstack_acme_t`), `:443` SNI TLS check, HTTP→HTTPS 301 exemption, and on-demand `POST /ssl/renew` Serial rotation.
- **`web/tests/` (Vitest 5 + Playwright 1.66)**:
  - `web/tests/unit/`: Vue 3 component & utility unit tests (`vitest` + `@vue/test-utils` + `happy-dom`), enforced in CI.
  - `web/tests/e2e/`: Mode A launches a real compiled `llstack` binary + temp SQLite in CI (`01`–`04`); Mode B (`@live-vm`, `05-live-vm-workflows.spec.js`) drives real PVE VM site provisioning, FileManager, xterm.js Web Terminal, and backup workflows over Chromium.
- **`tests/compatibility/` (4 tests)**:
  - `test_01_wordpress.py`: 1-click official WordPress install (sandboxed `llstack-priv site.tar_extract`), real HTTP install, pretty permalink post write, WP Toolkit scan/security-scan/harden, Per-User Valkey/Redis cache wiring, full encrypted backup/corrupt/restore, clean uninstall.
  - `test_02_woocommerce.py`: Official WooCommerce activation, product & test order creation, two-client private cart/session cache-leak check, full backup/mutate/restore.
  - `test_03_laravel.py`: Official Laravel scaffold via Composer (`www-<site>`), `.env` + MariaDB Unix socket + `public/` `.htaccess` rewrite, `php artisan migrate --force`, live DB write/read JSON API, full backup/truncate/restore, and final zero-AVC + `audit-verify` gate.
- **`tests/chaos/` (1 comprehensive test)**: `SIGKILL llstack-priv` socket-activation recovery, malformed `.htaccess` isolation, `firewalld` restart survival, and noisy-neighbor systemd cgroup PID/CPU stress containment while verifying a healthy sibling site remains `200 OK` with 0 SELinux AVCs.
- **`tests/dr/` (1 end-to-end dual-VM test)**: True L3 Disaster Recovery across independent VMs (EL9 → EL10) via `llstack-ctl dr-restore` with public-only Ed25519 signing verification, tampered-ciphertext fail-closed rejection, cross-site DB mapping, live HTTP 200 verification of restored WordPress content/media, and separate L1 `verify_ms` vs L3 `total_rto_ms` reporting.
