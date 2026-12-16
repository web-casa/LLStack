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
```

## Suites & Coverage

- **`tests/acceptance/` (25 tests)**: EL9/EL10 RPM lifecycle, tampered GPG rejection, systemd hardening, SELinux Enforcing + domain separation, `SO_PEERCRED` IPC rejection, live PHP/LiteHTTPD HTTP, WAF live sync, SSE `logs.read_chunk`, standalone pure-Go SFTP jail, Git injection/encryption, M5 Web Terminal CSWSH/sandbox/kill-switch, Firewalld anti-lockout, L1 rehearsal + real restore, fail-closed `ausearch --input-logs` zero-AVC & SHA-256 audit chain.
- **`tests/compatibility/` (4 tests)**:
  - `test_01_wordpress.py`: 1-click official WordPress install (sandboxed `llstack-priv site.tar_extract`), real HTTP install, pretty permalink post write, WP Toolkit scan/security-scan/harden, Per-User Valkey/Redis cache wiring, full encrypted backup/corrupt/restore, clean uninstall.
  - `test_02_woocommerce.py`: Official WooCommerce activation, product & test order creation, two-client private cart/session cache-leak check, full backup/mutate/restore.
  - `test_03_laravel.py`: Official Laravel scaffold via Composer (`www-<site>`), `.env` + MariaDB Unix socket + `public/` `.htaccess` rewrite, `php artisan migrate --force`, live DB write/read JSON API, full backup/truncate/restore, and final zero-AVC + `audit-verify` gate.
- **`tests/chaos/` (1 comprehensive test)**: `SIGKILL llstack-priv` socket-activation recovery, malformed `.htaccess` isolation, `firewalld` restart survival, and noisy-neighbor systemd cgroup PID/CPU stress containment while verifying a healthy sibling site remains `200 OK` with 0 SELinux AVCs.
- **`tests/dr/` (1 end-to-end dual-VM test)**: True L3 Disaster Recovery across independent VMs (EL9 → EL10) via `llstack-ctl dr-restore` with public-only Ed25519 signing verification, tampered-ciphertext fail-closed rejection, cross-site DB mapping, live HTTP 200 verification of restored WordPress content/media, and separate L1 `verify_ms` vs L3 `total_rto_ms` reporting.
