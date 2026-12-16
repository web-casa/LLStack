# LLStack v2 Real-OS Acceptance & Security Verification Suite

Deterministic, zero-token real-VM verification suite built on **pytest-testinfra**, **Paramiko (SFTP)**, **Requests (API/SSE)**, and **websocket-client (Web Terminal)** targeting **EL9 / EL10 (SELinux Enforcing)**.

## Supported PVE Test Labs

Both **`bendi-pve`** (local Hangzhou PVE 9) and **`ovh-pve`** (online OVH bare-metal PVE 9) are supported via `tests/infrastructure/pve_lab.sh`:

| Lab | Connection | Network & Acceleration | Safe Concurrency | Protected Assets (Hard-Blocked) |
| :--- | :--- | :--- | :--- | :--- |
| **`bendi-pve`** | `bendi-pve-ssh` | Isolated `vmbr2` (`192.168.2.0/24`); **automatically enables `CT 110 (mihomo-gw)` `proxy-gw`** (`GW/DNS 192.168.2.3`, tag `proxy-gw`) for overseas repos/downloads | Max 2–3 VMs (`VMID 400–899`, Linked Clones from `900–959`) | `100–199`, `300–399`, `900–959` |
| **`ovh-pve`** | `ssh ovh-pve-cf` | Isolated `vmbr1` (`10.20.0.0/24`) + ZFS mirror `zfs-data`; direct overseas network | Max 4–5 VMs | `VM 914`, host firewall, `pveproxy` |

## Quick Usage

### 1. Create local Python test virtualenv (once)

```bash
python3 -m venv tests/.venv
tests/.venv/bin/pip install -r tests/requirements.txt
```

### 2. Run full acceptance against a PVE test VM

```bash
# bendi-pve (EL9 or EL10 VM, auto-enables & verifies CT 110 mihomo-gw proxy-gw)
./tests/infrastructure/pve_lab.sh \
  --pve bendi \
  --action full \
  --vmid 510 \
  --rpm-dir /tmp/llstack-rpms-el9

# ovh-pve (direct overseas network, ZFS-backed)
./tests/infrastructure/pve_lab.sh \
  --pve ovh \
  --action full \
  --vmid 610 \
  --rpm-dir /tmp/llstack-rpms-el10
```

### 3. Run pytest directly against an already-prepared SSH target

```bash
LLSTACK_SSH_HOST=192.168.2.55 \
LLSTACK_SSH_USER=root \
LLSTACK_SSH_CONFIG=~/.ssh/bendi-guest.config \
tests/.venv/bin/pytest -v tests/acceptance/
```

## Suites Included

- `test_01_rpm_lifecycle.py`: EL9/EL10 RPM installation, tampered-RPM GPG rejection, systemd enablement, non-root `llstack` daemon permissions, `llstack-ctl doctor`, `audit-verify`.
- `test_02_selinux_and_priv.py`: `SELinux Enforcing`, `llstack_t` / `llstack_priv_t` domain split, `SO_PEERCRED` socket rejection for non-`llstack` UIDs, runtime branding hygiene.
- `test_03_sites_php_sftp_waf_logs.py`: Live site provisioning (UID/home/logs/vhost/HTTP 200), live WAF toggle writing `mod_security` into `vhconf.conf`, PHP security profile header, real-traffic SSE live logs via `llstack-priv`, standalone pure-Go SFTP (`:2222`) read/write/jail & zero `sshd_config.d` edits, Git injection/encryption guards, English API error strings.
- `test_04_m5_threat_models.py`: Executable assertions derived directly from `docs/M5_SECURITY_THREAT_MODELS.md` (Web Terminal default-off, 30s single-use ticket, CSWSH `Origin` rejection, `CapEff=0`, `NoNewPrivs=1`, `PrivateNetwork=yes`, instant kill-switch; firewalld anti-lockout; L1 backup rehearsal semantics + real encrypted `Restore`; final zero-AVC & `audit-verify` gate).
