"""INS-008 / INS-009: Real-OS atomic RPM upgrade, degraded health automatic rollback, and crash-state --recover."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    assert_zero_selinux_avcs,
    create_php_site,
    wait_http_200,
)


def _detect_el_major(host) -> str:
    rel = host.check_output("rpm -E '%{rhel}'").strip()
    assert rel in ("9", "10"), f"expected EL9 or EL10, got {rel!r}"
    return rel


def _resolve_rpm_dirs(el_major: str) -> tuple[Path, Path]:
    r1 = Path(os.environ.get("LLSTACK_UPGRADE_RPM_R1_DIR", f"/tmp/llstack-qa-rpms-el{el_major}-r1"))
    r2 = Path(os.environ.get("LLSTACK_UPGRADE_RPM_R2_DIR", f"/tmp/llstack-qa-rpms-el{el_major}-r2"))
    if not r1.is_dir() or not list(r1.glob("llstack-*.rpm")):
        pytest.skip(f"Missing release-1 RPM dir {r1} (set LLSTACK_UPGRADE_RPM_R1_DIR)")
    if not r2.is_dir() or not list(r2.glob("llstack-*.rpm")):
        pytest.skip(f"Missing release-2 RPM dir {r2} (set LLSTACK_UPGRADE_RPM_R2_DIR)")
    return r1, r2


def _scp_dir(ssh_config: str, ssh_alias: str, local_dir: Path, remote_dir: str, host) -> None:
    host.run(f"rm -rf {remote_dir} && mkdir -p {remote_dir} && chown root:root {remote_dir} && chmod 0700 {remote_dir}")
    rpms = sorted(local_dir.glob("*.rpm"))
    subprocess.run(
        ["scp", "-F", ssh_config, *[str(p) for p in rpms], f"{ssh_alias}:{remote_dir}/"],
        check=True,
        capture_output=True,
    )
    host.run(f"chown -R root:root {remote_dir} && chmod 0644 {remote_dir}/*.rpm")


def test_rpm_atomic_upgrade_degraded_rollback_and_crash_recover(
    host,
    admin_api: PanelAPI,
    ssh_tunnels,
    ssh_config_path: str,
    ssh_host_alias: str,
    run_start_avc_ts: str,
):
    """Verify INS-008 & INS-009 on live EL9/EL10 SELinux Enforcing host:
    1. Create canary PHP site serving unique marker.
    2. Drill degraded post-upgrade health gate (`--simulate-degraded`) -> automatic rollback to -1 + canary 200 OK.
    3. Synthesize crash-interrupted `installing` state.json (strict 0600 root contract) -> `upgrade --recover` -> rolled_back.
    4. Execute real atomic upgrade `-1 -> -2` -> verify `rpm -q llstack`, services active, canary 200 OK, valid audit chain.
    5. Cleanly restore `-1` baseline & delete canary site, verify 0 SELinux AVCs.
    """
    el_major = _detect_el_major(host)
    local_r1, local_r2 = _resolve_rpm_dirs(el_major)

    state_dir = "/var/lib/llstack-priv/upgrades"
    prev_dir = f"{state_dir}/prev-rpms"
    target_dir = f"{state_dir}/qa-target-r2"

    token = secrets.token_hex(4)
    domain = f"upg-{token}.llstack.test"
    marker = f"CANARY-UPGRADE-OK-{token}"
    site_id = create_php_site(admin_api, domain, php_version="8.5")

    try:
        host.run(
            f"su -s /bin/sh www-{site_id} -c \"printf '<?php echo \\\"{marker}\\\"; ?>' "
            f"> /srv/llstack/sites/{site_id}/home/index.php\""
        )
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", marker, timeout_sec=15)

        # Stage root-only 0700 prev (-1) and target (-2) RPM directories (never under /tmp).
        _scp_dir(ssh_config_path, ssh_host_alias, local_r1, prev_dir, host)
        _scp_dir(ssh_config_path, ssh_host_alias, local_r2, target_dir, host)

        # Ensure baseline starts cleanly at release -1.
        cur_rel = host.check_output("rpm -q --qf '%{RELEASE}' llstack").strip()
        if not cur_rel.startswith("1."):
            host.run(f"rpm -Uvh --replacepkgs --oldpackage {prev_dir}/llstack-*.rpm")
            host.run("systemctl restart llstack-priv.service llstack.service")
            time.sleep(1.5)
        assert host.check_output("rpm -q --qf '%{RELEASE}' llstack").strip().startswith("1.")

        # --- 1. INS-009: Degraded post-upgrade health gate MUST auto-rollback to -1 ---
        res_deg = host.run(
            f"/usr/bin/llstack-priv upgrade --config /etc/llstack/llstack.yaml "
            f"--rpm-dir {target_dir} --prev-rpm-dir {prev_dir} --state-dir {state_dir} "
            f"--allow-unsigned --simulate-degraded"
        )
        assert res_deg.rc != 0, f"expected non-zero rc on degraded upgrade rollback:\n{res_deg.stdout}\n{res_deg.stderr}"
        st_deg = json.loads(host.check_output(f"cat {state_dir}/state.json"))
        assert st_deg["phase"] == "rolled_back", f"expected phase=rolled_back, got {st_deg}"
        assert host.check_output("rpm -q --qf '%{RELEASE}' llstack").strip().startswith("1.")
        assert host.service("llstack").is_running and host.service("llstack-priv").is_running
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", marker, timeout_sec=15)

        # --- 2. Crash-interrupted `installing` state recovery via `upgrade --recover` ---
        pre_snap = f"{state_dir}/qa-crash-pre-{token}.db"
        snap_res = host.run(
            f"sudo -u llstack llstack-ctl db-backup -config /etc/llstack/llstack.yaml -out /var/lib/llstack/tmp/crash-{token}.db "
            f"&& cp /var/lib/llstack/tmp/crash-{token}.db {pre_snap} "
            f"&& rm -f /var/lib/llstack/tmp/crash-{token}.db "
            f"&& chown root:root {pre_snap} && chmod 0600 {pre_snap}"
        )
        assert snap_res.rc == 0, f"failed to create crash pre-db snapshot: {snap_res.stdout}\n{snap_res.stderr}"

        prev_rpms = sorted(
            ln.strip()
            for ln in host.check_output(f"ls -1 {prev_dir}/*.rpm").splitlines()
            if ln.strip()
        )
        target_rpms = sorted(
            ln.strip()
            for ln in host.check_output(f"ls -1 {target_dir}/*.rpm").splitlines()
            if ln.strip()
        )
        crash_state = {
            "phase": "installing",
            "installed_rpms": True,
            "allow_unsigned": True,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target_rpms": target_rpms,
            "prev_rpm_dir": prev_dir,
            "prev_rpms": prev_rpms,
            "pre_db_snapshot": pre_snap,
            "db_path": "/var/lib/llstack/llstack.db",
            "health_url": "http://127.0.0.1:8080/api/v1/settings/public",
        }
        state_json = json.dumps(crash_state, indent=2)
        wr = host.run(
            f"umask 077 && cat > {state_dir}/state.json <<'EOF_STATE'\n{state_json}\nEOF_STATE\n"
            f"chown root:root {state_dir}/state.json && chmod 0600 {state_dir}/state.json"
        )
        assert wr.rc == 0, wr.stderr

        rec_res = host.run(
            f"/usr/bin/llstack-priv upgrade --config /etc/llstack/llstack.yaml "
            f"--prev-rpm-dir {prev_dir} --state-dir {state_dir} --recover"
        )
        assert rec_res.rc == 0, f"upgrade --recover failed (rc={rec_res.rc}):\n{rec_res.stdout}\n{rec_res.stderr}"
        st_rec = json.loads(host.check_output(f"cat {state_dir}/state.json"))
        assert st_rec["phase"] == "rolled_back", f"expected phase=rolled_back after --recover, got {st_rec}"
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", marker, timeout_sec=15)

        # --- 3. INS-008: Real atomic upgrade -1 -> -2 ---
        upg_res = host.run(
            f"/usr/bin/llstack-priv upgrade --config /etc/llstack/llstack.yaml "
            f"--rpm-dir {target_dir} --prev-rpm-dir {prev_dir} --state-dir {state_dir} --allow-unsigned"
        )
        assert upg_res.rc == 0, f"atomic upgrade -1 -> -2 failed (rc={upg_res.rc}):\n{upg_res.stdout}\n{upg_res.stderr}"
        st_ok = json.loads(host.check_output(f"cat {state_dir}/state.json"))
        assert st_ok["phase"] == "succeeded", f"expected phase=succeeded, got {st_ok}"
        assert host.check_output("rpm -q --qf '%{RELEASE}' llstack").strip().startswith("2.")
        assert host.check_output("rpm -q --qf '%{RELEASE}' llstack-selinux").strip().startswith("2.")
        for svc in ("llstack-priv.socket", "llstack-priv.service", "llstack.service", "lshttpd.service"):
            assert host.service(svc).is_running, f"service {svc} not running after atomic upgrade"
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", marker, timeout_sec=15)

        # Verify SELinux label on /srv/llstack/acme persisted across upgrade (Pi P1-8)
        ctx_out = host.check_output("ls -Zd /srv/llstack/acme")
        assert "llstack_acme_t" in ctx_out, f"expected llstack_acme_t on /srv/llstack/acme after upgrade, got {ctx_out}"

        av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
        assert av.rc == 0, f"audit-verify failed after upgrade:\n{av.stdout}\n{av.stderr}"
        assert_zero_selinux_avcs(host, run_start_avc_ts, label="lifecycle-upgrade")
    finally:
        # Delete canary site cleanly, restore baseline release -1 RPMs, and clean temporary upgrade dirs.
        admin_api.request("DELETE", f"/api/v1/sites/{site_id}", timeout=90)
        host.run(f"rpm -Uvh --replacepkgs --oldpackage {prev_dir}/llstack-*.rpm >/dev/null 2>&1 || true")
        host.run("systemctl daemon-reload && systemctl restart llstack-priv.service llstack.service || true")
        host.run(f"rm -rf {target_dir} {state_dir}/qa-crash-pre-*.db {state_dir}/pre-upgrade-*.db {state_dir}/state.json")
        time.sleep(1.5)
        assert not host.user(f"www-{site_id}").exists
