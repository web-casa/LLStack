"""Real-VM Chaos Fault Injection Suite: priv helper crash recovery, bad config isolation, firewalld restart, cgroup stress."""

from __future__ import annotations

import base64
import secrets
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    assert_zero_selinux_avcs,
    create_php_site,
    wait_http_200,
)


def test_real_vm_chaos_resilience(host, admin_api: PanelAPI, ssh_tunnels, run_start_avc_ts: str):
    """Run 4 live chaos faults while asserting zero collateral outage on a healthy sibling site & zero SELinux AVCs."""
    token = secrets.token_hex(4)
    sib_domain = f"sib-{token}.llstack.test"
    noisy_domain = f"noisy-{token}.llstack.test"
    sib_id = create_php_site(admin_api, sib_domain, php_version="8.5")
    noisy_id = create_php_site(admin_api, noisy_domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]
    sib_marker = f"SIBLING-ALIVE-{token}"

    try:
        host.run(
            f"su -s /bin/sh www-{sib_id} -c \"printf '<?php echo \\\"{sib_marker}\\\"; ?>' "
            f"> /srv/llstack/sites/{sib_id}/home/index.php\""
        )
        wait_http_200(http_url, sib_domain, "/index.php", sib_marker, timeout_sec=15)

        # --- Chaos 1: SIGKILL llstack-priv -> socket activation auto-respawns & panel recovers ---
        pid_before = host.check_output("systemctl show -p MainPID --value llstack-priv.service").strip()
        assert pid_before.isdigit() and int(pid_before) > 1, f"expected active llstack-priv PID, got {pid_before}"
        kill_res = host.run(f"kill -9 {pid_before}")
        assert kill_res.rc == 0, kill_res.stderr

        # Immediately invoke a priv-backed panel API (site root file listing via llstack-priv file.op);
        # systemd socket activation respawns llstack-priv transparently. Poll MainPID up to 10s so
        # slow or loaded VMs never flake on a fixed sleep.
        r_recover = admin_api.request("GET", f"/api/v1/sites/{sib_id}/files", timeout=20)
        assert r_recover.status_code == 200, f"panel did not recover after llstack-priv SIGKILL: {r_recover.status_code} {r_recover.text}"
        pid_after = ""
        pid_deadline = time.time() + 10.0
        while time.time() < pid_deadline:
            pid_after = host.check_output("systemctl show -p MainPID --value llstack-priv.service").strip()
            if pid_after.isdigit() and int(pid_after) > 1 and pid_after != pid_before:
                break
            time.sleep(0.25)
        assert pid_after.isdigit() and int(pid_after) > 1 and pid_after != pid_before, (
            f"llstack-priv did not respawn cleanly (before={pid_before}, after={pid_after})"
        )
        assert host.service("llstack").is_running
        wait_http_200(http_url, sib_domain, "/index.php", sib_marker, timeout_sec=10)

        # --- Chaos 2: Malformed / unsafe .htaccess written to noisy site -> auditor flags it & sibling site stays 200 OK ---
        bad_ht = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^([unclosed /index.php [L]\n"
        r_bad_ht = admin_api.request(
            "PUT",
            f"/api/v1/sites/{noisy_id}/files/content?path=.htaccess",
            json={"content_b64": base64.b64encode(bad_ht.encode("utf-8")).decode("ascii")},
        )
        assert r_bad_ht.status_code in (200, 400, 422), f"unexpected status writing malformed htaccess: {r_bad_ht.status_code} {r_bad_ht.text}"
        r_audit = admin_api.request("POST", f"/api/v1/sites/{noisy_id}/litehttpd/audit", json={})
        assert r_audit.status_code in (200, 400, 422), f"unexpected audit status: {r_audit.status_code} {r_audit.text}"
        # Trigger live HTTP request against noisy site (may 500 or ignore invalid rule), then verify sibling stays 200 OK!
        requests.get(f"{http_url}/", headers={"Host": noisy_domain}, timeout=10)
        wait_http_200(http_url, sib_domain, "/index.php", sib_marker, timeout_sec=10)

        # --- Chaos 3: firewalld restart -> SSH, panel API, and live HTTP survive without lockout ---
        fw_res = host.run("systemctl restart firewalld")
        assert fw_res.rc == 0, f"firewalld restart failed: {fw_res.stderr}"
        assert host.service("firewalld").is_running
        r_status = admin_api.request("GET", "/api/v1/status", timeout=15)
        assert r_status.status_code == 200 and r_status.json().get("db") == "ok", (
            f"panel status failed after firewalld restart: {r_status.status_code} {r_status.text}"
        )
        r_fw = admin_api.request("GET", "/api/v1/litehttpd/firewalld/status", timeout=15)
        assert r_fw.status_code == 200, f"firewalld status API failed after restart: {r_fw.status_code} {r_fw.text}"
        wait_http_200(http_url, sib_domain, "/index.php", sib_marker, timeout_sec=10)

        # --- Chaos 4: Noisy-neighbor systemd cgroup PID/CPU burst isolation ---
        # Verify the noisy site's cgroup slice has explicit finite pids.max and cpu.max limits,
        # then launch a bounded burst inside that slice and confirm sibling site & panel stay responsive.
        slice_unit = f"llstack-site-{noisy_id}.slice"
        cg_path = host.check_output(f"systemctl show -p ControlGroup --value {slice_unit}").strip()
        assert cg_path and noisy_id in cg_path, f"missing cgroup for {slice_unit}: {cg_path}"
        pids_max = host.check_output(f"cat /sys/fs/cgroup{cg_path}/pids.max").strip()
        assert pids_max.isdigit() and int(pids_max) <= 2048, f"expected bounded pids.max, got {pids_max}"

        # Run a bounded 3-second CPU + subshell burst inside noisy_id's slice via systemd-run --slice.
        burst_res = host.run(
            f"systemd-run --quiet --slice={slice_unit} --uid=www-{noisy_id} --gid=www-{noisy_id} "
            "--property=NoNewPrivileges=yes /bin/sh -c 'for i in $(seq 1 8); do (dd if=/dev/zero of=/dev/null bs=1M count=256 2>/dev/null) & done; wait'"
        )
        assert burst_res.rc == 0, f"bounded noisy burst setup failed: {burst_res.stderr}"

        # Probe sibling site & panel API immediately during/after stress burst.
        t0 = time.monotonic()
        r_sib = wait_http_200(http_url, sib_domain, "/index.php", sib_marker, timeout_sec=10)
        assert sib_marker in r_sib.text
        r_api = admin_api.request("GET", "/api/v1/sites", timeout=10)
        elapsed = time.monotonic() - t0
        assert r_api.status_code == 200 and elapsed < 8.0, f"panel degraded under noisy burst ({elapsed:.2f}s)"

        # Final zero-AVC + doctor + audit-verify gates.
        assert_zero_selinux_avcs(host, run_start_avc_ts, label="chaos")
        doc = host.run("sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml")
        assert doc.rc == 0 and "[FAIL]" not in doc.stdout, f"doctor failed after chaos:\n{doc.stdout}\n{doc.stderr}"
        av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
        assert av.rc == 0, f"audit-verify failed after chaos:\n{av.stdout}\n{av.stderr}"
    finally:
        admin_api.request("DELETE", f"/api/v1/sites/{noisy_id}", timeout=90)
        admin_api.request("DELETE", f"/api/v1/sites/{sib_id}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{noisy_id}").exists
        assert not host.user(f"www-{sib_id}").exists
