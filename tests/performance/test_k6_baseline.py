"""In-VM k6 Performance Baseline Suite: measures Panel API & LiteHTTPD+LSAPI PHP directly on loopback (zero SSH tunnel distortion)."""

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
    capture_avc_start_ts,
    create_php_site,
    stage_tool_binary,
    wait_http_200,
)


def _find_local_k6() -> Path:
    env_bin = os.environ.get("LLSTACK_K6_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    default_bin = Path("/tmp/llstack-qa-tools/k6")
    if default_bin.is_file():
        return default_bin
    pytest.fail("k6 linux/amd64 binary not found (set LLSTACK_K6_BIN or stage /tmp/llstack-qa-tools/k6)")


def _metric_val(metrics: dict, name: str, stat: str) -> float:
    m = metrics.get(name) or {}
    # k6 summary-export puts values under m['values'][stat] or directly m[stat] depending on version.
    vals = m.get("values") if isinstance(m.get("values"), dict) else m
    if stat not in vals:
        raise AssertionError(f"k6 metric {name!r} missing stat {stat!r}; keys={list(vals.keys())}")
    return float(vals[stat])


def test_in_vm_k6_panel_and_litehttpd_php_baseline(host, admin_api: PanelAPI, ssh_tunnels, ssh_config_path: str, ssh_host_alias: str):
    """Run k6 directly inside the guest VM against 127.0.0.1:8080 (PAT auth) and 127.0.0.1:80 (LiteHTTPD+PHP LSAPI), enforce SLO thresholds, and save structured evidence."""
    avc_ts = capture_avc_start_ts(host)
    k6_local = _find_local_k6()
    script_local = Path(__file__).resolve().parent / "panel_and_site.js"
    assert script_local.is_file(), f"missing k6 script: {script_local}"

    token = secrets.token_hex(4)
    k6_remote = f"/usr/local/bin/llstack-qa-k6-{token}"
    script_remote = f"/tmp/llstack-qa-k6-{token}.js"
    summary_remote = f"/tmp/llstack-qa-k6-summary-{token}.json"
    pat_name = f"qa-k6-{token}"
    pat_id: int | None = None

    domain = f"perf-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]

    try:
        # 1. Seed a realistic PHP workload on the site and warm up LSAPI.
        php_payload = (
            '<?php header("Content-Type: application/json"); '
            f'echo json_encode(["ok" => true, "token" => "{token}", "php" => PHP_VERSION, "ts" => microtime(true)]);'
        )
        w_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"cat > /srv/llstack/sites/{sid}/home/index.php\" <<'EOF_PHP'\n{php_payload}\nEOF_PHP"
        )
        assert w_res.rc == 0, w_res.stderr
        wait_http_200(http_url, domain, "/index.php", '"ok":true', timeout_sec=15)

        # 2. Mint an ephemeral 1-day admin PAT for k6 so Panel API tests real Bearer auth path.
        r_pat = admin_api.request("POST", "/api/v1/auth/pat", json={"name": pat_name, "expires_days": 1})
        assert r_pat.status_code == 201, f"create PAT failed: {r_pat.status_code} {r_pat.text}"
        pat_token = r_pat.json()["token"]
        assert pat_token

        r_pats = admin_api.request("GET", "/api/v1/auth/pat")
        if r_pats.status_code == 200:
            for item in r_pats.json():
                if item.get("name") == pat_name:
                    pat_id = item.get("id")
                    break

        # 3. Stage static k6 binary (0755, bin_t) and script into guest VM.
        stage_tool_binary(host, ssh_config_path, ssh_host_alias, k6_local, k6_remote, "k6")
        scp = subprocess.run(
            ["scp", "-F", ssh_config_path, str(script_local), f"{ssh_host_alias}:{script_remote}"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert scp.returncode == 0, f"scp {script_local} -> {script_remote} failed: {scp.stderr}"

        # 4. Run k6 INSIDE the guest VM (zero SSH tunnel distortion!) with summary export.
        # Keep token out of shell ps args by passing via a 0600 env file sourced in a subshell.
        env_remote = f"/tmp/llstack-qa-k6-env-{token}"
        host.run(
            f"umask 077 && printf 'export PAT_TOKEN=%q\\nexport SITE_HOST=%q\\nexport DURATION=20s\\nexport PANEL_VUS=10\\nexport SITE_VUS=20\\n' "
            f"'{pat_token}' '{domain}' > '{env_remote}'"
        )
        k6_res = host.run(
            f"bash -c \"set -a; source '{env_remote}'; set +a; rm -f '{env_remote}'; "
            f"'{k6_remote}' run --no-color --summary-export='{summary_remote}' '{script_remote}'\""
        )
        assert k6_res.rc == 0, f"k6 run failed (rc={k6_res.rc}):\n{k6_res.stdout[-3000:]}\n{k6_res.stderr[-1500:]}"

        summary_raw = host.file(summary_remote).content_string
        summary = json.loads(summary_raw)
        metrics = summary.get("metrics") or {}

        # Save structured summary + stdout into evidence dir with 0600 perms.
        ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
        if ev_dir:
            ev_path = Path(ev_dir)
            ev_path.mkdir(parents=True, exist_ok=True)
            out_json = ev_path / "k6-summary.json"
            out_txt = ev_path / "k6-stdout.txt"
            out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            out_txt.write_text(k6_res.stdout, encoding="utf-8")
            os.chmod(out_json, 0o600)
            os.chmod(out_txt, 0o600)

        # 5. Strictly assert measured SLOs on both scenarios.
        panel_fail = _metric_val(metrics, "http_req_failed{scenario:panel_api}", "value")
        panel_p95 = _metric_val(metrics, "http_req_duration{scenario:panel_api}", "p(95)")
        site_fail = _metric_val(metrics, "http_req_failed{scenario:litehttpd_php}", "value")
        site_p95 = _metric_val(metrics, "http_req_duration{scenario:litehttpd_php}", "p(95)")

        assert panel_fail == 0.0, f"panel_api had failed requests: {panel_fail}"
        assert panel_p95 < 250.0, f"panel_api p95 exceeded 250ms SLO: {panel_p95:.2f}ms"
        assert site_fail == 0.0, f"litehttpd_php had failed requests: {site_fail}"
        assert site_p95 < 200.0, f"litehttpd_php p95 exceeded 200ms SLO: {site_p95:.2f}ms"

        assert_zero_selinux_avcs(host, avc_ts, label="perf-k6")
    finally:
        if pat_id is not None:
            admin_api.request("DELETE", f"/api/v1/auth/pat/{pat_id}")
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        host.run(f"rm -f '{k6_remote}' '{script_remote}' '{summary_remote}' /tmp/llstack-qa-k6-env-{token}")
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists
