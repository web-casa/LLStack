"""Real-app compatibility payload #6: Node.js App (systemd sandbox, 29000-29999 llstack_node_port_t, multi-tenant port uniqueness, LiteHTTPD reverse proxy, restart, delete)."""

from __future__ import annotations

import json
import secrets
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    assert_zero_selinux_avcs,
    capture_avc_start_ts,
    create_php_site,
    wait_http_200,
)


def _ensure_nodejs_runtime(host) -> str:
    check = host.run("command -v node >/dev/null 2>&1 || dnf -y install nodejs")
    assert check.rc == 0, f"failed to install nodejs runtime:\n{check.stdout[-1500:]}\n{check.stderr[-1500:]}"
    ver = host.check_output("node -v").strip()
    assert ver.startswith("v"), f"unexpected node -v output: {ver!r}"
    return ver


def test_nodejs_isolated_service_reverse_proxy_and_port_guards(host, admin_api: PanelAPI, ssh_tunnels):
    """Deploy real Node.js app with delayed startup -> verify SELinux llstack_node_port_t, systemd hardening, LiteHTTPD :80 proxy, port uniqueness, restart, and delete."""
    avc_ts = capture_avc_start_ts(host)
    node_ver = _ensure_nodejs_runtime(host)

    # 0. Verify RPM %post registered dedicated SELinux port label llstack_node_port_t on 29000-29999.
    sem_res = host.run("semanage port -l | grep llstack_node_port_t")
    assert sem_res.rc == 0 and "29000-29999" in sem_res.stdout, (
        f"missing SELinux llstack_node_port_t 29000-29999 mapping:\n{sem_res.stdout}\n{sem_res.stderr}"
    )

    token = secrets.token_hex(4)
    domain_a = f"node-a-{token}.llstack.test"
    domain_b = f"node-b-{token}.llstack.test"
    sid_a = create_php_site(admin_api, domain_a, php_version="8.5")
    sid_b = create_php_site(admin_api, domain_b, php_version="8.5")
    http_url = ssh_tunnels["http_url"]
    home_a = f"/srv/llstack/sites/{sid_a}/home"
    home_b = f"/srv/llstack/sites/{sid_b}/home"
    app_port = 29010
    app_id = ""

    server_js = """const http = require('http');
const port = parseInt(process.env.PORT || '29010', 10);
const host = process.env.HOST || '127.0.0.1';
const token = process.env.QA_TOKEN || 'missing';

// Deliberately delay bind by 1.8s to verify WaitPortReady handles real startup latency.
setTimeout(() => {
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url && req.url.startsWith('/health')) {
      res.end(JSON.stringify({
        ok: true,
        pid: process.pid,
        uid: process.getuid(),
        token,
        node: process.version,
        path: req.url,
      }));
      return;
    }
    res.end(JSON.stringify({ ok: true, url: req.url, host: req.headers.host || '' }));
  });
  srv.listen(port, host, () => {
    console.log(`listening on ${host}:${port}`);
  });
}, 1800);
"""

    try:
        # 1. Write Node.js server scripts strictly as www-<sid>.
        for sid, home in ((sid_a, home_a), (sid_b, home_b)):
            w_res = host.run(
                f"su -s /bin/sh www-{sid} -c \"mkdir -p {home}/app && cat > {home}/app/server.js\" <<'EOF_JS'\n{server_js}EOF_JS"
            )
            assert w_res.rc == 0, f"write server.js failed for {sid}: {w_res.stderr}"

        # 2. Verify out-of-range ports (panel 8080, below 29000, above 29999) are rejected with 400.
        for bad_port in (8080, 28999, 30000):
            r_bad = admin_api.request(
                "POST",
                f"/api/v1/sites/{sid_a}/nodejs",
                json={
                    "app_name": f"bad{bad_port}",
                    "app_path": "/",
                    "startup_script": "node app/server.js",
                    "port": bad_port,
                    "node_version": node_ver.lstrip("v").split(".")[0],
                    "env_vars": "{}",
                },
            )
            assert r_bad.status_code == 400, f"expected 400 for out-of-range port {bad_port}, got {r_bad.status_code} {r_bad.text}"

        # 3. Deploy Node.js app on Site A (port 29010, app_path="/") -> panel waits for bind + reconciles LiteHTTPD vhost.
        r_create = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid_a}/nodejs",
            json={
                "app_name": "qa-node-a",
                "app_path": "/",
                "startup_script": "node app/server.js",
                "port": app_port,
                "node_version": node_ver.lstrip("v").split(".")[0],
                "env_vars": json.dumps({"QA_TOKEN": token}),
            },
            timeout=60,
        )
        assert r_create.status_code == 200, f"create Node.js app failed: {r_create.status_code} {r_create.text}"
        app_data = r_create.json()
        app_id = app_data["id"]
        assert app_data.get("status") == "active", f"expected active status, got {app_data}"

        # 4. Verify cross-tenant duplicate port on Site B is rejected with 409 Conflict!
        r_dup = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid_b}/nodejs",
            json={
                "app_name": "qa-node-b",
                "app_path": "/",
                "startup_script": "node app/server.js",
                "port": app_port,
                "node_version": node_ver.lstrip("v").split(".")[0],
                "env_vars": "{}",
            },
        )
        assert r_dup.status_code == 409, f"expected 409 Conflict for cross-tenant port reuse, got {r_dup.status_code} {r_dup.text}"

        # 5. Verify systemd unit hardening & UID isolation on real OS.
        unit_name = f"llstack-node-{sid_a}-{app_id}.service"
        assert host.service(unit_name).is_running, f"{unit_name} is not running"
        unit_text = host.file(f"/etc/systemd/system/{unit_name}").content_string
        assert "IPAddressDeny=any" in unit_text, f"missing IPAddressDeny=any in {unit_name}"
        assert "127.0.0.1/32" in unit_text, f"missing loopback IPAddressAllow in {unit_name}"
        assert "CapabilityBoundingSet=" in unit_text, f"missing empty CapabilityBoundingSet in {unit_name}"
        assert f"User=www-{sid_a}" in unit_text, f"missing non-root User=www-{sid_a} in {unit_name}"

        expected_uid = host.user(f"www-{sid_a}").uid
        assert expected_uid != 0

        # 6. Live HTTP reverse proxy check through LiteHTTPD `:80`!
        r_health = wait_http_200(http_url, domain_a, "/health", token, timeout_sec=20)
        h1 = r_health.json()
        assert h1.get("ok") is True and h1.get("token") == token, f"unexpected /health payload: {h1}"
        assert int(h1.get("uid", -1)) == expected_uid, f"Node.js UID mismatch: got {h1.get('uid')}, want {expected_uid}"
        pid_1 = int(h1["pid"])

        # 7. Restart via Panel API -> verify PID rotates & reverse proxy stays healthy.
        r_restart = admin_api.request("POST", f"/api/v1/sites/{sid_a}/nodejs/{app_id}/restart", timeout=60)
        assert r_restart.status_code == 200, f"Node.js restart failed: {r_restart.status_code} {r_restart.text}"
        r_health2 = wait_http_200(http_url, domain_a, "/health", token, timeout_sec=20)
        h2 = r_health2.json()
        assert int(h2["pid"]) != pid_1, f"expected PID rotation on restart (still {pid_1})"
        assert h2.get("token") == token

        # 8. Delete Node.js app via Panel API -> verify unit removed, port closed, and LiteHTTPD vhost cleanly reconciled!
        r_del = admin_api.request("DELETE", f"/api/v1/sites/{sid_a}/nodejs/{app_id}", timeout=60)
        assert r_del.status_code == 200, f"Node.js delete failed: {r_del.status_code} {r_del.text}"
        app_id = ""

        assert not host.file(f"/etc/systemd/system/{unit_name}").exists, f"{unit_name} still exists after delete"
        ss_out = host.run(f"ss -lnt | grep ':{app_port} ' || true").stdout.strip()
        assert not ss_out, f"port {app_port} still listening after delete: {ss_out}"

        # LiteHTTPD vhost should no longer return 502 Bad Gateway for the site.
        r_after = requests.get(f"{http_url}/", headers={"Host": domain_a}, timeout=10)
        assert r_after.status_code != 502, f"dangling LiteHTTPD reverse proxy returned 502 after delete: {r_after.text[:200]}"

        assert_zero_selinux_avcs(host, avc_ts, label="compat-nodejs")
    finally:
        if app_id:
            admin_api.request("DELETE", f"/api/v1/sites/{sid_a}/nodejs/{app_id}", timeout=60)
        admin_api.request("DELETE", f"/api/v1/sites/{sid_b}", timeout=90)
        admin_api.request("DELETE", f"/api/v1/sites/{sid_a}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{sid_a}").exists
        assert not host.user(f"www-{sid_b}").exists
