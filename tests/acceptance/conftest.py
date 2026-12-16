"""Shared pytest-testinfra fixtures for LLStack v2 real-OS EL9/EL10 acceptance."""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import requests
import testinfra


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class PanelAPI:
    """Thin authenticated HTTP client targeting the live panel over a local SSH tunnel."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.sess = requests.Session()
        self.csrf: str = ""
        self.username: str = ""
        self.password: str = ""

    def _headers(self, method: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if method.upper() not in ("GET", "HEAD") and self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        if extra:
            hdrs.update(extra)
        return hdrs

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        extra = kwargs.pop("headers", None)
        kwargs.setdefault("timeout", 30)
        return self.sess.request(
            method,
            f"{self.base_url}{path}",
            headers=self._headers(method, extra),
            **kwargs,
        )

    def login(self, username: str, password: str) -> requests.Response:
        r = self.sess.post(
            f"{self.base_url}/api/v1/auth/login",
            json={"username": username, "password": password},
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            self.csrf = data.get("csrf_token") or data.get("csrf") or ""
            self.username = username
            self.password = password
        return r


@pytest.fixture(scope="session")
def ssh_config_path() -> str:
    cfg = os.environ.get("LLSTACK_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_SSH_CONFIG not set — skipping live VM acceptance suite")
    return cfg


@pytest.fixture(scope="session")
def ssh_host_alias() -> str:
    return os.environ.get("LLSTACK_SSH_HOST", "llstack-qa-guest").strip()


@pytest.fixture(scope="session")
def host(ssh_host_alias: str, ssh_config_path: str):
    """Testinfra SSH host backend using the isolated guest SSH config."""
    return testinfra.get_host(f"ssh://{ssh_host_alias}", ssh_config=ssh_config_path)


@pytest.fixture(scope="session")
def run_start_avc_ts(host) -> str:
    """Capture guest timestamp before tests run so final AVC sweep covers the entire session."""
    res = host.run("LC_TIME=en_US.UTF-8 date '+%m/%d/%Y %H:%M:%S'")
    assert res.rc == 0, f"failed to read guest date: {res.stderr}"
    return res.stdout.strip()


@pytest.fixture(scope="session")
def ssh_tunnels(ssh_host_alias: str, ssh_config_path: str):
    """Open local SSH port forwards for Panel (:8080), SFTP (:2222), and LiteHTTPD (:80)."""
    panel_port = _pick_free_port()
    sftp_port = _pick_free_port()
    http_port = _pick_free_port()

    cmd = [
        "ssh",
        "-N",
        "-F",
        ssh_config_path,
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ExitOnForwardFailure=yes",
        "-L",
        f"127.0.0.1:{panel_port}:127.0.0.1:8080",
        "-L",
        f"127.0.0.1:{sftp_port}:127.0.0.1:2222",
        "-L",
        f"127.0.0.1:{http_port}:127.0.0.1:80",
        ssh_host_alias,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 20
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            pytest.fail(f"SSH tunnel exited prematurely ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", panel_port), timeout=1):
                ready = True
                break
        except OSError:
            time.sleep(0.3)
    if not ready:
        proc.terminate()
        pytest.fail("Timed out waiting for SSH port forward to guest :8080")

    try:
        yield {
            "panel_port": panel_port,
            "sftp_port": sftp_port,
            "http_port": http_port,
            "panel_url": f"http://127.0.0.1:{panel_port}",
            "http_url": f"http://127.0.0.1:{http_port}",
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture(scope="session")
def admin_api(host, ssh_tunnels) -> PanelAPI:
    """Authenticate as admin (bootstrapping from .initial-admin-credentials or env override)."""
    api = PanelAPI(ssh_tunnels["panel_url"])
    env_user = os.environ.get("LLSTACK_ADMIN_USER", "admin")
    env_pass = os.environ.get("LLSTACK_ADMIN_PASS", "")

    if env_pass:
        r = api.login(env_user, env_pass)
        assert r.status_code == 200, f"env admin login failed: {r.status_code} {r.text}"
        return api

    # Try reading bootstrap credentials on fresh install.
    cred = host.run("cat /var/lib/llstack/.initial-admin-credentials 2>/dev/null || true")
    init_user, init_pass = "admin", ""
    for line in cred.stdout.splitlines():
        if line.startswith("username=") or line.startswith("Username:"):
            init_user = line.split("=", 1)[-1].split(":", 1)[-1].strip()
        elif line.startswith("password=") or line.startswith("Password:"):
            init_pass = line.split("=", 1)[-1].split(":", 1)[-1].strip()

    if init_pass:
        r = api.login(init_user, init_pass)
        if r.status_code == 200:
            data = r.json()
            if data.get("must_change_password") or (data.get("user") or {}).get("must_change_password"):
                new_pass = "LLStackQA!" + secrets.token_hex(8)
                rc = api.request(
                    "POST",
                    "/api/v1/auth/change-password",
                    json={"old_password": init_pass, "new_password": new_pass},
                )
                assert rc.status_code == 200, f"bootstrap password change failed: {rc.status_code} {rc.text}"
                api.password = new_pass
                # Re-login to refresh session cookie & CSRF after password rotation.
                r2 = api.login(init_user, new_pass)
                assert r2.status_code == 200, f"post-rotation login failed: {r2.status_code} {r2.text}"
            return api

    # Fallback: reset admin password via SQLite+llstack helper only if explicitly allowed on ephemeral QA VM.
    pytest.fail(
        "Unable to log in as admin: provide LLSTACK_ADMIN_PASS or run on a fresh VM with /var/lib/llstack/.initial-admin-credentials"
    )


@pytest.fixture(scope="session")
def qa_site(admin_api: PanelAPI, host):
    """Create a dedicated ephemeral test site and cleanly tear it down at session end."""
    suffix = secrets.token_hex(3)
    domain = f"qa-{suffix}.llstack.test"
    r = admin_api.request(
        "POST",
        "/api/v1/sites",
        json={"domain": domain, "php_version": "8.5"},
    )
    assert r.status_code in (200, 201), f"site create failed: {r.status_code} {r.text}"
    payload = r.json()
    site_id = payload.get("id") or (payload.get("site") or {}).get("id")
    assert site_id, f"missing site id in response: {payload}"

    # Ensure index.html exists for deterministic HTTP 200 & live log probes.
    probe_token = f"llstack-qa-ok-{suffix}"
    host.run(
        f"su -s /bin/sh www-{site_id} -c 'printf \"{probe_token}\\n\" > /srv/llstack/sites/{site_id}/home/index.html'"
    )

    info = {"id": site_id, "domain": domain, "probe_token": probe_token}
    try:
        yield info
    finally:
        # Disable M5 features if enabled and delete ephemeral test site cleanly.
        admin_api.request("PUT", "/api/v1/features/m5", json={"web_terminal": False, "litehttpd_advanced": False})
        admin_api.request("DELETE", f"/api/v1/sites/{site_id}")


@pytest.fixture(scope="session", autouse=True)
def collect_session_evidence(host, run_start_avc_ts: str):
    """Collect sanitized diagnostics into LLSTACK_EVIDENCE_DIR after the session."""
    yield
    ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
    if not ev_dir:
        return
    out = Path(ev_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, cmd in (
        ("doctor.txt", "sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml 2>&1 || true"),
        ("audit-verify.txt", "sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml 2>&1 || true"),
        ("avc.txt", f"LC_TIME=en_US.UTF-8 ausearch --input-logs -m avc -ts {run_start_avc_ts} 2>&1 || true"),
        ("os-release.txt", "cat /etc/os-release; uname -a; getenforce; rpm -qa 'llstack*'"),
    ):
        res = host.run(cmd)
        (out / name).write_text(res.stdout + res.stderr, encoding="utf-8")
