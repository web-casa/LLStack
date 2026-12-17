"""Shared helpers for LLStack v2 real-OS acceptance, compatibility, chaos, and L3 DR suites."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
import requests
import testinfra

try:
    from webcasa_testlab import evidence as _testlab_evidence
    from webcasa_testlab import ssh as _testlab_ssh
except ImportError:
    _testlab_evidence = None
    _testlab_ssh = None

_AVC_LINE_RE = re.compile(r"\btype=(?:AVC|USER_AVC)\b")


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class PanelAPI:
    """Thin authenticated HTTP client targeting a live LLStack panel over a local SSH tunnel."""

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
        kwargs.setdefault("timeout", 60)
        url = f"{self.base_url}{path}"
        hdrs = self._headers(method, extra)
        # Tolerate brief local SSH tunnel reconnects (TCP ECONNREFUSED never reaches the server).
        last_err: Exception | None = None
        for attempt in range(8):
            try:
                return self.sess.request(method, url, headers=hdrs, **kwargs)
            except requests.exceptions.ConnectionError as exc:
                msg = str(exc)
                if "Connection refused" in msg or "NewConnectionError" in msg:
                    last_err = exc
                    time.sleep(2.0)
                    continue
                raise
        assert last_err is not None
        raise last_err

    def _solve_altcha(self, username: str = "") -> str:
        qs = f"?{urlencode({'username': username})}" if username else ""
        r = None
        for attempt in range(3):
            r = self.sess.get(f"{self.base_url}/api/v1/auth/captcha/challenge{qs}", timeout=10)
            if r.status_code == 429 and attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        assert r is not None
        if r.status_code == 404:
            return ""
        if r.status_code != 200:
            raise RuntimeError(f"ALTCHA challenge endpoint returned HTTP {r.status_code}: {r.text[:200]}")
        ch = r.json()
        salt = ch.get("salt", "")
        target = str(ch.get("challenge", "")).lower()
        max_num = int(ch.get("maxnumber", 0))
        for n in range(max_num + 1):
            if hashlib.sha256(f"{salt}{n}".encode("utf-8")).hexdigest() == target:
                payload = json.dumps(
                    {
                        "algorithm": ch.get("algorithm", "SHA-256"),
                        "challenge": ch.get("challenge", ""),
                        "number": n,
                        "salt": salt,
                        "signature": ch.get("signature", ""),
                    }
                ).encode("utf-8")
                return base64.b64encode(payload).decode("ascii")
        raise RuntimeError(f"ALTCHA challenge unsolvable within maxnumber={max_num}")

    def login(self, username: str, password: str) -> requests.Response:
        body: dict[str, Any] = {"username": username, "password": password}
        captcha_tok = self._solve_altcha(username)
        if captcha_tok:
            body["captcha"] = captcha_tok
        r = self.sess.post(
            f"{self.base_url}/api/v1/auth/login",
            json=body,
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            self.csrf = data.get("csrf_token") or data.get("csrf") or ""
            self.username = username
            self.password = password
        return r


def open_ssh_tunnels(
    ssh_host_alias: str,
    ssh_config_path: str,
    extra_forwards: dict[str, int] | None = None,
) -> tuple[subprocess.Popen, dict[str, Any]]:
    """Open resilient auto-reconnecting local SSH port forwards for Panel (:8080), SFTP (:2222), HTTP (:80), HTTPS (:443), and optional extra ports."""
    ports: dict[str, int] = {"panel": 8080, "sftp": 2222, "http": 80, "https": 443}
    if extra_forwards:
        ports.update(extra_forwards)
    if _testlab_ssh is not None:
        return _testlab_ssh.open_ssh_tunnels(ssh_host_alias, ssh_config_path, ports=ports)

    local_ports: dict[str, int] = {}
    fwd_flags: list[str] = []
    for name, rport in ports.items():
        lport = pick_free_port()
        local_ports[name] = lport
        fwd_flags.append(f"-L 127.0.0.1:{lport}:127.0.0.1:{rport}")
    panel_port = local_ports["panel"]

    loop_script = (
        "trap 'exit 0' TERM INT; "
        "while true; do "
        f"ssh -N -F '{ssh_config_path}' "
        "-o ControlMaster=no -o ControlPath=none "
        "-o ServerAliveInterval=10 -o ServerAliveCountMax=3 "
        "-o ExitOnForwardFailure=yes "
        f"{' '.join(fwd_flags)} "
        f"'{ssh_host_alias}' || true; "
        "sleep 1; "
        "done"
    )
    stderr_log_path = Path(ssh_config_path).with_name(f"ssh-tunnel-{ssh_host_alias}.stderr.log")
    old_umask = os.umask(0o077)
    try:
        stderr_file = open(stderr_log_path, "a+", encoding="utf-8")
        os.chmod(stderr_log_path, 0o600)
    finally:
        os.umask(old_umask)
    proc = subprocess.Popen(
        ["bash", "-c", loop_script],
        stdout=subprocess.DEVNULL,
        stderr=stderr_file,
        text=True,
        start_new_session=True,
    )
    stderr_file.close()

    deadline = time.time() + 25
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            err = stderr_log_path.read_text(encoding="utf-8", errors="replace")[-2000:] if stderr_log_path.exists() else ""
            raise RuntimeError(f"SSH tunnel supervisor exited prematurely ({proc.returncode}): {err}")
        try:
            r = requests.get(f"http://127.0.0.1:{panel_port}/api/v1/health", timeout=2)
            if r.status_code in (200, 401, 403, 503):
                ready = True
                break
        except requests.RequestException:
            time.sleep(0.4)
    if not ready:
        close_ssh_tunnels(proc)
        raise RuntimeError("Timed out waiting for SSH panel tunnel to become reachable")

    info: dict[str, Any] = {f"{name}_port": lport for name, lport in local_ports.items()}
    info["panel_url"] = f"http://127.0.0.1:{local_ports['panel']}"
    info["http_url"] = f"http://127.0.0.1:{local_ports['http']}"
    info["https_url"] = f"https://127.0.0.1:{local_ports['https']}"
    return proc, info


def close_ssh_tunnels(proc: subprocess.Popen) -> None:
    if _testlab_ssh is not None:
        _testlab_ssh.close_ssh_tunnels(proc)
        return
    import signal

    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def bootstrap_admin_api(
    host,
    panel_url: str,
    user_env: str = "LLSTACK_ADMIN_USER",
    pass_env: str = "LLSTACK_ADMIN_PASS",
) -> PanelAPI:
    """Authenticate as admin (via env override or .initial-admin-credentials bootstrap)."""
    api = PanelAPI(panel_url)
    env_user = os.environ.get(user_env, "admin")
    env_pass = os.environ.get(pass_env, "")

    if env_pass:
        r = api.login(env_user, env_pass)
        assert r.status_code == 200, f"env admin login failed: {r.status_code} {r.text}"
        data = r.json()
        if data.get("must_change_password") or (data.get("user") or {}).get("must_change_password"):
            new_pass = "LLStackQA!" + secrets.token_hex(8)
            rc = api.request(
                "POST",
                "/api/v1/auth/change-password",
                json={"old_password": env_pass, "new_password": new_pass},
            )
            assert rc.status_code == 200, f"env bootstrap password change failed: {rc.status_code} {rc.text}"
            r2 = api.login(env_user, new_pass)
            assert r2.status_code == 200, f"env re-login after bootstrap change failed: {r2.status_code} {r2.text}"
        return api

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
                r2 = api.login(init_user, new_pass)
                assert r2.status_code == 200, f"re-login after bootstrap change failed: {r2.status_code} {r2.text}"
                # Persist updated QA credentials inside ephemeral VM so subsequent suites in the same run can reuse it.
                host.run(
                    "umask 077 && printf 'username=%s\\npassword=%s\\n' "
                    f"'{init_user}' '{new_pass}' > /var/lib/llstack/.initial-admin-credentials "
                    "&& chown llstack:llstack /var/lib/llstack/.initial-admin-credentials "
                    "&& chmod 0600 /var/lib/llstack/.initial-admin-credentials"
                )
            return api

    pytest.fail(
        "Unable to authenticate as admin: set LLSTACK_ADMIN_PASS or run against a VM with "
        "/var/lib/llstack/.initial-admin-credentials."
    )


def capture_avc_start_ts(host) -> str:
    res = host.run("LC_TIME=C date '+%x %H:%M:%S'")
    assert res.rc == 0, f"failed to read guest date: {res.stderr}"
    return res.stdout.strip()


def assert_zero_selinux_avcs(host, start_ts: str, label: str = "guest") -> None:
    """Strictly fail-closed SELinux AVC audit sweep (zero type=AVC or type=USER_AVC denials in session window)."""
    if _testlab_evidence is not None:
        _testlab_evidence.assert_zero_selinux_avcs(host, start_ts, label=label)
        return
    assert host.check_output("getenforce").strip() == "Enforcing", f"[{label}] SELinux is not Enforcing"
    avc = host.run(f"LC_TIME=C ausearch --input-logs -m avc,user_avc -ts {start_ts}")
    combined = (avc.stdout + "\n" + avc.stderr).strip()
    if avc.rc == 1 and "<no matches>" in combined:
        return
    assert avc.rc == 0, f"[{label}] ausearch failed fail-closed (rc={avc.rc}):\n{combined}"
    lines = [ln for ln in avc.stdout.splitlines() if _AVC_LINE_RE.search(ln)]
    assert len(lines) == 0, f"[{label}] Unexpected SELinux AVC denials ({len(lines)}):\n" + "\n".join(lines[:20])


def collect_host_evidence(host, start_ts: str, out_dir: Path, prefix: str = "") -> None:
    if _testlab_evidence is not None:
        _testlab_evidence.collect_host_evidence(
            host,
            start_ts,
            out_dir,
            prefix=prefix,
            probes={
                "doctor": "sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml",
                "audit-verify": "sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml",
                "rpm-list": "rpm -qa 'llstack*'",
            },
        )
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    for name, cmd in (
        (f"{prefix}doctor.txt", "sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml 2>&1 || true"),
        (f"{prefix}audit-verify.txt", "sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml 2>&1 || true"),
        (f"{prefix}avc.txt", f"LC_TIME=C ausearch --input-logs -m avc,user_avc -ts {start_ts} 2>&1 || true"),
        (f"{prefix}os-release.txt", "cat /etc/os-release; uname -a; getenforce; rpm -qa 'llstack*'"),
    ):
        res = host.run(cmd)
        target = out_dir / name
        target.write_text(res.stdout + res.stderr, encoding="utf-8")
        os.chmod(target, 0o600)


def create_php_site(admin_api: PanelAPI, domain: str, php_version: str = "8.5") -> str:
    r = admin_api.request(
        "POST",
        "/api/v1/sites",
        json={"domain": domain, "app_type": "php", "php_version": php_version},
        timeout=90,
    )
    assert r.status_code in (200, 201), f"create site {domain} failed: {r.status_code} {r.text}"
    sid = r.json().get("id") or r.json().get("site_id")
    assert sid, f"missing site id in response: {r.text}"
    return str(sid)


def run_full_backup_and_wait(admin_api: PanelAPI, site_id: str, timeout_sec: int = 180) -> dict[str, Any]:
    r = admin_api.request(
        "POST",
        f"/api/v1/sites/{site_id}/backups/run",
        json={"kind": "full", "storage": "local"},
        timeout=60,
    )
    assert r.status_code in (200, 201, 202), f"backup run failed: {r.status_code} {r.text}"
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        lb = admin_api.request("GET", f"/api/v1/sites/{site_id}/backups")
        assert lb.status_code == 200, lb.text
        items = lb.json()
        if isinstance(items, dict):
            items = items.get("backups") or items.get("items") or []
        if items:
            latest = items[0]
            st = latest.get("status")
            if st == "success":
                return latest
            if st == "failed":
                raise AssertionError(f"backup failed for site {site_id}: {latest}")
        time.sleep(1.5)
    raise AssertionError(f"timed out waiting for full backup on site {site_id}")


def wait_http_200(http_url: str, domain: str, path: str = "/", expected_substr: str = "", timeout_sec: int = 20) -> requests.Response:
    """Poll http_url+path with Host: domain, following same-domain 301/302 redirects over the local tunnel."""
    from urllib.parse import urlparse

    deadline = time.time() + timeout_sec
    last_err = ""
    while time.time() < deadline:
        try:
            cur_path = path
            r = None
            for _ in range(5):
                r = requests.get(
                    f"{http_url}{cur_path}",
                    headers={"Host": domain},
                    allow_redirects=False,
                    timeout=10,
                )
                if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                    loc = urlparse(r.headers["Location"])
                    if loc.netloc in ("", domain, f"{domain}:80"):
                        cur_path = (loc.path or "/") + (f"?{loc.query}" if loc.query else "")
                        continue
                break
            assert r is not None
            if r.status_code == 200 and (not expected_substr or expected_substr in r.text):
                return r
            last_err = f"status={r.status_code} loc={r.headers.get('Location', '')} body={r.text[:250]}"
        except requests.RequestException as exc:
            last_err = str(exc)
        time.sleep(0.8)
    raise AssertionError(f"GET {path} (Host: {domain}) did not return expected 200: {last_err}")


def get_testinfra_host(ssh_alias: str, ssh_config_path: str):
    return testinfra.get_host(f"ssh://{ssh_alias}", ssh_config=ssh_config_path)


def stage_tool_binary(
    host,
    ssh_config_path: str,
    ssh_host_alias: str,
    local_path: Path,
    remote_dest: str,
    cache_name: str,
) -> None:
    """Stage a static linux/amd64 QA tool binary to remote_dest (0755, bin_t), reusing /var/tmp/llstack-qa-bin/<cache_name> when present."""
    cache_path = f"/var/tmp/llstack-qa-bin/{cache_name}"
    if host.file(cache_path).exists and host.file(cache_path).size > 100_000:
        cp = host.run(f"cp -f '{cache_path}' '{remote_dest}' && chown root:root '{remote_dest}' && chmod 0755 '{remote_dest}' && restorecon -F '{remote_dest}'")
        assert cp.rc == 0, f"failed copying cached tool {cache_path}: {cp.stderr}"
        return

    host.run("mkdir -p /var/tmp/llstack-qa-bin && chmod 0755 /var/tmp/llstack-qa-bin")
    cmd = (
        f"gzip -1 -c '{local_path}' | ssh -o ControlMaster=no -o ControlPath=none -F '{ssh_config_path}' '{ssh_host_alias}' "
        f"\"gunzip -c > '{remote_dest}' && cp -f '{remote_dest}' '{cache_path}' && "
        f"chown root:root '{remote_dest}' '{cache_path}' && chmod 0755 '{remote_dest}' '{cache_path}' && restorecon -F '{remote_dest}'\""
    )
    res = subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], capture_output=True, text=True, timeout=600)
    assert res.returncode == 0, f"staging {local_path} -> {remote_dest} failed: {res.stderr}"
