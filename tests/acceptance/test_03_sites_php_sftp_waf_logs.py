"""Real-OS dual verification: site provisioning, WAF vhost sync, live SSE logs, SFTP jail, Git guards, English errors."""

from __future__ import annotations

import io
import secrets
import time

import paramiko
import requests

from conftest import PanelAPI


def test_site_real_os_state_and_live_http(host, qa_site, ssh_tunnels):
    sid = qa_site["id"]
    domain = qa_site["domain"]

    # 1. Real Linux site user & directory ownership/permissions.
    u = host.user(f"www-{sid}")
    assert u.exists and u.uid != 0

    logs_dir = host.file(f"/srv/llstack/sites/{sid}/logs")
    assert logs_dir.exists and logs_dir.is_directory and logs_dir.user == "root" and logs_dir.mode == 0o750

    vh = host.file(f"/usr/local/lsws/conf/vhosts/{sid}/vhconf.conf")
    assert vh.exists

    # 2. Live HTTP request through LiteHTTPD returns 200 with probe token.
    r = requests.get(f"{ssh_tunnels['http_url']}/index.html", headers={"Host": domain}, timeout=10)
    assert r.status_code == 200 and qa_site["probe_token"] in r.text, (
        f"live LiteHTTPD request failed: {r.status_code} {r.text[:200]}"
    )


def test_waf_toggle_updates_live_litehttpd_vhconf(host, admin_api: PanelAPI, qa_site):
    """Regression test for BUG-001: toggling WAF must immediately update vhconf.conf and reload LiteHTTPD."""
    sid = qa_site["id"]
    vh_path = f"/usr/local/lsws/conf/vhosts/{sid}/vhconf.conf"

    r_on = admin_api.request("POST", f"/api/v1/sites/{sid}/security/waf", json={"enabled": True})
    assert r_on.status_code == 200, f"enable WAF failed: {r_on.status_code} {r_on.text}"
    assert "module mod_security" in host.file(vh_path).content_string, (
        "BUG-001 regression: WAF enabled via API but module mod_security missing from live vhconf.conf"
    )

    r_off = admin_api.request("POST", f"/api/v1/sites/{sid}/security/waf", json={"enabled": False})
    assert r_off.status_code == 200, f"disable WAF failed: {r_off.status_code} {r_off.text}"
    assert "module mod_security" not in host.file(vh_path).content_string, (
        "BUG-001 regression: WAF disabled via API but module mod_security still present in live vhconf.conf"
    )


def test_security_profile_header_and_english_descriptions(host, admin_api: PanelAPI, qa_site):
    """Regression test for BUG-001 & BUG-005: English profile descriptions & LLStack php.ini header."""
    sid = qa_site["id"]
    g = admin_api.request("GET", f"/api/v1/sites/{sid}/security")
    assert g.status_code == 200, g.text
    for prof in g.json().get("profiles", []):
        desc = prof.get("description", "")
        assert "güvenlik" not in desc and "izolasyon" not in desc, f"Turkish profile description leaked: {desc!r}"

    p = admin_api.request("POST", f"/api/v1/sites/{sid}/security", json={"profile": "balanced"})
    assert p.status_code == 200, f"set security profile failed: {p.status_code} {p.text}"
    ini = host.file(f"/srv/llstack/sites/{sid}/conf/php.ini").content_string
    assert "LLStack security profile: balanced" in ini
    assert "aurapanel" not in ini.lower()


def test_live_logs_sse_streams_real_http_traffic(admin_api: PanelAPI, qa_site, ssh_tunnels):
    """Regression test for BUG-002: SSE live logs proxy via llstack-priv (logs.read_chunk) under 0750 root:<worker>."""
    sid = qa_site["id"]
    domain = qa_site["domain"]
    marker = f"qa-sse-{secrets.token_hex(4)}"

    # Generate an access log entry right before opening SSE tail.
    requests.get(f"{ssh_tunnels['http_url']}/index.html?m={marker}", headers={"Host": domain}, timeout=10)
    time.sleep(0.6)

    with admin_api.request(
        "GET",
        f"/api/v1/sites/{sid}/logs/tail?file=access",
        stream=True,
        timeout=15,
    ) as resp:
        assert resp.status_code == 200, f"SSE live logs returned {resp.status_code}: {resp.text}"
        assert "text/event-stream" in resp.headers.get("Content-Type", "")
        found = False
        collected = []
        deadline = time.time() + 6
        for raw_line in resp.iter_lines(decode_unicode=True):
            if raw_line:
                collected.append(raw_line)
                if marker in raw_line or "index.html" in raw_line:
                    found = True
                    break
            if time.time() > deadline:
                break
        assert found, f"BUG-002 regression: did not receive live access log line over SSE (got: {collected[:5]})"


def test_standalone_sftp_read_write_and_jail(admin_api: PanelAPI, qa_site, ssh_tunnels):
    """Standalone pure-Go SFTP (:2222): authenticate, put/get/remove inside site root, block traversal."""
    sid = qa_site["id"]
    sftp_user = f"sftp_{secrets.token_hex(3)}"
    sftp_pass = "SftpQaPass!" + secrets.token_hex(6)

    cr = admin_api.request(
        "POST",
        f"/api/v1/sites/{sid}/sftp",
        json={"username": sftp_user, "password": sftp_pass},
    )
    assert cr.status_code == 200, f"create SFTP user failed: {cr.status_code} {cr.text}"
    login_user = cr.json().get("login_username") or f"{sid}-{sftp_user}"

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            "127.0.0.1",
            port=ssh_tunnels["sftp_port"],
            username=login_user,
            password=sftp_pass,
            timeout=10,
            allow_agent=False,
            look_for_keys=False,
        )
        sftp = client.open_sftp()
        try:
            probe_body = f"sftp-ok-{secrets.token_hex(4)}\n".encode()
            with sftp.file("/sftp_qa_probe.txt", "wb") as f:
                f.write(probe_body)
            with sftp.file("/sftp_qa_probe.txt", "rb") as f:
                assert f.read() == probe_body
            sftp.remove("/sftp_qa_probe.txt")

            # Traversal outside site home MUST fail.
            escaped = False
            try:
                with sftp.file("/../../etc/shadow", "rb") as f:
                    f.read(16)
                escaped = True
            except OSError:
                escaped = False
            assert not escaped, "SFTP jail escape succeeded on /../../etc/shadow!"
        finally:
            sftp.close()
    finally:
        client.close()
        admin_api.request("DELETE", f"/api/v1/sites/{sid}/sftp/{sftp_user}")


def test_git_setup_rejects_injection_and_encrypts_at_rest(host, admin_api: PanelAPI, qa_site):
    """Regression test for BUG-003: reject injection/SSRF URLs & branches; encrypt PAT at rest."""
    sid = qa_site["id"]
    for payload in (
        {"repo_url": "file:///etc/passwd", "branch": "main", "deploy_path": "/"},
        {"repo_url": "https://169.254.169.254/org/repo.git", "branch": "main", "deploy_path": "/"},
        {"repo_url": "https://github.com/web-casa/LLStack.git", "branch": "main;id", "deploy_path": "/"},
    ):
        r = admin_api.request("POST", f"/api/v1/sites/{sid}/git", json=payload)
        assert r.status_code == 400, f"expected 400 for unsafe git config {payload}, got {r.status_code} {r.text}"

    fake_pat = "qa_fake_pat_" + secrets.token_hex(6)
    ok_r = admin_api.request(
        "POST",
        f"/api/v1/sites/{sid}/git",
        json={
            "repo_url": f"https://x-access-token:{fake_pat}@github.com/web-casa/LLStack.git",
            "branch": "v2",
            "deploy_path": "/",
            "deploy_script": "echo ok",
        },
    )
    assert ok_r.status_code == 200, ok_r.text
    assert ok_r.json().get("webhook_secret"), "initial setup should return one-time webhook_secret"

    get_r = admin_api.request("GET", f"/api/v1/sites/{sid}/git")
    assert get_r.status_code == 200
    body = get_r.json()
    assert fake_pat not in body.get("repo_url", ""), "GET /git leaked plaintext repo PAT"
    assert "webhook_secret" not in body, "GET /git should return masked secret, not plaintext"

    # Verify SQLite does not store plaintext PAT on disk.
    db_grep = host.run(f"grep -aF '{fake_pat}' /var/lib/llstack/llstack.db /var/lib/llstack/llstack.db-wal 2>/dev/null || true")
    assert db_grep.stdout.strip() == "", "Plaintext git PAT found in SQLite database file!"

    admin_api.request("DELETE", f"/api/v1/sites/{sid}/git")


def test_api_auth_errors_are_english(ssh_tunnels):
    """Regression test for BUG-005: login failures must return English copy, not Turkish."""
    r = requests.post(
        f"{ssh_tunnels['panel_url']}/api/v1/auth/login",
        json={"username": "admin", "password": "wrong-password-123456"},
        timeout=10,
    )
    assert r.status_code in (401, 429)
    low = r.text.lower()
    for bad_tok in ("hatalı", "kullanıcı", "şifre", "başarısız", "bekleyin"):
        assert bad_tok not in low, f"Turkish error string leaked in login response: {r.text!r}"
