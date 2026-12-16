"""Real-VM Network Chaos Suite: Toxiproxy + SigV4 S3 Mock fault injection against LLStack encrypted S3 backups."""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    assert_zero_selinux_avcs,
    capture_avc_start_ts,
    create_php_site,
    stage_tool_binary,
    wait_http_200,
)

# Minimal, self-contained path-style SigV4 S3 mock server that rejects incomplete PUT bodies,
# supports PUT / GET / HEAD / DELETE / ListObjectsV2, and exposes /_qa/stats for test assertions.
_S3_MOCK_PY = r'''#!/usr/bin/env python3
import hashlib
import http.server
import json
import os
import socketserver
import sys
import threading
import urllib.parse
from pathlib import Path
from xml.sax.saxutils import escape

PORT = int(sys.argv[1])
DATA_DIR = Path(sys.argv[2])
EXPECTED_AK = sys.argv[3]
DATA_DIR.mkdir(parents=True, exist_ok=True)

LOCK = threading.Lock()
STATS = {
    "puts_ok": 0,
    "puts_incomplete": 0,
    "deletes": 0,
    "gets": 0,
    "lists": 0,
    "auth_failures": 0,
}


def _obj_path(bucket: str, key: str) -> Path:
    safe_b = urllib.parse.unquote(bucket).replace("..", "").strip("/")
    safe_k = urllib.parse.unquote(key).replace("..", "").lstrip("/")
    return DATA_DIR / safe_b / safe_k


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class S3MockHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[s3mock] " + (fmt % args) + "\n")
        sys.stderr.flush()

    def _check_sigv4(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 ") or f"Credential={EXPECTED_AK}/" not in auth:
            with LOCK:
                STATS["auth_failures"] += 1
            body = b"<Error><Code>InvalidAccessKeyId</Code></Error>"
            self.send_response(403)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return False
        return True

    def _split_bucket_key(self):
        parsed = urllib.parse.urlsplit(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        bucket = parts[0] if parts else ""
        key = "/".join(parts[1:]) if len(parts) > 1 else ""
        return bucket, key, urllib.parse.parse_qs(parsed.query)

    def do_GET(self):
        if self.path == "/_qa/stats":
            objects = []
            for p in sorted(DATA_DIR.rglob("*")):
                if p.is_file() and not p.name.endswith(".part"):
                    rel = p.relative_to(DATA_DIR).as_posix()
                    objects.append({"path": rel, "size": p.stat().st_size})
            with LOCK:
                payload = json.dumps({"stats": dict(STATS), "objects": objects}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if not self._check_sigv4():
            return
        bucket, key, qs = self._split_bucket_key()
        if not key and ("list-type" in qs or self.path.endswith(f"/{bucket}")):
            with LOCK:
                STATS["lists"] += 1
            bdir = DATA_DIR / bucket
            items = []
            if bdir.is_dir():
                for p in sorted(bdir.rglob("*")):
                    if p.is_file() and not p.name.endswith(".part"):
                        rel = p.relative_to(bdir).as_posix()
                        items.append(f"<Contents><Key>{escape(rel)}</Key><Size>{p.stat().st_size}</Size></Contents>")
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<ListBucketResult><IsTruncated>false</IsTruncated>"
                + "".join(items)
                + "</ListBucketResult>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(xml)))
            self.end_headers()
            self.wfile.write(xml)
            return

        target = _obj_path(bucket, key)
        if not target.is_file():
            body = b"<Error><Code>NoSuchKey</Code></Error>"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        with LOCK:
            STATS["gets"] += 1
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self):
        if not self._check_sigv4():
            return
        bucket, key, _ = self._split_bucket_key()
        target = _obj_path(bucket, key)
        if not target.is_file():
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.end_headers()

    def do_PUT(self):
        if not self._check_sigv4():
            return
        bucket, key, _ = self._split_bucket_key()
        if not bucket or not key:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            self.send_response(411)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        expected_len = int(cl_raw)
        target = _obj_path(bucket, key)
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + f".{os.getpid()}.{threading.get_ident()}.part")

        received = 0
        h = hashlib.sha256()
        try:
            with open(part, "wb") as fh:
                while received < expected_len:
                    chunk = self.rfile.read(min(65536, expected_len - received))
                    if not chunk:
                        break
                    fh.write(chunk)
                    h.update(chunk)
                    received += len(chunk)
        except Exception:
            part.unlink(missing_ok=True)
            with LOCK:
                STATS["puts_incomplete"] += 1
            return

        if received != expected_len:
            part.unlink(missing_ok=True)
            with LOCK:
                STATS["puts_incomplete"] += 1
            try:
                body = b"<Error><Code>IncompleteBody</Code></Error>"
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception:
                pass
            return

        want_hash = self.headers.get("X-Amz-Content-Sha256", "")
        got_hash = h.hexdigest()
        if want_hash and want_hash != "UNSIGNED-PAYLOAD" and want_hash.lower() != got_hash:
            part.unlink(missing_ok=True)
            body = b"<Error><Code>XAmzContentSHA256Mismatch</Code></Error>"
            self.send_response(400)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        os.replace(part, target)
        with LOCK:
            STATS["puts_ok"] += 1
        self.send_response(200)
        self.send_header("ETag", f'"{got_hash[:32]}"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self):
        if not self._check_sigv4():
            return
        bucket, key, _ = self._split_bucket_key()
        target = _obj_path(bucket, key)
        if target.is_file():
            target.unlink()
        with LOCK:
            STATS["deletes"] += 1
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    srv = ThreadedHTTPServer(("127.0.0.1", PORT), S3MockHandler)
    srv.serve_forever()
'''


def _find_local_toxiproxy() -> Path:
    env_bin = os.environ.get("LLSTACK_TOXIPROXY_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    default_bin = Path("/tmp/llstack-qa-tools/toxiproxy-server")
    if default_bin.is_file():
        return default_bin
    pytest.fail(
        "toxiproxy-server linux/amd64 binary not found (set LLSTACK_TOXIPROXY_BIN or stage /tmp/llstack-qa-tools/toxiproxy-server)"
    )


def _guest_curl_json(host, method: str, url: str, payload: dict | None = None) -> dict:
    import json

    if payload is not None:
        raw = json.dumps(payload)
        cmd = f"curl -fsS -X {method} -H 'Content-Type: application/json' -d '{raw}' '{url}'"
    else:
        cmd = f"curl -fsS -X {method} '{url}'"
    res = host.run(cmd)
    assert res.rc == 0, f"guest curl {method} {url} failed: {res.stdout}\n{res.stderr}"
    return json.loads(res.stdout) if res.stdout.strip() else {}


def _list_leaked_staging_files(host) -> list[str]:
    res = host.run(
        "find /var/lib/llstack/tmp -maxdepth 2 \\( -name '.llstack-s3put-*' -o -name 'llstack-backup-*' \\) 2>/dev/null || true"
    )
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def test_toxiproxy_s3_backup_network_chaos_and_recovery(host, admin_api: PanelAPI, ssh_tunnels, ssh_config_path: str, ssh_host_alias: str):
    """Inject real TCP reset/truncation and response-header timeout faults via Toxiproxy on S3 backup path and verify fail-closed accounting, non-blocking panel API, zero leaked temp/orphan files, and clean recovery."""
    avc_ts = capture_avc_start_ts(host)
    toxi_local = _find_local_toxiproxy()

    token = secrets.token_hex(4)
    toxi_remote = f"/usr/local/bin/llstack-qa-toxiproxy-{token}"
    s3_script = f"/tmp/llstack-qa-s3mock-{token}.py"
    s3_data = f"/tmp/llstack-qa-s3data-{token}"
    s3_pid_file = f"/tmp/llstack-qa-s3mock-{token}.pid"
    toxi_pid_file = f"/tmp/llstack-qa-toxi-{token}.pid"

    s3_port = 19000
    toxi_proxy_port = 19001
    toxi_api_port = 18474
    bucket = f"llstack-qa-{token}"
    ak = f"AKIAQA{token.upper()}"
    sk = "S3QaSecret!" + secrets.token_hex(12)

    domain = f"s3chaos-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]

    try:
        # 1. Stage toxiproxy-server (0755, bin_t) and SigV4 S3 Mock server inside guest VM.
        stage_tool_binary(host, ssh_config_path, ssh_host_alias, toxi_local, toxi_remote, "toxiproxy-server")

        w_mock = host.run(f"cat > '{s3_script}' <<'EOF_MOCK'\n{_S3_MOCK_PY}\nEOF_MOCK\nchmod 0755 '{s3_script}'")
        assert w_mock.rc == 0, w_mock.stderr

        # Launch S3 mock on 127.0.0.1:19000 and Toxiproxy on 127.0.0.1:18474.
        start_daemons = host.run(
            f"nohup python3 '{s3_script}' {s3_port} '{s3_data}' '{ak}' >/tmp/llstack-qa-s3mock-{token}.log 2>&1 & "
            f"echo $! > '{s3_pid_file}'; "
            f"nohup '{toxi_remote}' -host 127.0.0.1 -port {toxi_api_port} >/tmp/llstack-qa-toxi-{token}.log 2>&1 & "
            f"echo $! > '{toxi_pid_file}'"
        )
        assert start_daemons.rc == 0, start_daemons.stderr

        # Wait for both daemons to answer.
        deadline = time.time() + 15
        ready = False
        while time.time() < deadline:
            r1 = host.run(f"curl -fsS http://127.0.0.1:{s3_port}/_qa/stats")
            r2 = host.run(f"curl -fsS http://127.0.0.1:{toxi_api_port}/version")
            if r1.rc == 0 and r2.rc == 0:
                ready = True
                break
            time.sleep(0.3)
        assert ready, "S3 mock or Toxiproxy failed to become ready"

        # Register Toxiproxy proxy: 127.0.0.1:19001 -> 127.0.0.1:19000.
        _guest_curl_json(
            host,
            "POST",
            f"http://127.0.0.1:{toxi_api_port}/proxies",
            {
                "name": "s3_chaos",
                "listen": f"127.0.0.1:{toxi_proxy_port}",
                "upstream": f"127.0.0.1:{s3_port}",
                "enabled": True,
            },
        )

        # 2. Configure LLStack S3 backend pointing to Toxiproxy with short ResponseHeaderTimeoutSec=8.
        r_cfg = admin_api.request(
            "POST",
            "/api/v1/settings/s3",
            json={
                "endpoint": f"http://127.0.0.1:{toxi_proxy_port}",
                "bucket": bucket,
                "region": "us-east-1",
                "access_key": ak,
                "secret_key": sk,
                "enabled": True,
                "response_header_timeout_sec": 8,
            },
        )
        assert r_cfg.status_code == 200, f"save S3 settings failed: {r_cfg.status_code} {r_cfg.text}"

        r_test = admin_api.request(
            "POST",
            "/api/v1/backups/s3/test",
            json={
                "endpoint": f"http://127.0.0.1:{toxi_proxy_port}",
                "bucket": bucket,
                "region": "us-east-1",
                "access_key": ak,
                "secret_key": sk,
                "response_header_timeout_sec": 8,
            },
        )
        assert r_test.status_code == 200, f"S3 TestConnection failed: {r_test.status_code} {r_test.text}"

        # Seed ~3 MiB incompressible payload inside the site so PUT cannot fit in one tiny socket buffer.
        seed_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"dd if=/dev/urandom of=/srv/llstack/sites/{sid}/home/payload.bin bs=1M count=3 status=none "
            f"&& printf '<?php echo \\\"S3CHAOS-{token}\\\"; ?>' > /srv/llstack/sites/{sid}/home/index.php\""
        )
        assert seed_res.rc == 0, seed_res.stderr
        wait_http_200(http_url, domain, "/index.php", f"S3CHAOS-{token}", timeout_sec=15)

        # --- Fault A: limit_data (64 KiB upstream) + reset_peer -> S3 PUT fails mid-stream ---
        _guest_curl_json(
            host,
            "POST",
            f"http://127.0.0.1:{toxi_api_port}/proxies/s3_chaos/toxics",
            {
                "name": "trunc_upstream",
                "type": "limit_data",
                "stream": "upstream",
                "toxicity": 1.0,
                "attributes": {"bytes": 65536},
            },
        )
        r_fail_a = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/run",
            json={"kind": "full", "storage": "s3", "async": False},
            timeout=60,
        )
        assert r_fail_a.status_code >= 400, f"expected S3 backup to FAIL under limit_data, got {r_fail_a.status_code} {r_fail_a.text}"

        # Verify DB marks it failed (never success), zero objects committed in S3 mock, zero leaked staging files.
        lb_a = admin_api.request("GET", f"/api/v1/sites/{sid}/backups").json()
        items_a = lb_a if isinstance(lb_a, list) else (lb_a.get("backups") or lb_a.get("items") or [])
        assert items_a and items_a[0].get("status") == "failed", f"expected failed backup record after limit_data: {items_a[:2]}"
        stats_a = _guest_curl_json(host, "GET", f"http://127.0.0.1:{s3_port}/_qa/stats")
        assert len(stats_a.get("objects") or []) == 0, f"orphan objects remained in S3 after truncated PUT: {stats_a}"
        assert not _list_leaked_staging_files(host), f"leaked staging files after Fault A: {_list_leaked_staging_files(host)}"

        # Remove limit_data toxic.
        host.run(f"curl -fsS -X DELETE http://127.0.0.1:{toxi_api_port}/proxies/s3_chaos/toxics/trunc_upstream")

        # --- Fault B: Downstream response blackhole (timeout=0) -> async backup times out (~8s) while Panel API stays < 500ms ---
        _guest_curl_json(
            host,
            "POST",
            f"http://127.0.0.1:{toxi_api_port}/proxies/s3_chaos/toxics",
            {
                "name": "hang_downstream",
                "type": "timeout",
                "stream": "downstream",
                "toxicity": 1.0,
                "attributes": {"timeout": 0},
            },
        )
        r_async = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/run",
            json={"kind": "full", "storage": "s3", "async": True},
            timeout=20,
        )
        assert r_async.status_code == 200, f"async S3 backup launch failed: {r_async.status_code} {r_async.text}"
        hanging_id = r_async.json()["id"]

        # While the S3 response is hanging, verify /api/v1/status & /api/v1/system/stats respond in < 250ms
        # directly on VM loopback 127.0.0.1:8080 (avoiding WAN/Cloudflare SSH tunnel RTT distortion).
        cookie_hdr = "; ".join(f"{c.name}={c.value}" for c in admin_api.sess.cookies)
        for _ in range(4):
            for ep in ("/api/v1/status", "/api/v1/system/stats"):
                probe = host.run(
                    f"curl -sS --max-time 5 -o /dev/null -w '%{{http_code}} %{{time_total}}' "
                    f"-H 'Cookie: {cookie_hdr}' 'http://127.0.0.1:8080{ep}'"
                )
                assert probe.rc == 0, f"in-VM loopback probe {ep} failed: {probe.stderr}"
                code_s, sec_s = probe.stdout.strip().split()
                ms = float(sec_s) * 1000.0
                assert int(code_s) == 200 and ms < 250.0, (
                    f"{ep} stalled on loopback during S3 blackhole (status={code_s}, {ms:.1f}ms)"
                )
            time.sleep(0.5)

        # Wait for ResponseHeaderTimeoutSec=8 (+ best-effort cleanup) to mark backup failed cleanly within 45s.
        timeout_deadline = time.time() + 45
        final_status = "running"
        while time.time() < timeout_deadline:
            lb_b = admin_api.request("GET", f"/api/v1/sites/{sid}/backups").json()
            items_b = lb_b if isinstance(lb_b, list) else (lb_b.get("backups") or lb_b.get("items") or [])
            match = next((x for x in items_b if x.get("id") == hanging_id), None)
            if match and match.get("status") != "running":
                final_status = match.get("status")
                break
            time.sleep(1.0)
        assert final_status == "failed", f"expected hanging S3 backup {hanging_id} to fail via timeout, got {final_status}"
        assert not _list_leaked_staging_files(host), f"leaked staging files after Fault B: {_list_leaked_staging_files(host)}"

        # Remove timeout toxic and clean any object that the mock accepted before response was dropped.
        host.run(f"curl -fsS -X DELETE http://127.0.0.1:{toxi_api_port}/proxies/s3_chaos/toxics/hang_downstream")

        # --- Recovery: clean network -> S3 full backup succeeds & encrypted object lands in S3 mock ---
        r_ok = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/run",
            json={"kind": "full", "storage": "s3", "async": False},
            timeout=120,
        )
        assert r_ok.status_code == 200, f"clean S3 backup retry failed: {r_ok.status_code} {r_ok.text}"
        bk_name = r_ok.json().get("name", "")
        assert bk_name, f"missing backup name in recovery response: {r_ok.text}"

        stats_ok = _guest_curl_json(host, "GET", f"http://127.0.0.1:{s3_port}/_qa/stats")
        objs_ok = stats_ok.get("objects") or []
        matching = [o for o in objs_ok if o["path"].endswith(bk_name)]
        assert matching and matching[0]["size"] > 2 * 1024 * 1024, (
            f"expected >2 MiB encrypted backup object {bk_name} in S3 mock, got: {objs_ok}"
        )
        assert not _list_leaked_staging_files(host), f"leaked staging files after Recovery: {_list_leaked_staging_files(host)}"

        # Verify L1/L2 RehearseRestore works directly against the S3-stored encrypted backup!
        lb_ok = admin_api.request("GET", f"/api/v1/sites/{sid}/backups").json()
        items_ok = lb_ok if isinstance(lb_ok, list) else (lb_ok.get("backups") or lb_ok.get("items") or [])
        ok_rec = next((x for x in items_ok if x.get("status") == "success"), None)
        assert ok_rec is not None, f"missing success S3 backup record: {items_ok[:3]}"
        r_reh = admin_api.request("POST", f"/api/v1/sites/{sid}/backups/{ok_rec['id']}/rehearse", json={}, timeout=120)
        assert r_reh.status_code == 200, f"S3 backup rehearsal failed: {r_reh.status_code} {r_reh.text}"
        reh_json = r_reh.json()
        assert reh_json.get("status") == "passed" or reh_json.get("passed") is True, f"rehearsal did not pass: {reh_json}"

        assert_zero_selinux_avcs(host, avc_ts, label="chaos-toxiproxy-s3")
    finally:
        # Disable S3 settings so subsequent suites don't point at stopped mock.
        admin_api.request(
            "POST",
            "/api/v1/settings/s3",
            json={"endpoint": "", "bucket": "", "region": "auto", "access_key": "", "secret_key": "", "enabled": False},
        )
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        host.run(
            f"for pf in '{toxi_pid_file}' '{s3_pid_file}'; do "
            "  [ -f \"$pf\" ] && kill \"$(cat \"$pf\")\" 2>/dev/null || true; "
            "done; "
            f"rm -rf '{toxi_remote}' '{s3_script}' '{s3_data}' '{toxi_pid_file}' '{s3_pid_file}' "
            f"/tmp/llstack-qa-s3mock-{token}.log /tmp/llstack-qa-toxi-{token}.log"
        )
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists
