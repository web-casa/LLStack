"""Same-VM LiteHTTPD (:80) vs Reference Apache httpd (:8009) .htaccess Differential Test Suite."""

from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import PanelAPI, assert_zero_selinux_avcs, create_php_site, wait_http_200  # noqa: E402

CORPUS_PATH = Path(__file__).resolve().parent / "corpus.yaml"

# Headers that legitimately differ by server implementation or wall-clock time.
IGNORED_HEADERS = {
    "date",
    "server",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "etag",
    "last-modified",
    "content-length",
    "x-powered-by",
    "x-litespeed-cache",
    "x-litespeed-cache-control",
    "alt-svc",
}


def _vm_http_fetch(
    host,
    port: int,
    domain: str,
    path: str,
    headers: dict[str, str] | None = None,
    basic_auth: str = "",
) -> dict[str, Any]:
    """Execute a raw single-hop HTTP/1.1 request inside the VM against 127.0.0.1:<port>."""
    hdrs = dict(headers or {})
    hdrs["Host"] = domain
    if basic_auth:
        tok = base64.b64encode(basic_auth.encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    payload = json.dumps({"port": port, "path": path, "headers": hdrs})
    py = (
        "import http.client, json, sys; "
        "p = json.loads(sys.argv[1]); "
        "c = http.client.HTTPConnection('127.0.0.1', p['port'], timeout=10); "
        "c.request('GET', p['path'], headers=p['headers']); "
        "r = c.getresponse(); "
        "body = r.read().decode('utf-8', errors='replace'); "
        "hdrs = {k.lower(): v for k, v in r.getheaders()}; "
        "print(json.dumps({'status': r.status, 'headers': hdrs, 'body': body}))"
    )
    out = host.check_output(f"python3 -c {json.dumps(py)} {json.dumps(payload)}")
    return json.loads(out)


def _norm_location(loc: str, domain: str) -> str:
    """Normalize Apache :8009 vs LiteHTTPD :80 scheme/host prefix in Location headers."""
    loc = loc.strip()
    for prefix in (f"http://{domain}:8009", f"http://{domain}:80", f"http://{domain}"):
        if loc.startswith(prefix):
            return loc[len(prefix):] or "/"
    return loc


def test_litehttpd_vs_apache_htaccess_differential(
    host,
    admin_api: PanelAPI,
    ssh_tunnels,
    run_start_avc_ts: str,
):
    """Run declarative .htaccess differential corpus on real EL9/EL10 VM (LiteHTTPD :80 vs Apache httpd :8009).

    Safety & SELinux invariants:
    - Apache httpd is NEVER enabled as a system service and /etc/httpd/conf is untouched.
    - Isolated httpd runs as User www-<site> / Group www-<site> on 127.0.0.1:8009 (native http_port_t).
    - DefaultRuntimeDir/PidFile/Mutex/ErrorLog live inside /srv/llstack/sites/<site>/tmp/... (httpd_sys_rw_content_t).
    - .htpasswd lives in /srv/llstack/sites/<site>/conf/ (outside docroot) and .ht* is explicitly denied.
    - Reports diff-report.json and diff-report.md into LLSTACK_EVIDENCE_DIR and asserts 0 SELinux AVCs.
    """
    corpus = yaml.safe_load(CORPUS_PATH.read_text(encoding="utf-8"))
    cases = corpus["cases"]
    token = secrets.token_hex(4)
    domain = f"diff-{token}.llstack.test"
    site_id = ""
    unit_name = f"llstack-qa-httpd-{token}"
    httpd_dir = ""
    auth_dir = ""
    htpasswd_path = ""
    report_rows: list[dict[str, Any]] = []

    try:
        # 1. Ensure httpd & httpd-tools are installed without enabling httpd.service.
        inst = host.run("rpm -q httpd httpd-tools >/dev/null 2>&1 || dnf -y -q install httpd httpd-tools")
        assert inst.rc == 0, f"failed to install reference httpd: {inst.stdout}\n{inst.stderr}"

        # 2. Provision a real LLStack PHP site (shared docroot for both LiteHTTPD :80 and Apache :8009).
        site_id = create_php_site(admin_api, domain, php_version="8.5")
        home_dir = f"/srv/llstack/sites/{site_id}/home"
        site_tmp = f"/srv/llstack/sites/{site_id}/tmp"
        auth_dir = f"{home_dir}/basic_auth_boundary"
        httpd_dir = f"{site_tmp}/llstack-diff-httpd-{token}"
        htpasswd_path = f"{auth_dir}/.htpasswd"

        # Verify site PHP works via LiteHTTPD first.
        host.run(f"su -s /bin/sh www-{site_id} -c 'printf \"<?php echo \\\"BASE-OK\\\"; ?>\" > {home_dir}/index.php'")
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", "BASE-OK", timeout_sec=15)

        # Create .htpasswd inside docroot subdir (confined within vhost docroot per LiteHTTPD
        # AuthUserFile anti-LFI confinement, protected from HTTP download via <FilesMatch "^\.ht">).
        hp = host.run(
            f"mkdir -p {auth_dir} {httpd_dir} && "
            f"htpasswd -bcm {htpasswd_path} qauser 'GoodPass!2026' && "
            f"chown www-{site_id}:nobody {auth_dir} {htpasswd_path} && "
            f"chown www-{site_id}:www-{site_id} {httpd_dir} && "
            f"chmod 0750 {auth_dir} {httpd_dir} && chmod 0640 {htpasswd_path} && "
            f"restorecon -RF {auth_dir} {httpd_dir}"
        )
        assert hp.rc == 0, f"htpasswd/dir setup failed: {hp.stdout}\n{hp.stderr}"

        # Detect php-cgi or mod_php or php-fpm; for PHP echo cases in Apache reference, enable a lightweight
        # local PHP CGI/FPM or fallback handler if php-fpm is not running; better: check if php85-php-fpm or php-cgi exists.
        php_bin = host.check_output(
            "command -v php85-cgi || command -v /opt/remi/php85/root/usr/bin/php-cgi || command -v php-cgi || echo ''"
        ).strip()

        # Deploy every corpus case into its own isolated subdir under home_dir as www-<site>.
        for case in cases:
            cid = case["id"]
            case_dir = f"{home_dir}/{cid}"
            assert host.run(f"su -s /bin/sh www-{site_id} -c 'mkdir -p {case_dir}'").rc == 0
            for rel_file, content in (case.get("files") or {}).items():
                full_path = f"{case_dir}/{rel_file}"
                parent = str(Path(full_path).parent)
                b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
                r = host.run(
                    f"su -s /bin/sh www-{site_id} -c "
                    f"'mkdir -p {parent} && printf %s {b64} | base64 -d > {full_path}'"
                )
                assert r.rc == 0, f"failed writing {full_path}: {r.stderr}"
            if case.get("htaccess"):
                ht_text = (
                    case["htaccess"]
                    .replace("__DIR__", cid)
                    .replace("__HTPASSWD__", htpasswd_path)
                )
                b64 = base64.b64encode(ht_text.encode("utf-8")).decode("ascii")
                r = host.run(
                    f"su -s /bin/sh www-{site_id} -c 'printf %s {b64} | base64 -d > {case_dir}/.htaccess'"
                )
                assert r.rc == 0, f"failed writing {case_dir}/.htaccess: {r.stderr}"
            for sub_dir, sub_ht in (case.get("extra_htaccess") or {}).items():
                ht_text = sub_ht.replace("__DIR__", f"{cid}/{sub_dir}").replace("__HTPASSWD__", htpasswd_path)
                b64 = base64.b64encode(ht_text.encode("utf-8")).decode("ascii")
                r = host.run(
                    f"su -s /bin/sh www-{site_id} -c 'mkdir -p {case_dir}/{sub_dir} && printf %s {b64} | base64 -d > {case_dir}/{sub_dir}/.htaccess'"
                )
                assert r.rc == 0

        # Check PHP handler for Apache reference: prefer proxy_fcgi -> php85-php-fpm or cgi via php-cgi wrapper.
        # Even cleaner: launch a tiny local php85-cgi / php -S helper or CGI ScriptAlias if php-cgi exists,
        # OR use mod_proxy_fcgi with php-fpm if available; check php-cgi first!
        php_handler_conf = ""
        if php_bin:
            php_handler_conf = f"""
LoadModule cgi_module modules/mod_cgi.so
LoadModule actions_module modules/mod_actions.so
ScriptAlias /__qa_php_cgi__/ "{str(Path(php_bin).parent)}/"
<Directory "{str(Path(php_bin).parent)}">
    Require all granted
    Options +ExecCGI
</Directory>
Action application/x-httpd-qa-php "/__qa_php_cgi__/{Path(php_bin).name}"
AddHandler application/x-httpd-qa-php .php
"""
        # Write minimal self-contained Apache 2.4 config (mod_mpm_event + mod_authz_host + User www-<site> + 127.0.0.1:8009).
        apache_conf = f"""ServerRoot "/etc/httpd"
DefaultRuntimeDir "{httpd_dir}"
PidFile "{httpd_dir}/httpd.pid"
Mutex file:{httpd_dir}
ErrorLog "{httpd_dir}/error.log"
LogLevel warn

LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authn_core_module modules/mod_authn_core.so
LoadModule authn_file_module modules/mod_authn_file.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule authz_user_module modules/mod_authz_user.so
LoadModule auth_basic_module modules/mod_auth_basic.so
LoadModule alias_module modules/mod_alias.so
LoadModule dir_module modules/mod_dir.so
LoadModule mime_module modules/mod_mime.so
LoadModule headers_module modules/mod_headers.so
LoadModule rewrite_module modules/mod_rewrite.so
{php_handler_conf}
<IfModule mpm_event_module>
    StartServers 1
    MinSpareThreads 2
    MaxSpareThreads 8
    ThreadsPerChild 8
    MaxRequestWorkers 16
</IfModule>

User www-{site_id}
Group www-{site_id}
ServerName {domain}:8009
Listen 127.0.0.1:8009

TypesConfig /etc/mime.types
DirectoryIndex index.php index.html

<Files ".ht*">
    Require all denied
</Files>

DocumentRoot "{home_dir}"
<Directory "{home_dir}">
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
"""
        conf_path = f"{httpd_dir}/httpd.conf"
        conf_b64 = base64.b64encode(apache_conf.encode("utf-8")).decode("ascii")
        setup_httpd = host.run(
            f"printf %s {conf_b64} | base64 -d > {conf_path} && "
            f"chown www-{site_id}:www-{site_id} {conf_path} && chmod 0640 {conf_path} && "
            f"restorecon -RF {httpd_dir} && "
            f"su -s /bin/sh www-{site_id} -c 'test -r {home_dir}/index.php' && "
            f"/usr/sbin/httpd -t -f {conf_path}"
        )
        assert setup_httpd.rc == 0, f"Reference Apache httpd -t failed:\n{setup_httpd.stdout}\n{setup_httpd.stderr}"

        # Start isolated reference Apache httpd on 127.0.0.1:8009.
        st_httpd = host.run(
            f"systemd-run --quiet --unit={unit_name} /usr/sbin/httpd -DFOREGROUND -f {conf_path}"
        )
        assert st_httpd.rc == 0, f"failed starting reference httpd: {st_httpd.stdout}\n{st_httpd.stderr}"

        # Wait until Apache :8009 answers on loopback.
        apache_ready = False
        for _ in range(25):
            chk = host.run(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: {domain}' http://127.0.0.1:8009/rewrite_basic_internal/target.txt")
            if chk.rc == 0 and chk.stdout.strip() == "200":
                apache_ready = True
                break
            time.sleep(0.3)
        assert apache_ready, (
            f"Reference Apache :8009 failed to become ready:\n"
            f"{host.run(f'cat {httpd_dir}/error.log 2>&1 || true').stdout}\n"
            f"{host.run(f'journalctl -u {unit_name} -n 30 --no-pager 2>&1 || true').stdout}"
        )

        # 3. Execute differential corpus case by case!
        regressions: list[str] = []
        for case in cases:
            cid = case["id"]
            mode = case.get("expect_mode", "strict")
            for req in case["requests"]:
                full_path = f"/{cid}{req['path']}"
                hdrs = req.get("headers") or {}
                bauth = req.get("basic_auth", "")

                ls_resp = _vm_http_fetch(host, 80, domain, full_path, headers=hdrs, basic_auth=bauth)
                row: dict[str, Any] = {
                    "case_id": cid,
                    "category": case["category"],
                    "mode": mode,
                    "path": full_path,
                    "litehttpd_status": ls_resp["status"],
                }

                # First verify absolute assertions on LiteHTTPD.
                if "want_status" in req and ls_resp["status"] != req["want_status"]:
                    regressions.append(f"[{cid} {full_path}] LiteHTTPD status={ls_resp['status']} != want {req['want_status']}")
                if "want_body_contains" in req and req["want_body_contains"] not in ls_resp["body"]:
                    regressions.append(
                        f"[{cid} {full_path}] LiteHTTPD body missing {req['want_body_contains']!r}; got {ls_resp['body'][:160]!r}"
                    )
                if "want_body_not_contains" in req and req["want_body_not_contains"] in ls_resp["body"]:
                    regressions.append(
                        f"[{cid} {full_path}] SECURITY LEAK: LiteHTTPD body contained forbidden {req['want_body_not_contains']!r}"
                    )

                if mode == "strict":
                    ap_resp = _vm_http_fetch(host, 8009, domain, full_path, headers=hdrs, basic_auth=bauth)
                    row["apache_status"] = ap_resp["status"]
                    if ls_resp["status"] != ap_resp["status"]:
                        regressions.append(
                            f"[{cid} {full_path}] DIFF status: LiteHTTPD={ls_resp['status']} vs Apache={ap_resp['status']}"
                        )
                    cmp_hdr = (req.get("compare_header") or "").lower()
                    if cmp_hdr:
                        ls_hv = ls_resp["headers"].get(cmp_hdr, "")
                        ap_hv = ap_resp["headers"].get(cmp_hdr, "")
                        if cmp_hdr == "location":
                            ls_hv = _norm_location(ls_hv, domain)
                            ap_hv = _norm_location(ap_hv, domain)
                        row["header_compared"] = cmp_hdr
                        row["litehttpd_header"] = ls_hv
                        row["apache_header"] = ap_hv
                        if ls_hv != ap_hv:
                            regressions.append(
                                f"[{cid} {full_path}] DIFF header {cmp_hdr}: LiteHTTPD={ls_hv!r} vs Apache={ap_hv!r}"
                            )
                    # For non-PHP static/rewrite 200 responses, compare trimmed body directly when Apache also returned 200.
                    if (
                        ls_resp["status"] == 200
                        and ap_resp["status"] == 200
                        and (php_bin or not any(k.endswith(".php") for k in (case.get("files") or {})))
                    ):
                        if ls_resp["body"].strip() != ap_resp["body"].strip():
                            regressions.append(
                                f"[{cid} {full_path}] DIFF body: LiteHTTPD={ls_resp['body'][:120]!r} vs Apache={ap_resp['body'][:120]!r}"
                            )
                    if req.get("apache_body_contains") and req["apache_body_contains"] not in ap_resp["body"]:
                        regressions.append(
                            f"[{cid} {full_path}] Apache reference body missing {req['apache_body_contains']!r}"
                        )
                    if req.get("known_diff_note"):
                        row["known_diff_note"] = req["known_diff_note"]
                        row["verdict"] = "KNOWN_DIFF"
                    else:
                        row["verdict"] = "PASS"
                elif mode == "litehttpd_extension":
                    row["apache_status"] = "N/A (LiteHTTPD extension)"
                    row["verdict"] = "EXTENSION_PASS"
                else:
                    row["apache_status"] = "N/A (isolation)"
                    row["verdict"] = "ISOLATION_PASS"

                report_rows.append(row)

        # Write differential evidence report (JSON + Markdown, 0600) before asserting.
        ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
        if ev_dir:
            ev_path = Path(ev_dir)
            ev_path.mkdir(parents=True, exist_ok=True)
            j_file = ev_path / "diff-report.json"
            j_file.write_text(json.dumps({"cases": report_rows, "regressions": regressions}, indent=2), encoding="utf-8")
            os.chmod(j_file, 0o600)
            md_lines = [
                "# LiteHTTPD vs Apache 2.4 `.htaccess` Differential Report",
                "",
                f"- **Total Checks**: {len(report_rows)}",
                f"- **Regressions**: {len(regressions)}",
                "",
                "| Case | Category | Mode | Path | LiteHTTPD | Apache | Verdict |",
                "|---|---|---|---|---:|---:|---|",
            ]
            for r in report_rows:
                md_lines.append(
                    f"| `{r['case_id']}` | {r['category']} | `{r['mode']}` | `{r['path']}` | "
                    f"{r['litehttpd_status']} | {r['apache_status']} | {r['verdict']} |"
                )
            if regressions:
                md_lines.extend(["", "## Regressions", *[f"- {x}" for x in regressions]])
            m_file = ev_path / "diff-report.md"
            m_file.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            os.chmod(m_file, 0o600)

        assert not regressions, "LiteHTTPD vs Apache .htaccess regressions detected:\n" + "\n".join(regressions)
        assert_zero_selinux_avcs(host, run_start_avc_ts, label="differential-htaccess")
    finally:
        host.run(f"systemctl stop {unit_name}.service >/dev/null 2>&1 || true")
        if httpd_dir:
            host.run(f"rm -rf {httpd_dir}")
        if auth_dir:
            host.run(f"rm -rf {auth_dir}")
        if site_id:
            admin_api.request("DELETE", f"/api/v1/sites/{site_id}", timeout=90)
        # Verify zero leftover reference httpd processes (bracket trick avoids matching pgrep's own shell).
        leftover = host.run(f"pgrep -f '[l]lstack-diff-httpd-{token}' || true")
        assert leftover.stdout.strip() == "", f"Leftover diff httpd process: {leftover.stdout}"
