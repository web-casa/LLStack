"""Real-OS Pebble ACME HTTP-01 issuance, LiteHTTPD :443 HTTPS verification, and on-demand renewal lifecycle test."""

from __future__ import annotations

import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import PanelAPI, assert_zero_selinux_avcs, create_php_site, stage_tool_binary, wait_http_200  # noqa: E402


def _https_get_via_tunnel(https_port: int, sni_domain: str, path: str, ca_file: Path) -> tuple[int, str, str]:
    """Perform a strict TLS-verified HTTPS GET over local SSH tunnel using SNI + Pebble issuance root CA.
    Returns (status_code, body, leaf_cert_serial_hex).
    """
    ctx = ssl.create_default_context(cafile=str(ca_file))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    with socket.create_connection(("127.0.0.1", https_port), timeout=10) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=sni_domain) as tls_sock:
            cert_info = tls_sock.getpeercert()
            serial = str(cert_info.get("serialNumber", ""))
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {sni_domain}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(req)
            chunks: list[bytes] = []
            while True:
                data = tls_sock.recv(8192)
                if not data:
                    break
                chunks.append(data)

    raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw_resp.partition("\r\n\r\n")
    status_line = head.splitlines()[0] if head else ""
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, body, serial


def test_pebble_acme_http01_https_and_renewal(
    host,
    admin_api: PanelAPI,
    ssh_tunnels,
    ssh_config_path: str,
    ssh_host_alias: str,
    run_start_avc_ts: str,
):
    """End-to-end local ACME HTTP-01 issuance & renewal against real Let's Encrypt Pebble:
    1. Start local Pebble on VM with pebble-config.json (`httpPort: 80`, `tlsPort: 443`, `PEBBLE_VA_ALWAYS_VALID=0`).
    2. Strictly separate Pebble's two CAs:
       - `pebble-api-ca.pem` (/etc/llstack/pki/pebble-api-ca.pem 0644 root:root) -> `llstack.yaml` `ssl.acme_ca_bundle`;
       - `pebble-issued-root.pem` (from https://127.0.0.1:15000/roots/0) -> Python TLS client verifying `:443` leaf cert.
    3. Verify LiteHTTPD serves `/.well-known/acme-challenge/` from `/srv/llstack/acme/` (`llstack_acme_t`) with HTTP 200.
    4. Issue real cert via `POST /api/v1/sites/{id}/ssl/letsencrypt` (verifying Pebble HTTP-01 callback succeeded).
    5. Verify HTTPS `:443` via forwarded `https_port` tunnel with strict SAN + Pebble root validation, HTTP->HTTPS 301
       redirect (while exempting `/.well-known/acme-challenge/`).
    6. Trigger `POST /api/v1/sites/{id}/ssl/renew` -> assert `:443` serves a NEW leaf certificate Serial Number & HTTP 200.
    7. Clean up Pebble, restore `llstack.yaml` & `/etc/hosts`, delete site, and assert 0 SELinux AVCs!
    """
    pebble_local = Path(os.environ.get("LLSTACK_PEBBLE_BIN", "/tmp/llstack-qa-pebble/pebble"))
    if not pebble_local.is_file():
        pytest.skip(f"Missing static Pebble binary at {pebble_local} (set LLSTACK_PEBBLE_BIN)")

    token = secrets.token_hex(4)
    domain = f"acme-{token}.llstack.test"
    marker = f"ACME-HTTPS-OK-{token}"
    pebble_dir = f"/var/tmp/llstack-pebble-{token}"
    pebble_bin_host = f"/usr/local/bin/llstack-qa-pebble-{token}"
    api_ca_host = f"/etc/llstack/pki/pebble-api-ca-{token}.pem"
    cfg_backup = f"/var/tmp/llstack-yaml-bak-{token}"
    hosts_backup = f"/var/tmp/hosts-bak-{token}"
    site_id = ""

    try:
        # Backup original config & /etc/hosts cleanly.
        assert host.run(f"cp -a /etc/llstack/llstack.yaml {cfg_backup} && cp -a /etc/hosts {hosts_backup}").rc == 0

        # Upload static Pebble binary to /usr/local/bin (SELinux bin_t so systemd-run executes cleanly under Enforcing)
        # & generate dedicated ephemeral API CA + 127.0.0.1 leaf cert for Pebble :14000/:15000.
        host.run(f"rm -rf {pebble_dir} && mkdir -p {pebble_dir} /etc/llstack/pki && chmod 0755 /etc/llstack/pki")
        stage_tool_binary(host, ssh_config_path, ssh_host_alias, pebble_local, pebble_bin_host, "pebble")
        setup_pebble = f"""set -euo pipefail
chown root:root {pebble_bin_host} && chmod 0755 {pebble_bin_host}
restorecon -F {pebble_bin_host}
# 1. Dedicated API CA (pebble-api-ca.pem -> /etc/llstack/pki, 0644 root:root, NEVER added to system trust store)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout {pebble_dir}/api-ca.key -out {api_ca_host} -days 2 \
  -subj "/CN=LLStack QA Pebble API CA {token}" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
chown root:root {api_ca_host} && chmod 0644 {api_ca_host}
restorecon -RF /etc/llstack/pki

# 2. Pebble HTTPS endpoint leaf cert signed by API CA with SAN IP:127.0.0.1, DNS:localhost
cat > {pebble_dir}/leaf.ext <<'EOF_EXT'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF_EXT
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout {pebble_dir}/api-leaf.key -out {pebble_dir}/api-leaf.csr \
  -subj "/CN=127.0.0.1"
openssl x509 -req -in {pebble_dir}/api-leaf.csr -CA {api_ca_host} -CAkey {pebble_dir}/api-ca.key \
  -CAcreateserial -out {pebble_dir}/api-leaf.crt -days 2 -extfile {pebble_dir}/leaf.ext

# 3. Pebble config overriding default httpPort 5002 -> 80 and tlsPort 5001 -> 443 (NO -dnsserver so /etc/hosts applies!)
cat > {pebble_dir}/pebble-config.json <<'EOF_PCFG'
{{
  "pebble": {{
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "{pebble_dir}/api-leaf.crt",
    "privateKey": "{pebble_dir}/api-leaf.key",
    "httpPort": 80,
    "tlsPort": 443,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": []
  }}
}}
EOF_PCFG

# 4. Launch Pebble with PEBBLE_VA_ALWAYS_VALID=0 (mandatory REAL HTTP-01 callback to 127.0.0.1:80!)
systemd-run --quiet --unit=llstack-qa-pebble-{token} \
  --setenv=PEBBLE_VA_ALWAYS_VALID=0 \
  --setenv=PEBBLE_VA_NOSLEEP=1 \
  --setenv=PEBBLE_WFE_NONCEREJECT=0 \
  {pebble_bin_host} -config {pebble_dir}/pebble-config.json -strict

for i in $(seq 1 25); do
  if curl -fsS --cacert {api_ca_host} https://127.0.0.1:14000/dir >/dev/null 2>&1; then
    break
  fi
  sleep 0.4
done
curl -fsS --cacert {api_ca_host} https://127.0.0.1:14000/dir | grep -q newOrder
# Export Pebble's randomly-generated ACME issuance root CA (distinct from API CA!)
curl -fsS --cacert {api_ca_host} https://127.0.0.1:15000/roots/0 > {pebble_dir}/pebble-issued-root.pem
grep -q "BEGIN CERTIFICATE" {pebble_dir}/pebble-issued-root.pem
"""
        sr = host.run(f"bash -s <<'EOF_PEBBLE'\n{setup_pebble}\nEOF_PEBBLE")
        assert sr.rc == 0, f"Pebble setup failed:\n{sr.stdout}\n{sr.stderr}"

        # Point /etc/hosts domain -> 127.0.0.1 so Pebble's system resolver validates HTTP-01 against local LiteHTTPD :80!
        assert host.run(f"printf '127.0.0.1 %s\\n' '{domain}' >> /etc/hosts").rc == 0

        # Update llstack.yaml ssl block to point at Pebble HTTPS directory + root-only API CA bundle, and restart llstack.
        patch_yaml = f"""python3 - <<'EOF_YAML'
p = '/etc/llstack/llstack.yaml'
lines = [ln for ln in open(p, encoding='utf-8').read().splitlines() if not ln.startswith('  acme_')]
out = []
skip_ssl = False
for ln in lines:
    if ln.strip() == 'ssl:':
        skip_ssl = True
        continue
    if skip_ssl and (ln.startswith('  ') or ln.strip().startswith('#')):
        continue
    skip_ssl = False
    out.append(ln)
out.extend([
    'ssl:',
    '  acme_directory_url: "https://127.0.0.1:14000/dir"',
    '  acme_ca_bundle: "{api_ca_host}"',
    '  acme_webroot: "/srv/llstack/acme"',
])
open(p, 'w', encoding='utf-8').write('\\n'.join(out) + '\\n')
EOF_YAML
chown root:llstack /etc/llstack/llstack.yaml && chmod 0640 /etc/llstack/llstack.yaml
restorecon -F /etc/llstack/llstack.yaml /etc/hosts
systemctl restart llstack.service
"""
        yr = host.run(patch_yaml)
        assert yr.rc == 0, f"patching llstack.yaml for Pebble failed:\n{yr.stdout}\n{yr.stderr}"
        time.sleep(1.5)
        assert host.service("llstack").is_running, "llstack failed to start with Pebble ssl config!"

        # Re-authenticate after llstack restart (session cookies persist in SQLite, but refresh cleanly).
        site_id = create_php_site(admin_api, domain, php_version="8.5")
        host.run(
            f"su -s /bin/sh www-{site_id} -c \"printf '<?php echo \\\"{marker}\\\"; ?>' "
            f"> /srv/llstack/sites/{site_id}/home/index.php\""
        )
        wait_http_200(ssh_tunnels["http_url"], domain, "/index.php", marker, timeout_sec=15)

        # Pre-check: verify LiteHTTPD :80 serves /.well-known/acme-challenge/ from /srv/llstack/acme (llstack_acme_t)!
        probe_tok = f"qa-probe-{token}"
        host.run(
            f"sudo -u llstack sh -c 'printf \"{probe_tok}-ok\" > /srv/llstack/acme/{probe_tok} && chmod 0644 /srv/llstack/acme/{probe_tok}'"
        )
        try:
            r_probe = wait_http_200(
                ssh_tunnels["http_url"],
                domain,
                f"/.well-known/acme-challenge/{probe_tok}",
                f"{probe_tok}-ok",
                timeout_sec=10,
            )
            assert r_probe.status_code == 200
        finally:
            host.run(f"rm -f /srv/llstack/acme/{probe_tok}")

        # 1. Real ACME HTTP-01 issuance via POST /api/v1/sites/{id}/ssl/letsencrypt
        r_issue = admin_api.request("POST", f"/api/v1/sites/{site_id}/ssl/letsencrypt", json={}, timeout=60)
        assert r_issue.status_code == 200, f"ACME issuance failed: {r_issue.status_code} {r_issue.text}"

        # Pull Pebble's dynamically generated issuance root CA locally for strict TLS verification over :443 tunnel.
        with tempfile.TemporaryDirectory(prefix="llstack-pebble-root-") as td:
            issued_root_local = Path(td) / "pebble-issued-root.pem"
            subprocess.run(
                ["scp", "-F", ssh_config_path, f"{ssh_host_alias}:{pebble_dir}/pebble-issued-root.pem", str(issued_root_local)],
                check=True,
                capture_output=True,
            )

            # 2. Verify live HTTPS :443 over forwarded https_port tunnel with strict SNI + Pebble issuance root CA!
            https_port = int(ssh_tunnels["https_port"])
            code1, body1, serial1 = _https_get_via_tunnel(https_port, domain, "/index.php", issued_root_local)
            assert code1 == 200 and marker in body1, f"HTTPS :443 probe failed: code={code1} body={body1[:300]}"
            assert serial1, "expected non-empty leaf certificate serial number"

            # Verify HTTP -> HTTPS 301 redirect while exempting /.well-known/acme-challenge/!
            r_redir = requests.get(
                f"{ssh_tunnels['http_url']}/index.php",
                headers={"Host": domain},
                allow_redirects=False,
                timeout=10,
            )
            assert r_redir.status_code == 301 and r_redir.headers.get("Location", "").startswith(f"https://{domain}"), (
                f"expected 301 HTTP->HTTPS redirect, got {r_redir.status_code} {r_redir.headers}"
            )

            # Verify /.well-known/acme-challenge/ is NOT redirected to HTTPS (keeps renewal working!).
            ex_tok = f"qa-exempt-{token}"
            host.run(
                f"sudo -u llstack sh -c 'printf \"exempt-ok\" > /srv/llstack/acme/{ex_tok} && chmod 0644 /srv/llstack/acme/{ex_tok}'"
            )
            try:
                r_ex = requests.get(
                    f"{ssh_tunnels['http_url']}/.well-known/acme-challenge/{ex_tok}",
                    headers={"Host": domain},
                    allow_redirects=False,
                    timeout=10,
                )
                assert r_ex.status_code == 200 and "exempt-ok" in r_ex.text, (
                    f"ACME challenge path was redirected or blocked after SSL enable: {r_ex.status_code} {r_ex.headers}"
                )
            finally:
                host.run(f"rm -f /srv/llstack/acme/{ex_tok}")

            # 2b. Verify encrypted ACME account key persisted in SQLite (enc2:, zero plaintext) and reused across daemon restart!
            acct_py = (
                "import json, sqlite3; "
                "c = sqlite3.connect('/var/lib/llstack/llstack.db'); "
                "rows = c.execute(\"SELECT key, value FROM system_settings WHERE key LIKE 'acme.account_key.v1.%'\").fetchall(); "
                "print(json.dumps(dict(rows)))"
            )
            acct_before = json.loads(host.check_output(f"python3 -c {json.dumps(acct_py)}"))
            assert len(acct_before) == 1, f"expected 1 persisted ACME account key slot, got {acct_before}"
            acct_key_name, acct_ct_before = next(iter(acct_before.items()))
            assert acct_ct_before.startswith("enc2:") and "PRIVATE KEY" not in acct_ct_before, (
                f"ACME account key not encrypted at rest: {acct_key_name}"
            )
            assert host.run("systemctl restart llstack.service").rc == 0
            time.sleep(1.5)
            assert host.service("llstack").is_running, "llstack failed to restart before ACME renewal"

            # 3. Trigger on-demand ACME renewal via POST /api/v1/sites/{id}/ssl/renew and verify Serial Number rotates
            # while reusing the exact persisted ACME account key!
            r_renew = admin_api.request("POST", f"/api/v1/sites/{site_id}/ssl/renew", json={}, timeout=60)
            assert r_renew.status_code == 200, f"ACME renewal failed: {r_renew.status_code} {r_renew.text}"
            acct_after = json.loads(host.check_output(f"python3 -c {json.dumps(acct_py)}"))
            assert acct_after.get(acct_key_name) == acct_ct_before, (
                "ACME account key was unexpectedly regenerated across restart/renewal!"
            )

            # Give LiteHTTPD graceful reload a moment and verify new leaf certificate Serial Number over :443!
            deadline = time.time() + 15
            serial2 = serial1
            body2 = ""
            code2 = 0
            while time.time() < deadline:
                code2, body2, serial2 = _https_get_via_tunnel(https_port, domain, "/index.php", issued_root_local)
                if code2 == 200 and serial2 and serial2 != serial1:
                    break
                time.sleep(0.8)
            assert code2 == 200 and marker in body2, f"HTTPS :443 after renew failed: code={code2} body={body2[:200]}"
            assert serial2 != serial1, f"certificate serial did not rotate after /ssl/renew (still {serial1})"

        assert_zero_selinux_avcs(host, run_start_avc_ts, label="lifecycle-pebble-acme")
    finally:
        if site_id:
            admin_api.request("DELETE", f"/api/v1/sites/{site_id}", timeout=90)
        host.run(f"systemctl stop llstack-qa-pebble-{token}.service >/dev/null 2>&1 || true")
        host.run(
            f"[ -f {cfg_backup} ] && cp -f {cfg_backup} /etc/llstack/llstack.yaml && chown root:llstack /etc/llstack/llstack.yaml && chmod 0640 /etc/llstack/llstack.yaml && rm -f {cfg_backup} || true; "
            f"[ -f {hosts_backup} ] && cp -f {hosts_backup} /etc/hosts && rm -f {hosts_backup} || true; "
            f"restorecon -F /etc/llstack/llstack.yaml /etc/hosts >/dev/null 2>&1 || true; "
            f"rm -rf {pebble_dir} {pebble_bin_host} {api_ca_host}; "
            f"systemctl restart llstack.service || true"
        )
        time.sleep(1.5)
