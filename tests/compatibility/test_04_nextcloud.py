"""Real-app compatibility payload #4: Official Nextcloud 31 (PHP 8.4, MariaDB, per-site Valkey requirepass, 8 MiB WebDAV SHA-256, .htaccess deny, backup/restore)."""

from __future__ import annotations

import hashlib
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
    run_full_backup_and_wait,
    wait_http_200,
)
from compatibility.conftest import ensure_php_runtime_and_extensions  # noqa: E402

NEXTCLOUD_REQUIRED_EXTS = [
    "ctype",
    "curl",
    "dom",
    "fileinfo",
    "filter",
    "gd",
    "intl",
    "mbstring",
    "openssl",
    "posix",
    "simplexml",
    "xmlreader",
    "xmlwriter",
    "zip",
    "pdo_mysql",
    "redis",
]


def test_nextcloud_31_valkey_webdav_and_backup_restore(host, admin_api: PanelAPI, ssh_tunnels):
    """Install official Nextcloud 31 on PHP 8.4 + MariaDB + Valkey (requirepass) -> 8 MiB WebDAV SHA-256 -> .htaccess protect -> Backup/Delete/Restore."""
    avc_ts = capture_avc_start_ts(host)
    php_cli = ensure_php_runtime_and_extensions(host, "8.4", NEXTCLOUD_REQUIRED_EXTS)
    # Ensure bzip2 is present for extracting official Nextcloud .tar.bz2 archive.
    bz = host.run("command -v bzip2 >/dev/null 2>&1 || dnf -y install bzip2")
    assert bz.rc == 0, f"failed to ensure bzip2: {bz.stdout}\n{bz.stderr}"

    token = secrets.token_hex(4)
    domain = f"nc-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.4")
    http_url = ssh_tunnels["http_url"]
    home = f"/srv/llstack/sites/{sid}/home"
    site_tmp = f"/srv/llstack/sites/{sid}/tmp"
    nc_admin_user = "ncadmin"
    nc_admin_pass = "NcQaPass!" + secrets.token_hex(6)

    try:
        # 1. Provision isolated MariaDB database + user + grant via Panel API.
        db_suffix = "nc"
        full_db = f"{sid}_{db_suffix}"
        db_pass = "NcDbQa!" + secrets.token_hex(8)

        r_db = admin_api.request("POST", f"/api/v1/sites/{sid}/databases", json={"name": db_suffix, "engine": "mariadb"})
        assert r_db.status_code in (200, 201), f"create DB failed: {r_db.status_code} {r_db.text}"

        r_du = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/db-users",
            json={"username": db_suffix, "password": db_pass, "engine": "mariadb"},
        )
        assert r_du.status_code in (200, 201), f"create DB user failed: {r_du.status_code} {r_du.text}"

        r_gr = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/db-grant",
            json={"database": full_db, "username": full_db},
        )
        assert r_gr.status_code in (200, 201), f"grant DB failed: {r_gr.status_code} {r_gr.text}"

        # 2. Enable per-site isolated Valkey instance and capture Unix socket + requirepass secret.
        r_red = admin_api.request("POST", f"/api/v1/sites/{sid}/redis", json={"max_memory_mb": 64})
        assert r_red.status_code == 200, f"enable per-site redis failed: {r_red.status_code} {r_red.text}"
        red_data = r_red.json()
        redis_sock = red_data.get("socket_path", "")
        redis_pass = red_data.get("password", "")
        assert redis_sock and redis_pass, f"missing socket_path or password in redis response: {red_data}"

        # 3. Download & extract official Nextcloud 31 strictly as www-<sid> (cached in /var/tmp/llstack-qa-cache if re-run).
        cache_tar = "/var/tmp/llstack-qa-nextcloud-31.tar.bz2"
        dl = host.run(
            f"test -s '{cache_tar}' || curl -fsSL -C - --retry 3 --max-time 600 -o '{cache_tar}.part' "
            "https://download.nextcloud.com/server/releases/latest-31.tar.bz2 "
            f"&& (test -s '{cache_tar}' || mv '{cache_tar}.part' '{cache_tar}') && chmod 0644 '{cache_tar}'"
        )
        assert dl.rc == 0, f"Nextcloud 31 download failed:\n{dl.stdout}\n{dl.stderr}"

        install_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
rm -rf "{home}/index.php" "{home}/index.html"
tar -xjf "{cache_tar}" --strip-components=1 -C "{home}"
mkdir -p "{home}/data" "{site_tmp}/nc-tmp"
chmod 0750 "{home}/data"
{php_cli} -d memory_limit=512M "{home}/occ" maintenance:install \
  --database=mysql \
  --database-name="{full_db}" \
  --database-user="{full_db}" \
  --database-pass="{db_pass}" \
  --database-host="localhost:/var/lib/mysql/mysql.sock" \
  --admin-user="{nc_admin_user}" \
  --admin-pass="{nc_admin_pass}" \
  --data-dir="{home}/data"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set trusted_domains 0 --value="{domain}"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set trusted_domains 1 --value="localhost"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set tempdirectory --value="{site_tmp}/nc-tmp"
# Configure Redis socket + port=0 + requirepass BEFORE activating memcache.local/locking!
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set redis host --value="{redis_sock}"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set redis port --type=integer --value=0
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set redis password --value="{redis_pass}"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set filelocking.enabled --type=boolean --value=true
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set memcache.local --value="\\OC\\Memcache\\Redis"
{php_cli} -d memory_limit=512M "{home}/occ" config:system:set memcache.locking --value="\\OC\\Memcache\\Redis"
'"""
        inst_res = host.run(install_cmd)
        assert inst_res.rc == 0, f"Nextcloud 31 occ install failed:\n{inst_res.stdout[-2000:]}\n{inst_res.stderr[-2000:]}"

        # Ensure LiteHTTPD reloads/picks up the freshly extracted Nextcloud .htaccess.
        r_status = wait_http_200(http_url, domain, "/status.php", '"installed":true', timeout_sec=25)
        st_json = r_status.json()
        assert st_json.get("installed") is True and st_json.get("maintenance") is False, f"unexpected status.php: {st_json}"
        assert str(st_json.get("versionstring", "")).startswith("31."), f"expected Nextcloud 31.x, got {st_json}"

        # 4. Verify sensitive path protection (/config/config.php blocked via .htaccess 403/404;
        # /data/ is 0750 www-<sid>:www-<sid> AND has .htaccess deny so lshttpd nobody fails closed with 403/404/500 and zero leak).
        r_cfg = requests.get(f"{http_url}/config/config.php", headers={"Host": domain}, allow_redirects=False, timeout=10)
        assert r_cfg.status_code in (401, 403, 404) and db_pass not in r_cfg.text, (
            f"Nextcloud /config/config.php was NOT blocked (status={r_cfg.status_code}): {r_cfg.text[:200]}"
        )
        r_data = requests.get(f"{http_url}/data/", headers={"Host": domain}, allow_redirects=False, timeout=10)
        assert r_data.status_code in (401, 403, 404, 500) and nc_admin_user not in r_data.text and "nextcloud.log" not in r_data.text, (
            f"Nextcloud /data/ was NOT blocked (status={r_data.status_code}): {r_data.text[:200]}"
        )

        # 5. WebDAV 8 MiB upload + download + exact SHA-256 verification (verifies large body streaming, PHP memory/upload, Valkey locking).
        payload_bytes = (f"LLSTACK-NC31-{token}-".encode("ascii") * (8 * 1024 * 1024 // 22 + 1))[: 8 * 1024 * 1024]
        expected_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        dav_path = f"/remote.php/dav/files/{nc_admin_user}/qa-payload-8m-{token}.bin"

        r_put = requests.put(
            f"{http_url}{dav_path}",
            headers={"Host": domain},
            auth=(nc_admin_user, nc_admin_pass),
            data=payload_bytes,
            timeout=120,
        )
        assert r_put.status_code in (200, 201, 204), f"WebDAV 8 MiB PUT failed: {r_put.status_code} {r_put.text[:400]}"

        r_get = requests.get(
            f"{http_url}{dav_path}",
            headers={"Host": domain},
            auth=(nc_admin_user, nc_admin_pass),
            timeout=120,
        )
        assert r_get.status_code == 200, f"WebDAV 8 MiB GET failed: {r_get.status_code}"
        assert len(r_get.content) == len(payload_bytes), f"size mismatch: got {len(r_get.content)}, want {len(payload_bytes)}"
        assert hashlib.sha256(r_get.content).hexdigest() == expected_sha256, "WebDAV 8 MiB SHA-256 mismatch!"

        # Verify Valkey socket actually holds Nextcloud cache/lock keys (proves requirepass auth worked end-to-end).
        redis_cli = "valkey-cli" if host.run("command -v valkey-cli").rc == 0 else "redis-cli"
        dbsize_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"REDISCLI_AUTH='{redis_pass}' {redis_cli} -s '{redis_sock}' DBSIZE\""
        )
        assert dbsize_res.rc == 0, f"valkey DBSIZE check failed: {dbsize_res.stderr}"
        # Output is "(integer) N" or "N"
        digits = "".join(ch for ch in dbsize_res.stdout if ch.isdigit())
        assert digits and int(digits) > 0, f"expected Nextcloud to write keys to per-site Valkey, got: {dbsize_res.stdout!r}"

        # 6. Full encrypted backup -> WebDAV DELETE -> Verify 404 -> Restore -> Verify identical 8 MiB SHA-256!
        bk = run_full_backup_and_wait(admin_api, sid, timeout_sec=300)
        bk_id = bk["id"]

        r_del = requests.delete(
            f"{http_url}{dav_path}",
            headers={"Host": domain},
            auth=(nc_admin_user, nc_admin_pass),
            timeout=30,
        )
        assert r_del.status_code in (200, 204), f"WebDAV DELETE failed: {r_del.status_code}"
        r_gone = requests.get(
            f"{http_url}{dav_path}",
            headers={"Host": domain},
            auth=(nc_admin_user, nc_admin_pass),
            timeout=15,
        )
        assert r_gone.status_code == 404, f"expected 404 after WebDAV DELETE, got {r_gone.status_code}"

        r_rest = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/{bk_id}/restore",
            json={"confirm": f"RESTORE-BACKUP-{bk_id}"},
            timeout=300,
        )
        assert r_rest.status_code == 200, f"Nextcloud restore failed: {r_rest.status_code} {r_rest.text}"

        # Flush Valkey cache so Nextcloud reads restored metadata cleanly.
        host.run(f"su -s /bin/sh www-{sid} -c \"REDISCLI_AUTH='{redis_pass}' {redis_cli} -s '{redis_sock}' FLUSHALL\"")

        r_after = requests.get(
            f"{http_url}{dav_path}",
            headers={"Host": domain},
            auth=(nc_admin_user, nc_admin_pass),
            timeout=120,
        )
        assert r_after.status_code == 200, f"WebDAV GET after restore failed: {r_after.status_code} {r_after.text[:300]}"
        assert hashlib.sha256(r_after.content).hexdigest() == expected_sha256, "Restored 8 MiB WebDAV SHA-256 mismatch!"

        assert_zero_selinux_avcs(host, avc_ts, label="compat-nextcloud31")
    finally:
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists
