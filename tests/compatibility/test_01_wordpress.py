"""Real-app compatibility payload #1: Official WordPress full lifecycle on EL9/EL10 SELinux Enforcing."""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    create_php_site,
    run_full_backup_and_wait,
    wait_http_200,
)


def _find_php_cli(host) -> str:
    for candidate in (
        "/opt/remi/php85/root/usr/bin/php",
        "/opt/remi/php84/root/usr/bin/php",
        "/opt/remi/php83/root/usr/bin/php",
        "/usr/bin/php",
    ):
        if host.file(candidate).exists:
            return candidate
    raise AssertionError("No PHP CLI binary found on guest")


def test_wordpress_full_lifecycle(host, admin_api: PanelAPI, ssh_tunnels):
    """Install official WordPress -> DB/permalink post write -> WP Toolkit scan & harden -> Redis -> Backup/Restore -> Uninstall."""
    token = secrets.token_hex(4)
    domain = f"wp-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]
    php_cli = _find_php_cli(host)

    try:
        # 1. 1-Click official WordPress install via panel API (exercises sandboxed llstack-priv tar_extract!).
        r_inst = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/wordpress/install",
            json={"language": "en", "table_prefix": "ll_"},
            timeout=180,
        )
        assert r_inst.status_code == 200, f"WordPress 1-click install failed: {r_inst.status_code} {r_inst.text}"
        wp_info = r_inst.json()
        assert wp_info.get("db_name") == f"{sid}_wp", wp_info

        # Verify ownership & hardening on wp-config.php (must belong to www-<sid>, never root!).
        wp_cfg = host.file(f"/srv/llstack/sites/{sid}/home/wp-config.php")
        assert wp_cfg.exists and wp_cfg.user == f"www-{sid}", f"wp-config.php owner mismatch: {wp_cfg.user}"
        assert (wp_cfg.mode & 0o007) == 0, f"wp-config.php must not be world-readable (mode={oct(wp_cfg.mode)})"

        # 2. Complete real WordPress installation via live HTTP POST to /wp-admin/install.php?step=2!
        wait_http_200(http_url, domain, "/wp-admin/install.php", "WordPress", timeout_sec=25)
        wp_admin_pass = "WpQaPass!" + secrets.token_hex(6)
        blog_title = f"LLStack WP QA {token}"
        r_setup = requests.post(
            f"{http_url}/wp-admin/install.php?step=2",
            headers={"Host": domain},
            data={
                "weblog_title": blog_title,
                "user_name": "wpqaadmin",
                "admin_password": wp_admin_pass,
                "admin_password2": wp_admin_pass,
                "admin_email": f"qa-{token}@llstack.test",
                "blog_public": "1",
                "Submit": "Install WordPress",
                "language": "",
            },
            timeout=30,
        )
        assert r_setup.status_code == 200, f"WP install step=2 failed: {r_setup.status_code} {r_setup.text[:400]}"
        wait_http_200(http_url, domain, "/", blog_title, timeout_sec=15)

        # 3. Publish a real post + enable pretty permalinks (.htaccess rewrite) as www-<sid>.
        post_marker = f"LLSTACK-WP-POST-MARKER-{token}"
        post_slug = f"qa-post-{token}"
        wp_seed_php = f"""<?php
$_SERVER['HTTP_HOST'] = '{domain}';
$_SERVER['REQUEST_URI'] = '/';
require '/srv/llstack/sites/{sid}/home/wp-load.php';
update_option('permalink_structure', '/%postname%/');
$pid = wp_insert_post([
    'post_title'   => 'QA Real Post {token}',
    'post_name'    => '{post_slug}',
    'post_content' => 'Verified body: {post_marker}',
    'post_status'  => 'publish',
    'post_author'  => 1,
], true);
if (is_wp_error($pid)) {{ fwrite(STDERR, $pid->get_error_message()); exit(1); }}
global $wp_rewrite;
$wp_rewrite->set_permalink_structure('/%postname%/');
$wp_rewrite->flush_rules(true);
echo "POST_ID=" . $pid . "\\n";
"""
        seed_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"{php_cli} -d error_reporting=E_ERROR\" <<'EOF_PHP'\n{wp_seed_php}\nEOF_PHP"
        )
        assert seed_res.rc == 0 and "POST_ID=" in seed_res.stdout, f"WP post seed failed: {seed_res.stdout}\n{seed_res.stderr}"

        # Ensure standard WordPress .htaccess front-controller exists and verify pretty permalink works via LiteHTTPD!
        htaccess = (
            "# BEGIN WordPress\n"
            "<IfModule mod_rewrite.c>\n"
            "RewriteEngine On\n"
            "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n"
            "RewriteBase /\n"
            "RewriteRule ^index\\.php$ - [L]\n"
            "RewriteCond %{REQUEST_FILENAME} !-f\n"
            "RewriteCond %{REQUEST_FILENAME} !-d\n"
            "RewriteRule . /index.php [L]\n"
            "</IfModule>\n"
            "# END WordPress\n"
        )
        host.run(
            f"su -s /bin/sh www-{sid} -c \"cat > /srv/llstack/sites/{sid}/home/.htaccess\" <<'EOF_HT'\n{htaccess}EOF_HT"
        )
        r_post = wait_http_200(http_url, domain, f"/{post_slug}/", post_marker, timeout_sec=15)
        assert post_marker in r_post.text

        # 4. WP Toolkit scan, security-scan, and hardening!
        r_scan = admin_api.request("POST", f"/api/v1/sites/{sid}/wordpress/scan", json={})
        assert r_scan.status_code == 200, f"WP scan failed: {r_scan.status_code} {r_scan.text}"
        scan_data = r_scan.json()
        assert scan_data.get("detected") is True, f"WP Toolkit did not detect WordPress: {scan_data}"

        r_sec = admin_api.request("POST", f"/api/v1/sites/{sid}/wordpress/security-scan", json={})
        assert r_sec.status_code == 200, f"WP security-scan failed: {r_sec.status_code} {r_sec.text}"

        r_harden = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/wordpress/harden",
            json={
                "actions": [
                    "wp_config_perms",
                    "disallow_file_edit",
                    "disable_wp_debug",
                    "remove_readme",
                    "htaccess_hardening",
                    "uploads_no_php",
                ]
            },
        )
        assert r_harden.status_code == 200, f"WP harden failed: {r_harden.status_code} {r_harden.text}"

        # Hardened WordPress MUST block direct access to wp-config.php and xmlrpc.php while keeping post 200 OK!
        r_cfg_http = requests.get(f"{http_url}/wp-config.php", headers={"Host": domain}, timeout=10)
        assert r_cfg_http.status_code in (403, 404), f"wp-config.php not protected: {r_cfg_http.status_code}"
        r_xmlrpc = requests.post(f"{http_url}/xmlrpc.php", headers={"Host": domain}, data="<methodCall/>", timeout=10)
        assert r_xmlrpc.status_code in (403, 404), f"xmlrpc.php not blocked after hardening: {r_xmlrpc.status_code}"
        wait_http_200(http_url, domain, f"/{post_slug}/", post_marker, timeout_sec=10)

        # 5. Per-User Valkey/Redis + WP Redis cache wiring.
        r_redis = admin_api.request("POST", f"/api/v1/sites/{sid}/redis", json={"max_memory_mb": 64})
        assert r_redis.status_code == 200, f"enable per-user redis failed: {r_redis.status_code} {r_redis.text}"
        r_wpredis = admin_api.request("POST", f"/api/v1/sites/{sid}/wordpress/redis-cache", json={})
        assert r_wpredis.status_code == 200, f"WP redis-cache wire failed: {r_wpredis.status_code} {r_wpredis.text}"
        assert r_wpredis.json().get("configured") is True, r_wpredis.text
        wait_http_200(http_url, domain, f"/{post_slug}/", post_marker, timeout_sec=10)

        # 6. Full encrypted + Ed25519-signed backup -> corrupt live post & media file -> real Restore -> verify recovery!
        media_rel = f"wp-content/uploads/qa-media-{token}.txt"
        media_body = f"MEDIA-INTACT-{token}\n"
        host.run(
            f"su -s /bin/sh www-{sid} -c \"mkdir -p /srv/llstack/sites/{sid}/home/wp-content/uploads "
            f"&& printf '%s' '{media_body}' > /srv/llstack/sites/{sid}/home/{media_rel}\""
        )
        bk = run_full_backup_and_wait(admin_api, sid, timeout_sec=180)
        bk_id = bk["id"]

        # Mutate BOTH database (delete post content) AND file on disk!
        host.run(f"su -s /bin/sh www-{sid} -c \"printf 'CORRUPTED' > /srv/llstack/sites/{sid}/home/{media_rel}\"")
        corrupt_php = f"""<?php
require '/srv/llstack/sites/{sid}/home/wp-load.php';
global $wpdb;
$wpdb->query("UPDATE ll_posts SET post_content = 'WIPED' WHERE post_name = '{post_slug}'");
"""
        c_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"{php_cli} -d error_reporting=E_ERROR\" <<'EOF_PHP'\n{corrupt_php}\nEOF_PHP"
        )
        assert c_res.rc == 0, c_res.stderr
        r_wiped = requests.get(f"{http_url}/{post_slug}/", headers={"Host": domain}, timeout=10)
        assert post_marker not in r_wiped.text, "Expected post marker to be wiped prior to restore"

        # Trigger full restore!
        r_rest = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/{bk_id}/restore",
            json={"confirm": f"RESTORE-BACKUP-{bk_id}"},
            timeout=180,
        )
        assert r_rest.status_code == 200, f"WP full restore failed: {r_rest.status_code} {r_rest.text}"
        rest_data = r_rest.json()
        assert rest_data.get("files_restored") is True and rest_data.get("files_count", 0) > 500, rest_data
        assert f"{sid}_wp" in (rest_data.get("dbs_restored") or []), rest_data

        # Verify BOTH DB post AND media file are 100% restored and served live!
        wait_http_200(http_url, domain, f"/{post_slug}/", post_marker, timeout_sec=15)
        r_media = wait_http_200(http_url, domain, f"/{media_rel}", f"MEDIA-INTACT-{token}", timeout_sec=10)
        assert media_body.strip() in r_media.text
    finally:
        r_del = admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        assert r_del.status_code in (200, 204, 404), f"cleanup delete site {sid} failed: {r_del.status_code} {r_del.text}"
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists, f"Linux user www-{sid} was not removed on uninstall!"
