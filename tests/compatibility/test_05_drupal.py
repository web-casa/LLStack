"""Real-app compatibility payload #5: Official Drupal 11 (PHP 8.4, Composer, MariaDB, Clean URLs, content R/W, backup/restore)."""

from __future__ import annotations

import base64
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

DRUPAL_REQUIRED_EXTS = [
    "ctype",
    "curl",
    "dom",
    "fileinfo",
    "filter",
    "gd",
    "mbstring",
    "openssl",
    "pdo_mysql",
    "simplexml",
    "xml",
    "zlib",
]


def test_drupal_11_clean_urls_node_rw_and_backup_restore(host, admin_api: PanelAPI, ssh_tunnels):
    """Install official Drupal 11 on PHP 8.4 + MariaDB via Composer + Drush -> Clean URLs -> Create/Read Article -> Backup/Delete/Restore."""
    avc_ts = capture_avc_start_ts(host)
    php_cli = ensure_php_runtime_and_extensions(host, "8.4", DRUPAL_REQUIRED_EXTS)

    token = secrets.token_hex(4)
    domain = f"drup-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.4")
    http_url = ssh_tunnels["http_url"]
    home = f"/srv/llstack/sites/{sid}/home"
    site_tmp = f"/srv/llstack/sites/{sid}/tmp"
    dr_admin_pass = "DrupQaPass!" + secrets.token_hex(6)

    try:
        # 1. Provision isolated MariaDB database + user + grant via LLStack Panel API.
        db_suffix = "drup"
        full_db = f"{sid}_{db_suffix}"
        db_pass = "DrupDbQa!" + secrets.token_hex(8)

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

        # 2. Scaffold official Drupal 11 (`drupal/legacy-project:^11` — official panel/docroot-root template)
        # + Drush strictly as www-<sid> directly in {home}.
        scaffold_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}"
export HOME="{home}"
export COMPOSER_HOME="{site_tmp}/composer"
mkdir -p "$COMPOSER_HOME"
curl -fsSL --max-time 120 -o "{site_tmp}/composer.phar" https://getcomposer.org/composer-stable.phar
find "{home}" -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +
{php_cli} -d memory_limit=1G "{site_tmp}/composer.phar" create-project --no-interaction --no-progress --prefer-dist drupal/legacy-project:^11 "{home}"
cd "{home}"
{php_cli} -d memory_limit=1G "{site_tmp}/composer.phar" require --no-interaction --no-progress drush/drush:^13
rm -f "{site_tmp}/composer.phar"
'"""
        sc_res = host.run(scaffold_cmd)
        assert sc_res.rc == 0, f"Drupal 11 Composer scaffold failed:\n{sc_res.stdout[-2000:]}\n{sc_res.stderr[-2000:]}"

        # 3. Install Drupal 11 standard profile via Drush over MariaDB Unix socket using official unmodified .htaccess.
        install_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush site:install standard \
  --db-url="mysql://{full_db}:{db_pass}@localhost/{full_db}?unix_socket=/var/lib/mysql/mysql.sock" \
  --site-name="LLStack Drupal11 QA {token}" \
  --account-name="admin" \
  --account-pass="{dr_admin_pass}" \
  --yes
chmod 0644 "{home}/sites/default/settings.php"
printf "\\n" >> "{home}/sites/default/settings.php"
printf "%s" "JHNldHRpbmdzWyd0cnVzdGVkX2hvc3RfcGF0dGVybnMnXSA9IFsnXi4qJCddOwo=" | base64 -d >> "{home}/sites/default/settings.php"
chmod 0444 "{home}/sites/default/settings.php"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush pm:install node path -y || true
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush role:perm:add anonymous "access content" || true
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush cache:rebuild
'"""
        inst_res = host.run(install_cmd)
        assert inst_res.rc == 0, f"Drupal 11 drush site:install failed:\n{inst_res.stdout[-2000:]}\n{inst_res.stderr[-2000:]}"

        # Verify Clean URL /user/login over LiteHTTPD `:80` + sensitive settings.php & composer.json are NOT downloadable.
        wait_http_200(http_url, domain, "/user/login", f"LLStack Drupal11 QA {token}", timeout_sec=20)
        r_sens = requests.get(
            f"{http_url}/sites/default/settings.php",
            headers={"Host": domain},
            allow_redirects=False,
            timeout=10,
        )
        assert "db_pass" not in r_sens.text and db_pass not in r_sens.text, "Drupal settings.php leaked credentials!"
        r_vend = requests.get(
            f"{http_url}/composer.json",
            headers={"Host": domain},
            allow_redirects=False,
            timeout=10,
        )
        assert r_vend.status_code in (403, 404), f"Drupal composer.json was not blocked by .htaccess: {r_vend.status_code}"

        # 4. Create a published Article node via Drush php:script (base64-encoded to avoid shell quoting hazards),
        # point frontpage at it, and verify both `/` and Clean URL `/qa-drupal-article` return 200 OK with marker.
        marker = f"LLSTACK-DRUPAL11-MARKER-{token}"
        create_php = (
            "<?php\n"
            "if (!\\Drupal\\node\\Entity\\NodeType::load('article')) {\n"
            "  \\Drupal\\node\\Entity\\NodeType::create(['type' => 'article', 'name' => 'Article'])->save();\n"
            "}\n"
            "$node = \\Drupal\\node\\Entity\\Node::create([\n"
            "  'type' => 'article',\n"
            f"  'title' => 'QA Article {token} {marker}',\n"
            "  'status' => 1,\n"
            "  'path' => ['alias' => '/qa-drupal-article'],\n"
            "]);\n"
            "if ($node->hasField('body')) {\n"
            f"  $node->set('body', ['value' => '{marker}', 'format' => 'plain_text']);\n"
            "}\n"
            "$node->save();\n"
            "echo $node->id();\n"
        )
        create_b64 = base64.b64encode(create_php.encode("utf-8")).decode("ascii")
        create_node_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}"
printf "%s" "{create_b64}" | base64 -d > "{site_tmp}/create_node.php"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush php:script "{site_tmp}/create_node.php"
rm -f "{site_tmp}/create_node.php"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush config:set system.site page.front /qa-drupal-article -y
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush cache:rebuild
'"""
        cn_res = host.run(create_node_cmd)
        assert cn_res.rc == 0, f"create Drupal node failed:\n{cn_res.stdout}\n{cn_res.stderr}"
        wait_http_200(http_url, domain, "/", marker, timeout_sec=20)
        wait_http_200(http_url, domain, "/qa-drupal-article", marker, timeout_sec=20)

        # 5. Full encrypted backup -> delete node -> confirm 404 -> Restore -> verify Clean URL returns 200 OK with marker!
        bk = run_full_backup_and_wait(admin_api, sid, timeout_sec=240)
        bk_id = bk["id"]

        del_php = (
            "<?php\n"
            "$storage = \\Drupal::entityTypeManager()->getStorage('node');\n"
            "$nodes = $storage->loadMultiple();\n"
            "$storage->delete($nodes);\n"
        )
        del_b64 = base64.b64encode(del_php.encode("utf-8")).decode("ascii")
        del_node_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}"
printf "%s" "{del_b64}" | base64 -d > "{site_tmp}/del_node.php"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush php:script "{site_tmp}/del_node.php"
rm -f "{site_tmp}/del_node.php"
PATH="$(dirname "{php_cli}"):$PATH" ./vendor/bin/drush cache:rebuild
'"""
        dn_res = host.run(del_node_cmd)
        assert dn_res.rc == 0, f"delete Drupal node failed: {dn_res.stderr}"

        r_gone = requests.get(f"{http_url}/qa-drupal-article", headers={"Host": domain}, timeout=15)
        assert r_gone.status_code == 404, f"expected 404 after node delete, got {r_gone.status_code}"

        r_rest = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/{bk_id}/restore",
            json={"confirm": f"RESTORE-BACKUP-{bk_id}"},
            timeout=240,
        )
        assert r_rest.status_code == 200, f"Drupal restore failed: {r_rest.status_code} {r_rest.text}"

        # Clear Drupal render cache after DB restore & verify restored Clean URL.
        host.run(
            f"su -s /bin/sh www-{sid} -c \"cd {home} && PATH=\\\"$(dirname '{php_cli}'):\\$PATH\\\" ./vendor/bin/drush cache:rebuild\""
        )
        wait_http_200(http_url, domain, "/qa-drupal-article", marker, timeout_sec=20)

        assert_zero_selinux_avcs(host, avc_ts, label="compat-drupal11")
    finally:
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists
