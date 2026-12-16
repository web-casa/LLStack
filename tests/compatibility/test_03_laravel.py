"""Real-app compatibility payload #3: Official Laravel (Composer, public/ rewrite, MariaDB migrate, API R/W, backup/restore)."""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    assert_zero_selinux_avcs,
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


def test_laravel_composer_migrate_api_and_backup_restore(host, admin_api: PanelAPI, ssh_tunnels):
    """Scaffold official Laravel -> .env & public/ .htaccess rewrite -> artisan migrate -> API DB write/read -> Backup & Restore."""
    token = secrets.token_hex(4)
    domain = f"lar-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]
    php_cli = _find_php_cli(host)
    home = f"/srv/llstack/sites/{sid}/home"
    site_tmp = f"/srv/llstack/sites/{sid}/tmp"

    try:
        # 1. Provision isolated MariaDB database + user + grant via LLStack Panel API.
        db_suffix = "app"
        full_db = f"{sid}_{db_suffix}"
        db_pass = "LarDbQa!" + secrets.token_hex(8)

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

        # 2. Download official composer-stable.phar and scaffold official laravel/laravel strictly as www-<sid>.
        scaffold_cmd = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}"
export HOME="{home}"
export COMPOSER_HOME="{site_tmp}/composer"
mkdir -p "$COMPOSER_HOME"
curl -fsSL --max-time 120 -o "{site_tmp}/composer.phar" https://getcomposer.org/composer-stable.phar
rm -rf "{home}/app"
{php_cli} -d memory_limit=1G "{site_tmp}/composer.phar" create-project --no-interaction --no-progress --prefer-dist laravel/laravel "{home}/app"
rm -f "{site_tmp}/composer.phar"
'"""
        sc_res = host.run(scaffold_cmd)
        assert sc_res.rc == 0, f"Laravel Composer scaffold failed:\n{sc_res.stdout[-1500:]}\n{sc_res.stderr[-1500:]}"
        assert host.file(f"{home}/app/artisan").exists

        # 3. Configure .env for LLStack MariaDB (Unix socket) + root .htaccess forwarding into app/public/.
        env_patch = f"""su -s /bin/sh www-{sid} -c '
set -euo pipefail
cd "{home}/app"
sed -i -E \
  -e "s|^APP_URL=.*|APP_URL=http://{domain}|" \
  -e "s|^#? ?DB_CONNECTION=.*|DB_CONNECTION=mysql|" \
  -e "s|^#? ?DB_HOST=.*|DB_HOST=localhost|" \
  -e "s|^#? ?DB_PORT=.*|DB_PORT=3306|" \
  -e "s|^#? ?DB_DATABASE=.*|DB_DATABASE={full_db}|" \
  -e "s|^#? ?DB_USERNAME=.*|DB_USERNAME={full_db}|" \
  -e "s|^#? ?DB_PASSWORD=.*|DB_PASSWORD={db_pass}|" \
  .env
grep -q "^DB_SOCKET=" .env || echo "DB_SOCKET=/var/lib/mysql/mysql.sock" >> .env
sed -i -E "s|^SESSION_DRIVER=.*|SESSION_DRIVER=file|" .env
sed -i -E "s|^CACHE_STORE=.*|CACHE_STORE=file|" .env
{php_cli} artisan key:generate --force
'"""
        ep_res = host.run(env_patch)
        assert ep_res.rc == 0, f"Laravel .env config failed:\n{ep_res.stdout}\n{ep_res.stderr}"

        # Add a real migration & JSON DB endpoint (/qa-items) into Laravel routes/web.php (CSRF-exempt via simple GET/POST or dedicated route).
        migration_php = """<?php
use Illuminate\\Database\\Migrations\\Migration;
use Illuminate\\Database\\Schema\\Blueprint;
use Illuminate\\Support\\Facades\\Schema;

return new class extends Migration {
    public function up(): void {
        Schema::create('qa_items', function (Blueprint $table) {
            $table->id();
            $table->string('token')->unique();
            $table->timestamps();
        });
    }
    public function down(): void {
        Schema::dropIfExists('qa_items');
    }
};
"""
        routes_append = """
use Illuminate\\Support\\Facades\\DB;
use Illuminate\\Http\\Request;

Route::get('/qa-items', function () {
    return response()->json(['items' => DB::table('qa_items')->pluck('token')]);
});
Route::get('/qa-items/write/{token}', function (string $token) {
    DB::table('qa_items')->updateOrInsert(['token' => $token], ['created_at' => now(), 'updated_at' => now()]);
    return response()->json(['written' => $token]);
});
"""
        root_htaccess = """<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule ^(.*)$ app/public/$1 [L]
</IfModule>
"""
        host.run(
            f"su -s /bin/sh www-{sid} -c \"cat > {home}/app/database/migrations/2026_12_16_000001_create_qa_items_table.php\" <<'EOF_MIG'\n{migration_php}EOF_MIG"
        )
        host.run(
            f"su -s /bin/sh www-{sid} -c \"cat >> {home}/app/routes/web.php\" <<'EOF_RT'\n{routes_append}EOF_RT"
        )
        host.run(
            f"su -s /bin/sh www-{sid} -c \"cat > {home}/.htaccess\" <<'EOF_HT'\n{root_htaccess}EOF_HT"
        )

        # 4. Run real `php artisan migrate --force` against MariaDB!
        mig_res = host.run(f"su -s /bin/sh www-{sid} -c \"cd {home}/app && {php_cli} artisan migrate --force\"")
        assert mig_res.rc == 0, f"php artisan migrate failed:\n{mig_res.stdout}\n{mig_res.stderr}"

        # 5. Live HTTP verification: welcome page + write DB record + read JSON back!
        wait_http_200(http_url, domain, "/", "Laravel", timeout_sec=15)
        marker = f"LLSTACK-LARAVEL-{token}"
        r_wr = wait_http_200(http_url, domain, f"/qa-items/write/{marker}", marker, timeout_sec=15)
        assert r_wr.json().get("written") == marker
        r_rd = wait_http_200(http_url, domain, "/qa-items", marker, timeout_sec=10)
        assert marker in (r_rd.json().get("items") or [])

        # 6. Full encrypted backup -> truncate DB table -> Restore -> verify marker restored!
        bk = run_full_backup_and_wait(admin_api, sid, timeout_sec=240)
        bk_id = bk["id"]

        wipe_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"cd {home}/app && {php_cli} -r 'require \\\"vendor/autoload.php\\\"; "
            f"\\$app = require \\\"bootstrap/app.php\\\"; \\$app->make(Illuminate\\\\Contracts\\\\Console\\\\Kernel::class)->bootstrap(); "
            f"Illuminate\\\\Support\\\\Facades\\\\DB::table(\\\"qa_items\\\")->truncate();'\""
        )
        assert wipe_res.rc == 0, wipe_res.stderr
        r_empty = requests.get(f"{http_url}/qa-items", headers={"Host": domain}, timeout=10)
        assert r_empty.status_code == 200 and marker not in (r_empty.json().get("items") or [])

        r_rest = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/{bk_id}/restore",
            json={"confirm": f"RESTORE-BACKUP-{bk_id}"},
            timeout=240,
        )
        assert r_rest.status_code == 200, f"Laravel restore failed: {r_rest.status_code} {r_rest.text}"
        r_after = wait_http_200(http_url, domain, "/qa-items", marker, timeout_sec=15)
        assert marker in (r_after.json().get("items") or [])
    finally:
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists


def test_compatibility_final_zero_selinux_avcs_and_valid_audit_chain(host, run_start_avc_ts: str):
    """Hard gate: zero SELinux AVC denials across all WordPress, WooCommerce, and Laravel real-app runs."""
    assert_zero_selinux_avcs(host, run_start_avc_ts, label="compatibility")
    av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
    assert av.rc == 0, f"audit-verify failed:\n{av.stdout}\n{av.stderr}"
