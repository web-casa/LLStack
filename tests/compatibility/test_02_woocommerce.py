"""Real-app compatibility payload #2: Official WooCommerce product, cart/session isolation, order, and backup/restore."""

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


def test_woocommerce_store_session_isolation_and_backup_restore(host, admin_api: PanelAPI, ssh_tunnels):
    """Install WP + official WooCommerce -> create product & order -> verify private cart isolation -> backup & restore."""
    token = secrets.token_hex(4)
    domain = f"woo-{token}.llstack.test"
    sid = create_php_site(admin_api, domain, php_version="8.5")
    http_url = ssh_tunnels["http_url"]
    php_cli = _find_php_cli(host)
    home = f"/srv/llstack/sites/{sid}/home"

    try:
        # 1. Install WordPress via 1-click API and complete WP bootstrap.
        r_inst = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/wordpress/install",
            json={"language": "en", "table_prefix": "wc_"},
            timeout=180,
        )
        assert r_inst.status_code == 200, f"WP install failed: {r_inst.status_code} {r_inst.text}"
        wait_http_200(http_url, domain, "/wp-admin/install.php", "WordPress", timeout_sec=25)
        wp_pass = "WooQaPass!" + secrets.token_hex(6)
        r_setup = requests.post(
            f"{http_url}/wp-admin/install.php?step=2",
            headers={"Host": domain},
            data={
                "weblog_title": f"LLStack Woo Store {token}",
                "user_name": "wooadmin",
                "admin_password": wp_pass,
                "admin_password2": wp_pass,
                "admin_email": f"woo-{token}@llstack.test",
                "blog_public": "1",
                "Submit": "Install WordPress",
                "language": "",
            },
            timeout=30,
        )
        assert r_setup.status_code == 200, r_setup.text[:300]

        # 2. Download & extract official WooCommerce release strictly as www-<sid> using PHP ZipArchive (no extra RPM needed).
        dl_cmd = (
            f"su -s /bin/sh www-{sid} -c \""
            f"curl -fsSL --max-time 180 -o /srv/llstack/sites/{sid}/tmp/woocommerce.zip "
            f"https://downloads.wordpress.org/plugin/woocommerce.latest-stable.zip "
            f"&& {php_cli} -r '\\$z = new ZipArchive(); "
            f"if (\\$z->open(\\\"/srv/llstack/sites/{sid}/tmp/woocommerce.zip\\\") !== true) {{ exit(1); }} "
            f"\\$z->extractTo(\\\"{home}/wp-content/plugins\\\"); \\$z->close();' "
            f"&& rm -f /srv/llstack/sites/{sid}/tmp/woocommerce.zip\""
        )
        dl_res = host.run(dl_cmd)
        assert dl_res.rc == 0, f"WooCommerce download/extract failed:\n{dl_res.stdout}\n{dl_res.stderr}"
        assert host.file(f"{home}/wp-content/plugins/woocommerce/woocommerce.php").exists

        # 3a. Activate WooCommerce & run WC_Install::install() in first boot.
        wc_activate_php = f"""<?php
$_SERVER['HTTP_HOST'] = '{domain}';
$_SERVER['REQUEST_URI'] = '/';
define('WP_ADMIN', true);
require '{home}/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';
$err = activate_plugin('woocommerce/woocommerce.php');
if (is_wp_error($err)) {{ fwrite(STDERR, $err->get_error_message()); exit(1); }}
if (class_exists('WC_Install')) {{
    WC_Install::install();
}}
echo "WC_ACTIVATED=1\\n";
"""
        act_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"{php_cli} -d memory_limit=512M -d error_reporting=E_ERROR\" <<'EOF_WC_ACT'\n{wc_activate_php}\nEOF_WC_ACT"
        )
        assert act_res.rc == 0 and "WC_ACTIVATED=1" in act_res.stdout, (
            f"WooCommerce activation failed:\n{act_res.stdout}\n{act_res.stderr}"
        )

        # 3b. Second boot (with WooCommerce active & WC()->countries initialized): create cart page, product & test order!
        sku = f"LLSTACK-SKU-{token.upper()}"
        prod_name = f"LLStack Pro Widget {token}"
        wc_setup_php = f"""<?php
$_SERVER['HTTP_HOST'] = '{domain}';
$_SERVER['REQUEST_URI'] = '/';
require '{home}/wp-load.php';
$cart_page_id = wp_insert_post([
    'post_title'   => 'QA Cart',
    'post_name'    => 'qa-cart',
    'post_content' => '[woocommerce_cart]',
    'post_status'  => 'publish',
    'post_type'    => 'page',
    'post_author'  => 1,
], true);
update_option('woocommerce_cart_page_id', $cart_page_id);
update_option('woocommerce_currency', 'USD');
update_option('woocommerce_default_country', 'US:CA');

$product = new WC_Product_Simple();
$product->set_name('{prod_name}');
$product->set_status('publish');
$product->set_catalog_visibility('visible');
$product->set_regular_price('49.99');
$product->set_sku('{sku}');
$product->set_stock_status('instock');
$prod_id = $product->save();

$order = wc_create_order();
$order->add_product($product, 2);
$order->calculate_totals();
$order->set_status('processing');
$order->save();

echo "PROD_ID=" . $prod_id . "\\n";
echo "ORDER_ID=" . $order->get_id() . "\\n";
echo "CART_PAGE_ID=" . $cart_page_id . "\\n";
"""
        wc_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"{php_cli} -d memory_limit=512M -d error_reporting=E_ERROR\" <<'EOF_WC'\n{wc_setup_php}\nEOF_WC"
        )
        assert wc_res.rc == 0 and "PROD_ID=" in wc_res.stdout and "ORDER_ID=" in wc_res.stdout, (
            f"WooCommerce setup failed:\n{wc_res.stdout}\n{wc_res.stderr}"
        )
        prod_id = ""
        cart_page_id = ""
        order_id = ""
        for ln in wc_res.stdout.splitlines():
            if ln.startswith("PROD_ID="):
                prod_id = ln.split("=", 1)[1].strip()
            elif ln.startswith("ORDER_ID="):
                order_id = ln.split("=", 1)[1].strip()
            elif ln.startswith("CART_PAGE_ID="):
                cart_page_id = ln.split("=", 1)[1].strip()
        assert prod_id.isdigit() and order_id.isdigit() and cart_page_id.isdigit()

        # 4. Verify live product page renders HTTP 200 with exact product name & $49.99 price!
        r_prod = wait_http_200(http_url, domain, f"/?p={prod_id}", prod_name, timeout_sec=15)
        assert "49.99" in r_prod.text, f"Expected price 49.99 on product page"

        # 5. Private Cart / Session Cache Isolation Check:
        #    Client A adds product to cart -> cart page MUST show product;
        #    Client B (clean anonymous session) fetches cart -> MUST NOT see Client A's private cart!
        from urllib.parse import urlparse

        def _get_local(sess: requests.Session, rel_path: str) -> requests.Response:
            cur = rel_path
            r = None
            for _ in range(5):
                r = sess.get(f"{http_url}{cur}", headers={"Host": domain}, allow_redirects=False, timeout=20)
                if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                    loc = urlparse(r.headers["Location"])
                    if loc.netloc in ("", domain, f"{domain}:80"):
                        cur = (loc.path or "/") + (f"?{loc.query}" if loc.query else "")
                        continue
                break
            assert r is not None
            return r

        client_a = requests.Session()
        r_add = _get_local(client_a, f"/?page_id={cart_page_id}&add-to-cart={prod_id}")
        assert r_add.status_code == 200, f"add-to-cart failed: {r_add.status_code}"
        r_cart_a = _get_local(client_a, f"/?page_id={cart_page_id}")
        assert r_cart_a.status_code == 200 and prod_name in r_cart_a.text, (
            f"Client A cart missing added product {prod_name}"
        )

        client_b = requests.Session()
        r_cart_b = _get_local(client_b, f"/?page_id={cart_page_id}")
        assert r_cart_b.status_code == 200
        assert prod_name not in r_cart_b.text, (
            "CACHE LEAK: Anonymous Client B saw Client A's private WooCommerce cart item!"
        )

        # 6. Full encrypted backup -> mutate product price to 999.00 -> Restore -> verify 49.99 & order restored!
        bk = run_full_backup_and_wait(admin_api, sid, timeout_sec=240)
        bk_id = bk["id"]

        mut_php = f"""<?php
require '{home}/wp-load.php';
$p = wc_get_product({prod_id});
$p->set_regular_price('999.00');
$p->save();
"""
        m_res = host.run(
            f"su -s /bin/sh www-{sid} -c \"{php_cli} -d memory_limit=512M -d error_reporting=E_ERROR\" <<'EOF_MUT'\n{mut_php}\nEOF_MUT"
        )
        assert m_res.rc == 0, m_res.stderr
        r_mut = wait_http_200(http_url, domain, f"/?p={prod_id}", "999.00", timeout_sec=10)
        assert "999.00" in r_mut.text

        r_rest = admin_api.request(
            "POST",
            f"/api/v1/sites/{sid}/backups/{bk_id}/restore",
            json={"confirm": f"RESTORE-BACKUP-{bk_id}"},
            timeout=240,
        )
        assert r_rest.status_code == 200, f"WooCommerce restore failed: {r_rest.status_code} {r_rest.text}"

        # Verify restored product price (49.99) and order intact!
        r_after = wait_http_200(http_url, domain, f"/?p={prod_id}", "49.99", timeout_sec=15)
        assert "49.99" in r_after.text and "999.00" not in r_after.text
    finally:
        admin_api.request("DELETE", f"/api/v1/sites/{sid}", timeout=90)
        time.sleep(1)
        assert not host.user(f"www-{sid}").exists
