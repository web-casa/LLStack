"""True L3 Independent-VM Disaster Recovery Drill: Source EL9 VM -> Offline Encrypted/Signed Bundle -> Independent EL10 Target VM."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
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


def test_l3_cross_vm_wordpress_disaster_recovery(
    src_host,
    dst_host,
    src_api: PanelAPI,
    dst_api: PanelAPI,
    src_tunnels,
    dst_tunnels,
    src_ssh_config: str,
    dst_ssh_config: str,
    src_avc_ts: str,
    dst_avc_ts: str,
):
    """End-to-end L3 DR drill (EL9 -> EL10):
    1. Deploy real WordPress on Source VM (EL9), publish unique post + media file.
    2. Run full encrypted + Ed25519-signed backup & L1 integrity rehearsal (verify_ms).
    3. Export ONLY encrypted blob, signed manifest, master.key, and public-only signing keys to Target VM (EL10).
    4. Verify tampered blob is rejected fail-closed by `llstack-ctl dr-restore`.
    5. Run real `llstack-ctl dr-restore` onto independent EL10 VM, record true L3 business RTO (total_rto_ms).
    6. Verify restored EL10 site serves live HTTP 200 with exact WordPress post & media written on EL9, with 0 SELinux AVCs on BOTH VMs.
    """
    src_alias = os.environ.get("LLSTACK_SRC_SSH_HOST", "llstack-qa-src").strip()
    dst_alias = os.environ.get("LLSTACK_DST_SSH_HOST", "llstack-qa-dst").strip()

    token = secrets.token_hex(4)
    # Same domain on source & recovery node simulates real production DNS cutover after total node loss!
    domain = f"dr-{token}.llstack.test"
    src_id = create_php_site(src_api, domain, php_version="8.5")
    dst_id = ""
    src_php = _find_php_cli(src_host)

    try:
        # 1. Install real WordPress on Source VM (EL9), complete install, publish unique post & media!
        r_wp = src_api.request(
            "POST",
            f"/api/v1/sites/{src_id}/wordpress/install",
            json={"language": "en", "table_prefix": "dr_"},
            timeout=180,
        )
        assert r_wp.status_code == 200, f"source WP install failed: {r_wp.status_code} {r_wp.text}"
        wait_http_200(src_tunnels["http_url"], domain, "/wp-admin/install.php", "WordPress", timeout_sec=25)

        wp_pass = "DrQaPass!" + secrets.token_hex(6)
        blog_title = f"LLStack L3 DR {token}"
        r_setup = requests.post(
            f"{src_tunnels['http_url']}/wp-admin/install.php?step=2",
            headers={"Host": domain},
            data={
                "weblog_title": blog_title,
                "user_name": "dradmin",
                "admin_password": wp_pass,
                "admin_password2": wp_pass,
                "admin_email": f"dr-{token}@llstack.test",
                "blog_public": "1",
                "Submit": "Install WordPress",
                "language": "",
            },
            timeout=30,
        )
        assert r_setup.status_code == 200, r_setup.text[:300]

        dr_marker = f"LLSTACK-L3-DR-SURVIVED-{token.upper()}"
        post_slug = f"dr-post-{token}"
        seed_php = f"""<?php
$_SERVER['HTTP_HOST'] = '{domain}';
$_SERVER['REQUEST_URI'] = '/';
require '/srv/llstack/sites/{src_id}/home/wp-load.php';
$pid = wp_insert_post([
    'post_title'   => 'L3 DR Verification {token}',
    'post_name'    => '{post_slug}',
    'post_content' => 'Disaster recovery payload: {dr_marker}',
    'post_status'  => 'publish',
    'post_author'  => 1,
], true);
if (is_wp_error($pid)) {{ fwrite(STDERR, $pid->get_error_message()); exit(1); }}
echo "POST_ID=" . $pid . "\\n";
"""
        sr = src_host.run(
            f"su -s /bin/sh www-{src_id} -c \"{src_php} -d error_reporting=E_ERROR\" <<'EOF_SEED'\n{seed_php}\nEOF_SEED"
        )
        assert sr.rc == 0 and "POST_ID=" in sr.stdout, f"source post seed failed: {sr.stdout}\n{sr.stderr}"
        post_id = [ln.split("=", 1)[1].strip() for ln in sr.stdout.splitlines() if ln.startswith("POST_ID=")][0]

        media_rel = f"wp-content/uploads/l3-proof-{token}.txt"
        media_body = f"L3-MEDIA-PROOF-{token}\n"
        src_host.run(
            f"su -s /bin/sh www-{src_id} -c \"mkdir -p /srv/llstack/sites/{src_id}/home/wp-content/uploads "
            f"&& printf '%s' '{media_body}' > /srv/llstack/sites/{src_id}/home/{media_rel}\""
        )
        wait_http_200(src_tunnels["http_url"], domain, f"/?p={post_id}", dr_marker, timeout_sec=15)

        # 2. Run full encrypted + Ed25519-signed backup on EL9 and verify L1 rehearsal timing separately.
        bk = run_full_backup_and_wait(src_api, src_id, timeout_sec=240)
        bk_id = bk["id"]
        bk_location = bk["location"]

        r_l1 = src_api.request("POST", f"/api/v1/sites/{src_id}/backups/{bk_id}/rehearse", json={}, timeout=180)
        assert r_l1.status_code == 200, f"L1 rehearsal failed: {r_l1.status_code} {r_l1.text}"
        l1_data = r_l1.json()
        assert l1_data.get("tier") == "L1_integrity" and l1_data.get("signature_valid") is True
        l1_verify_ms = int(l1_data.get("verify_ms", 0))

        # Fetch public-only Ed25519 signing keys via API (zero private key exported!).
        r_keys = src_api.request("GET", "/api/v1/backups/signing-key")
        assert r_keys.status_code == 200, f"export public signing keys failed: {r_keys.status_code} {r_keys.text}"
        pub_keys_json = json.dumps(r_keys.json(), indent=2)

        # 3. Export ONLY backup ciphertext, signed manifest, master.key, and public signing keys to independent EL10 target!
        with tempfile.TemporaryDirectory(prefix="llstack-l3-dr-") as local_dir:
            os.chmod(local_dir, 0o700)
            local_bk = Path(local_dir) / bk_location
            local_sig = Path(local_dir) / f"{bk_location}.sig.json"
            local_key = Path(local_dir) / "src-master.key"
            local_pub = Path(local_dir) / "src-signing-keys.json"
            local_pub.write_text(pub_keys_json, encoding="utf-8")
            os.chmod(local_pub, 0o600)

            for remote_path, local_path in (
                (f"/srv/llstack/backups/{bk_location}", local_bk),
                (f"/srv/llstack/backups/{bk_location}.sig.json", local_sig),
                ("/var/lib/llstack/keys/master.key", local_key),
            ):
                subprocess.run(
                    ["scp", "-F", src_ssh_config, f"{src_alias}:{remote_path}", str(local_path)],
                    check=True,
                    capture_output=True,
                )
                os.chmod(local_path, 0o600)

            remote_bundle_dir = f"/var/lib/llstack/tmp/dr-bundle-{token}"
            dst_host.run(f"rm -rf {remote_bundle_dir} && mkdir -p {remote_bundle_dir} && chmod 700 {remote_bundle_dir}")
            for p in (local_bk, local_sig, local_key, local_pub):
                subprocess.run(
                    ["scp", "-F", dst_ssh_config, str(p), f"{dst_alias}:{remote_bundle_dir}/{p.name}"],
                    check=True,
                    capture_output=True,
                )
            dst_host.run(
                f"chown -R llstack:llstack {remote_bundle_dir} && chmod 600 {remote_bundle_dir}/*"
            )

        # 4. Provision fresh recovery site + MariaDB database on independent Target VM (EL10)!
        dst_id = create_php_site(dst_api, domain, php_version="8.5")
        dst_db_suffix = "wp"
        dst_full_db = f"{dst_id}_{dst_db_suffix}"
        dst_db_pass = "DrTargetPass!" + secrets.token_hex(8)
        assert dst_api.request(
            "POST", f"/api/v1/sites/{dst_id}/databases", json={"name": dst_db_suffix, "engine": "mariadb"}
        ).status_code in (200, 201)
        assert dst_api.request(
            "POST",
            f"/api/v1/sites/{dst_id}/db-users",
            json={"username": dst_db_suffix, "password": dst_db_pass, "engine": "mariadb"},
        ).status_code in (200, 201)
        assert dst_api.request(
            "POST",
            f"/api/v1/sites/{dst_id}/db-grant",
            json={"database": dst_full_db, "username": dst_full_db},
        ).status_code in (200, 201)

        # 5. Negative fail-closed test: flip 1 byte in a tampered copy -> dr-restore MUST reject!
        tampered_bk = f"{remote_bundle_dir}/tampered.apbk"
        dst_host.run(
            f"cp {remote_bundle_dir}/{bk_location} {tampered_bk} "
            f"&& printf 'X' | dd of={tampered_bk} bs=1 seek=64 conv=notrunc status=none "
            f"&& chown llstack:llstack {tampered_bk} && chmod 600 {tampered_bk}"
        )
        neg = dst_host.run(
            f"sudo -u llstack llstack-ctl dr-restore -config /etc/llstack/llstack.yaml "
            f"-site {dst_id} -source-site {src_id} "
            f"-backup {tampered_bk} "
            f"-manifest {remote_bundle_dir}/{bk_location}.sig.json "
            f"-master-key {remote_bundle_dir}/src-master.key "
            f"-signing-keys {remote_bundle_dir}/src-signing-keys.json "
            f"-db-map {src_id}_wp={dst_full_db}"
        )
        assert neg.rc != 0, f"SECURITY FAILURE: dr-restore accepted tampered ciphertext!\n{neg.stdout}\n{neg.stderr}"
        dst_host.run(f"rm -f {tampered_bk}")

        # 6. Real L3 Cross-VM Restore (EL9 backup -> EL10 recovery host) & measure true end-to-end business RTO!
        l3_wall_start = time.monotonic()
        dr_cmd = (
            f"sudo -u llstack llstack-ctl dr-restore -config /etc/llstack/llstack.yaml "
            f"-site {dst_id} -source-site {src_id} "
            f"-backup {remote_bundle_dir}/{bk_location} "
            f"-manifest {remote_bundle_dir}/{bk_location}.sig.json "
            f"-master-key {remote_bundle_dir}/src-master.key "
            f"-signing-keys {remote_bundle_dir}/src-signing-keys.json "
            f"-db-map {src_id}_wp={dst_full_db}"
        )
        dr_res = dst_host.run(dr_cmd)
        assert dr_res.rc == 0, f"llstack-ctl dr-restore failed (rc={dr_res.rc}):\n{dr_res.stdout}\n{dr_res.stderr}"
        dr_metrics = json.loads(dr_res.stdout)
        assert dr_metrics.get("tier") == "L3_disaster_recovery", dr_metrics
        assert dr_metrics.get("files_restored") is True and dr_metrics.get("files_count", 0) > 500, dr_metrics
        assert dst_full_db in (dr_metrics.get("dbs_restored") or []), dr_metrics

        # Update restored wp-config.php on target VM to use target VM's fresh DB credentials (real cross-node rotation).
        dst_wp_cfg = f"/srv/llstack/sites/{dst_id}/home/wp-config.php"
        upd_res = dst_host.run(
            f"su -s /bin/sh www-{dst_id} -c \""
            f"sed -i -E "
            f"-e \\\"s/define\\('DB_NAME',\\s*'[^']*'\\);/define('DB_NAME', '{dst_full_db}');/\\\" "
            f"-e \\\"s/define\\('DB_USER',\\s*'[^']*'\\);/define('DB_USER', '{dst_full_db}');/\\\" "
            f"-e \\\"s/define\\('DB_PASSWORD',\\s*'[^']*'\\);/define('DB_PASSWORD', '{dst_db_pass}');/\\\" "
            f"{dst_wp_cfg}\""
        )
        assert upd_res.rc == 0, upd_res.stderr

        # Verify restored EL10 site serves live HTTP 200 with the EXACT EL9 WordPress post & media file!
        r_live = wait_http_200(dst_tunnels["http_url"], domain, f"/?p={post_id}", dr_marker, timeout_sec=20)
        assert dr_marker in r_live.text and blog_title in r_live.text
        r_media = wait_http_200(dst_tunnels["http_url"], domain, f"/{media_rel}", f"L3-MEDIA-PROOF-{token}", timeout_sec=10)
        assert media_body.strip() in r_media.text
        l3_business_rto_ms = int((time.monotonic() - l3_wall_start) * 1000)

        # Persist measurable L1 vs L3 metrics to evidence directory.
        ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
        if ev_dir:
            summary = {
                "source_os": src_host.check_output("grep -E '^(NAME|VERSION_ID)=' /etc/os-release").strip(),
                "target_os": dst_host.check_output("grep -E '^(NAME|VERSION_ID)=' /etc/os-release").strip(),
                "l1_integrity_verify_ms": l1_verify_ms,
                "l3_dr_restore_metrics": dr_metrics,
                "l3_business_ready_rto_ms": l3_business_rto_ms,
            }
            (Path(ev_dir) / "l3-dr-metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

        # Cleanup remote key bundle before final audit/AVC gates.
        dst_host.run(f"rm -rf {remote_bundle_dir}")

        # 7. Hard gates on BOTH EL9 source and EL10 recovery target: 0 SELinux AVCs + valid SHA-256 audit chains!
        assert_zero_selinux_avcs(src_host, src_avc_ts, label="dr-src-el9")
        assert_zero_selinux_avcs(dst_host, dst_avc_ts, label="dr-dst-el10")
        for label, h in (("dr-src-el9", src_host), ("dr-dst-el10", dst_host)):
            av = h.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
            assert av.rc == 0, f"[{label}] audit-verify failed:\n{av.stdout}\n{av.stderr}"
    finally:
        src_api.request("DELETE", f"/api/v1/sites/{src_id}", timeout=90)
        if dst_id:
            dst_api.request("DELETE", f"/api/v1/sites/{dst_id}", timeout=90)
        dst_host.run(f"rm -rf /var/lib/llstack/tmp/dr-bundle-{token}")
        time.sleep(1)
        assert not src_host.user(f"www-{src_id}").exists
        if dst_id:
            assert not dst_host.user(f"www-{dst_id}").exists
