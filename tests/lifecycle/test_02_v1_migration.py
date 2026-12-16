"""INS-012: Real-OS LLStack v1 -> v2 migration pipeline (inspect -> dry-run -> apply -> verify -> db-restore rollback)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import PanelAPI, assert_zero_selinux_avcs  # noqa: E402


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """RFC draft-irtf-cfrg-xchacha §2.2 HChaCha20 subkey derivation."""
    st = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        for a, b, c, d in (
            (0, 4, 8, 12),
            (1, 5, 9, 13),
            (2, 6, 10, 14),
            (3, 7, 11, 15),
            (0, 5, 10, 15),
            (1, 6, 11, 12),
            (2, 7, 8, 13),
            (3, 4, 9, 14),
        ):
            st[a] = (st[a] + st[b]) & 0xFFFFFFFF
            st[d] = _rotl32(st[d] ^ st[a], 16)
            st[c] = (st[c] + st[d]) & 0xFFFFFFFF
            st[b] = _rotl32(st[b] ^ st[c], 12)
            st[a] = (st[a] + st[b]) & 0xFFFFFFFF
            st[d] = _rotl32(st[d] ^ st[a], 8)
            st[c] = (st[c] + st[d]) & 0xFFFFFFFF
            st[b] = _rotl32(st[b] ^ st[c], 7)
    return struct.pack("<8I", st[0], st[1], st[2], st[3], st[12], st[13], st[14], st[15])


def _encrypt_v1(secret: str, plaintext: str) -> str:
    """Exact LLStack v1 PyCryptodome wire format: 'enc:' + base64(nonce[12] || tag[16] || ciphertext)."""
    key = hashlib.sha256(secret.encode("utf-8")).digest()
    nonce = os.urandom(12)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    return "enc:" + base64.b64encode(nonce + tag + ct).decode("ascii")


def _decrypt_v2(master_key: bytes, encoded_b64: str) -> str:
    """Exact LLStack v2 internal/crypto.Cipher wire format: XChaCha20-Poly1305 base64(nonce[24] || ct || tag[16])."""
    if encoded_b64.startswith("enc2:"):
        encoded_b64 = encoded_b64[len("enc2:"):]
    raw = base64.b64decode(encoded_b64)
    nonce24, ct_and_tag = raw[:24], raw[24:]
    subkey = _hchacha20(master_key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return ChaCha20Poly1305(subkey).decrypt(ietf_nonce, ct_and_tag, None).decode("utf-8")


def _build_v1_fixture_db(db_path: Path, secret: str, domain: str, db_pass: str, api_key: str) -> None:
    """Build a WAL-mode LLStack v1 SQLite database matching exact migratev1 table schema."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT,
                system_user TEXT,
                home_dir TEXT,
                totp_secret TEXT
            );
            CREATE TABLE sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                domain TEXT UNIQUE NOT NULL,
                aliases TEXT,
                doc_root TEXT NOT NULL,
                php_version TEXT,
                ssl_enabled BOOLEAN DEFAULT 0,
                status TEXT DEFAULT 'active'
            );
            CREATE TABLE db_instances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                engine TEXT NOT NULL,
                name TEXT NOT NULL,
                host TEXT,
                port INTEGER,
                connection_type TEXT DEFAULT 'local',
                db_username TEXT,
                db_password_encrypted TEXT
            );
            CREATE TABLE cron_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                site_id INTEGER,
                expression TEXT NOT NULL,
                command TEXT NOT NULL,
                enabled BOOLEAN DEFAULT 1,
                description TEXT
            );
            CREATE TABLE wp_instances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER,
                path TEXT,
                wp_version TEXT
            );
            CREATE TABLE panel_config (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            """
        )
        conn.execute(
            "INSERT INTO users (username, password_hash, role, system_user, home_dir) VALUES (?, ?, ?, ?, ?)",
            ("v1admin", "scrypt:placeholder", "admin", "www-v1", "/srv/www"),
        )
        conn.execute(
            "INSERT INTO sites (user_id, domain, aliases, doc_root, php_version, ssl_enabled, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (1, domain, f"www.{domain}", f"/srv/www/{domain}", "8.4", 0, "active"),
        )
        conn.execute(
            "INSERT INTO db_instances (user_id, engine, name, host, port, connection_type, db_username, db_password_encrypted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (1, "mariadb", "v1_shop_db", "127.0.0.1", 3306, "local", "v1_shop_u", _encrypt_v1(secret, db_pass)),
        )
        conn.execute(
            "INSERT INTO cron_jobs (user_id, site_id, expression, command, enabled, description) VALUES (?, ?, ?, ?, ?, ?)",
            (1, 1, "*/15 * * * *", "/usr/bin/php wp-cron.php", 1, "WP Cron"),
        )
        conn.execute(
            "INSERT INTO wp_instances (site_id, path, wp_version) VALUES (?, ?, ?)",
            (1, f"/srv/www/{domain}", "6.8.1"),
        )
        conn.execute("INSERT INTO panel_config (key, value) VALUES (?, ?)", ("wordfence_key", _encrypt_v1(secret, api_key)))
        conn.execute("INSERT INTO panel_config (key, value) VALUES (?, ?)", ("panel_title", "LegacyV1Panel"))
        conn.commit()
    finally:
        conn.close()


def test_v1_to_v2_migration_inspect_dryrun_apply_and_rollback(
    host,
    admin_api: PanelAPI,
    ssh_config_path: str,
    ssh_host_alias: str,
    run_start_avc_ts: str,
):
    """Verify INS-012 on real EL9/EL10 host:
    1. Upload realistic v1 WAL SQLite fixture with exact PyCryptodome AES-256-GCM encrypted secrets.
    2. Run `llstack-ctl migrate-v1 inspect` -> `dry-run` -> stop service -> `apply` -> start service.
    3. Assert exact encrypted field count decrypted (0 failed), zero plaintext secret leakage in report,
       site visible in v2 API with `status == 'migrated_pending_provision'`, wp_instances imported,
       and re-encrypted `migrated.v1.secret.*` entries decrypt cleanly with v2 `master.key`.
    4. Roll back via `llstack-ctl db-restore` using `pre_migration_snapshot`, verify clean pre-migration DB & 0 AVCs.
    """
    token = secrets.token_hex(4)
    v1_domain = f"v1mig-{token}.llstack.test"
    v1_secret = f"llstack-v1-jwt-secret-{token}"
    v1_db_pass = f"V1DbPass!{token}"
    v1_api_key = f"V1WfKey!{token}"
    remote_dir = f"/var/lib/llstack/tmp/v1-fixture-{token}"
    pre_snap = ""

    try:
        with tempfile.TemporaryDirectory(prefix="llstack-v1-fix-") as td:
            local_db = Path(td) / "llstack-v1.db"
            local_sec = Path(td) / ".llstack_jwt_secret"
            _build_v1_fixture_db(local_db, v1_secret, v1_domain, v1_db_pass, v1_api_key)
            local_sec.write_text(v1_secret + "\n", encoding="utf-8")

            host.run(f"rm -rf {remote_dir} && mkdir -p {remote_dir}/snaps && chown -R llstack:llstack {remote_dir} && chmod 0700 {remote_dir}")
            for p in (local_db, local_sec):
                subprocess.run(
                    ["scp", "-F", ssh_config_path, str(p), f"{ssh_host_alias}:{remote_dir}/{p.name}"],
                    check=True,
                    capture_output=True,
                )
            host.run(f"chown -R llstack:llstack {remote_dir} && chmod 0600 {remote_dir}/.llstack_jwt_secret")

        # 1. Inspect (read-only)
        r_insp = host.run(
            f"sudo -u llstack llstack-ctl migrate-v1 inspect "
            f"--source-db {remote_dir}/llstack-v1.db "
            f"--config /etc/llstack/llstack.yaml "
            f"--secret-file {remote_dir}/.llstack_jwt_secret "
            f"--snapshot-dir {remote_dir}/snaps"
        )
        assert r_insp.rc == 0, f"migrate-v1 inspect failed:\n{r_insp.stdout}\n{r_insp.stderr}"
        insp = json.loads(r_insp.stdout)
        assert insp["encrypted_fields_total"] == 2, insp
        assert insp["encrypted_decrypted_ok"] == 2 and insp["encrypted_decrypt_failed"] == 0, insp
        assert v1_db_pass not in r_insp.stdout and v1_api_key not in r_insp.stdout, "plaintext secret leaked in inspect output!"

        # 2. Dry-run
        r_dry = host.run(
            f"sudo -u llstack llstack-ctl migrate-v1 dry-run "
            f"--source-db {remote_dir}/llstack-v1.db "
            f"--config /etc/llstack/llstack.yaml "
            f"--secret-file {remote_dir}/.llstack_jwt_secret "
            f"--snapshot-dir {remote_dir}/snaps"
        )
        assert r_dry.rc == 0, f"migrate-v1 dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}"
        dry = json.loads(r_dry.stdout)
        assert dry["ready"] is True and dry["applied"] is False, dry

        # 3. Stop llstack.service cleanly before apply to avoid WAL contention, then apply & restart.
        assert host.run("systemctl stop llstack.service").rc == 0
        r_app = host.run(
            f"sudo -u llstack llstack-ctl migrate-v1 apply "
            f"--source-db {remote_dir}/llstack-v1.db "
            f"--config /etc/llstack/llstack.yaml "
            f"--secret-file {remote_dir}/.llstack_jwt_secret "
            f"--snapshot-dir {remote_dir}/snaps"
        )
        assert r_app.rc == 0, f"migrate-v1 apply failed:\n{r_app.stdout}\n{r_app.stderr}"
        app = json.loads(r_app.stdout)
        assert app["applied"] is True and app["encrypted_decrypt_failed"] == 0, app
        assert app["imported_counts"]["sites"] == 1 and app["imported_counts"]["secrets_reenc"] == 2, app
        assert app["imported_counts"]["wp_instances"] == 1, app
        assert len(app.get("native_db_commands") or []) >= 1, app
        assert v1_db_pass not in r_app.stdout and v1_api_key not in r_app.stdout, "plaintext secret leaked in apply output!"
        pre_snap = app["pre_migration_snapshot"]
        assert pre_snap and host.file(pre_snap).exists, f"missing pre_migration_snapshot: {pre_snap}"

        assert host.run("systemctl start llstack.service").rc == 0
        time.sleep(1.5)

        # 4. Verify migrated site visible in v2 API & re-encrypted secrets decrypt cleanly under v2 master.key!
        r_sites = admin_api.request("GET", "/api/v1/sites", timeout=20)
        assert r_sites.status_code == 200, r_sites.text
        sites_list = r_sites.json()
        if isinstance(sites_list, dict):
            sites_list = sites_list.get("sites") or []
        matched = [s for s in sites_list if s.get("name") == v1_domain]
        assert len(matched) == 1, f"migrated site {v1_domain} not found in v2 API: {sites_list}"
        assert matched[0].get("status") == "migrated_pending_provision", matched[0]

        # Verify v2 master.key decrypts both re-encrypted secrets in system_settings (and no plaintext stored).
        mk_b64 = host.check_output("base64 -w0 /var/lib/llstack/keys/master.key").strip()
        master_key = base64.b64decode(mk_b64)
        dump_py = (
            "import json, sqlite3; "
            "c = sqlite3.connect('/var/lib/llstack/llstack.db'); "
            "rows = c.execute(\"SELECT key, value FROM system_settings WHERE key LIKE 'migrated.v1.secret.%'\").fetchall(); "
            "print(json.dumps(dict(rows)))"
        )
        sec_map = json.loads(host.check_output(f"python3 -c {json.dumps(dump_py)}"))
        assert len(sec_map) >= 2, f"expected >=2 re-encrypted v1 secrets in system_settings, got {sec_map}"
        decrypted_values = set()
        for k, enc_v2 in sec_map.items():
            assert v1_db_pass not in enc_v2 and v1_api_key not in enc_v2, f"plaintext stored in {k}!"
            decrypted_values.add(_decrypt_v2(master_key, enc_v2))
        assert v1_db_pass in decrypted_values and v1_api_key in decrypted_values, (
            f"v2 master.key failed to recover migrated secrets: {decrypted_values}"
        )

        # Verify audit chain intact after migration.
        av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
        assert av.rc == 0, f"audit-verify failed after migration:\n{av.stdout}\n{av.stderr}"

        # 5. Roll back via root-side `llstack-ctl db-restore` using pre_migration_snapshot and verify clean state.
        assert host.run("systemctl stop llstack.service").rc == 0
        rb = host.run(f"llstack-ctl db-restore -config /etc/llstack/llstack.yaml -in {pre_snap}")
        assert rb.rc == 0, f"db-restore rollback failed:\n{rb.stdout}\n{rb.stderr}"
        assert host.run("systemctl start llstack.service").rc == 0
        time.sleep(1.5)
        pre_snap = ""  # already restored

        r_after = admin_api.request("GET", "/api/v1/sites", timeout=20)
        assert r_after.status_code == 200
        after_list = r_after.json()
        if isinstance(after_list, dict):
            after_list = after_list.get("sites") or []
        assert not any(s.get("name") == v1_domain for s in after_list), "migrated site remained after db-restore rollback!"

        assert_zero_selinux_avcs(host, run_start_avc_ts, label="lifecycle-v1-migrate")
    finally:
        if pre_snap:
            host.run(
                f"systemctl stop llstack.service || true; "
                f"llstack-ctl db-restore -config /etc/llstack/llstack.yaml -in {pre_snap} || true; "
                f"systemctl start llstack.service || true"
            )
            time.sleep(1.5)
        host.run(f"rm -rf {remote_dir}")
