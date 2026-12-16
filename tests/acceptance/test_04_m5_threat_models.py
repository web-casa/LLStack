"""Executable assertions derived 1:1 from docs/M5_SECURITY_THREAT_MODELS.md + L1/L2 Backup DR + Zero-AVC gate."""

from __future__ import annotations

import json
import secrets
import time

import websocket

from conftest import PanelAPI


def test_web_terminal_default_closed_cswsh_sandbox_and_killswitch(host, admin_api: PanelAPI, qa_site, ssh_tunnels):
    """M5-2 threat model: default OFF, CSWSH Origin check, non-root www-<site>, CapEff=0, NoNewPrivs=1, PrivateNetwork, kill-switch."""
    sid = qa_site["id"]

    # 1. Ensure feature starts disabled -> ticket minting MUST return HTTP 403.
    r_off = admin_api.request("PUT", "/api/v1/features/m5", json={"web_terminal": False})
    assert r_off.status_code == 200, r_off.text
    r_deny = admin_api.request("POST", f"/api/v1/sites/{sid}/terminal/ticket", json={})
    assert r_deny.status_code == 403, f"expected 403 when web_terminal disabled, got {r_deny.status_code} {r_deny.text}"

    # 2. Enable web_terminal with PrivateNetwork=true.
    r_on = admin_api.request(
        "PUT",
        "/api/v1/features/m5",
        json={"web_terminal": True, "web_terminal_private_network": True},
    )
    assert r_on.status_code == 200, r_on.text

    try:
        # Mint a single-use ticket.
        rt = admin_api.request("POST", f"/api/v1/sites/{sid}/terminal/ticket", json={})
        assert rt.status_code == 200, f"mint ticket failed: {rt.status_code} {rt.text}"
        ticket = rt.json().get("ticket")
        assert ticket and len(ticket) >= 32

        ws_url = f"ws://127.0.0.1:{ssh_tunnels['panel_port']}/api/v1/sites/{sid}/terminal/ws?ticket={ticket}"
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in admin_api.sess.cookies.items())

        # 3. CSWSH: mismatched Origin MUST be rejected BEFORE consuming ticket!
        rejected = False
        try:
            ws_bad = websocket.create_connection(
                ws_url,
                header=[f"Cookie: {cookie_hdr}"],
                origin="https://evil.attacker.invalid",
                timeout=8,
            )
            ws_bad.close()
        except Exception:
            rejected = True
        assert rejected, "Web Terminal accepted cross-origin CSWSH WebSocket upgrade!"

        # 4. Same-origin WS upgrade succeeds using the same unconsumed ticket, and proves kernel sandbox invariants.
        same_origin = f"http://127.0.0.1:{ssh_tunnels['panel_port']}"
        ws = websocket.create_connection(
            ws_url,
            header=[f"Cookie: {cookie_hdr}"],
            origin=same_origin,
            timeout=10,
        )
        try:
            ws.settimeout(4)
            cmd = (
                "id; grep -E '^(CapEff|NoNewPrivs):' /proc/self/status; "
                "ip -o addr show | awk '{print $2}'; printf '__QA_TERM_%s__\\n' DONE\n"
            )
            ws.send(json.dumps({"type": "input", "data": cmd}))
            buf = ""
            deadline = time.time() + 10
            while time.time() < deadline and "__QA_TERM_DONE__" not in buf:
                try:
                    msg = ws.recv()
                except websocket.WebSocketTimeoutException:
                    break
                if isinstance(msg, bytes):
                    buf += msg.decode("utf-8", errors="replace")
                else:
                    buf += msg
            assert f"uid=" in buf and f"(www-{sid})" in buf, f"expected www-{sid} user in terminal, got:\n{buf}"
            assert "CapEff:\t0000000000000000" in buf, f"expected zero effective capabilities, got:\n{buf}"
            assert "NoNewPrivs:\t1" in buf, f"expected NoNewPrivs=1, got:\n{buf}"
            # PrivateNetwork=yes -> only loopback interface present.
            assert "eth0" not in buf and "ens" not in buf, f"expected PrivateNetwork=yes (lo only), got:\n{buf}"

            # 5. Instant kill-switch: toggling web_terminal OFF terminates live session & stops transient unit.
            r_kill = admin_api.request("PUT", "/api/v1/features/m5", json={"web_terminal": False})
            assert r_kill.status_code == 200, r_kill.text
        finally:
            try:
                ws.close()
            except Exception:
                pass

        # Verify zero orphan llstack-term-* systemd units remain.
        time.sleep(1.0)
        orph = host.run("systemctl list-units --no-legend 'llstack-term-*' | grep -c 'llstack-term-' || true")
        assert orph.stdout.strip() == "0", f"Orphan terminal systemd units remained: {orph.stdout}"
    finally:
        admin_api.request("PUT", "/api/v1/features/m5", json={"web_terminal": False})


def test_firewalld_anti_lockout_and_flush_confirm(admin_api: PanelAPI):
    """M5-1 threat model: firewalld rejects loopback/overbroad CIDRs and requires FLUSH-ALL-BANS confirmation."""
    r_en = admin_api.request("PUT", "/api/v1/features/m5", json={"litehttpd_advanced": True})
    assert r_en.status_code == 200, r_en.text
    try:
        for bad_ip in ("127.0.0.1", "::1", "0.0.0.0/0"):
            rb = admin_api.request("POST", "/api/v1/litehttpd/firewalld/ban", json={"ip": bad_ip, "reason": "qa"})
            assert rb.status_code == 400, f"expected 400 rejecting anti-lockout IP {bad_ip}, got {rb.status_code} {rb.text}"

        rf = admin_api.request("POST", "/api/v1/litehttpd/firewalld/flush", json={"confirm": "WRONG"})
        assert rf.status_code == 400, f"expected 400 rejecting unconfirmed flush, got {rf.status_code} {rf.text}"
    finally:
        admin_api.request("PUT", "/api/v1/features/m5", json={"litehttpd_advanced": False})


def test_encrypted_backup_l1_rehearsal_and_real_restore(host, admin_api: PanelAPI, qa_site):
    """Regression for BUG-004 + live restore verification: L1 tier/verify_ms semantics + real file restore."""
    sid = qa_site["id"]
    orig_body = f"backup-truth-{secrets.token_hex(6)}\n"
    probe_path = f"/srv/llstack/sites/{sid}/home/restore_probe.txt"
    host.run(f"su -s /bin/sh www-{sid} -c 'printf \"{orig_body}\" > {probe_path}'")

    # 1. Run synchronous encrypted signed files backup.
    rb = admin_api.request(
        "POST",
        f"/api/v1/sites/{sid}/backups/run",
        json={"kind": "files", "storage": "local", "async": False},
        timeout=60,
    )
    assert rb.status_code in (200, 201), f"backup run failed: {rb.status_code} {rb.text}"

    bl = admin_api.request("GET", f"/api/v1/sites/{sid}/backups")
    assert bl.status_code == 200
    items = bl.json() if isinstance(bl.json(), list) else bl.json().get("backups", [])
    assert items, "backup list empty after run"
    backup_id = items[0]["id"]

    # 2. L1 Rehearsal must report tier=L1_integrity & verify_ms >= 1.
    reh = admin_api.request("POST", f"/api/v1/sites/{sid}/backups/{backup_id}/rehearse", json={})
    assert reh.status_code == 200, f"rehearse failed: {reh.status_code} {reh.text}"
    rdata = reh.json()
    rehearsal = rdata.get("rehearsal") or rdata
    assert rehearsal.get("status") == "passed"
    assert rehearsal.get("tier") == "L1_integrity"
    assert int(rehearsal.get("verify_ms", 0)) >= 1
    assert rehearsal.get("signature_valid") and rehearsal.get("decrypt_valid") and rehearsal.get("archive_valid")

    # 3. Mutate live file, verify restore rejects missing confirmation, then run real Restore!
    host.run(f"su -s /bin/sh www-{sid} -c 'printf \"CORRUPTED\\n\" > {probe_path}'")
    bad_rest = admin_api.request("POST", f"/api/v1/sites/{sid}/backups/{backup_id}/restore", json={"confirm": "NO"})
    assert bad_rest.status_code == 400

    rest = admin_api.request(
        "POST",
        f"/api/v1/sites/{sid}/backups/{backup_id}/restore",
        json={"confirm": f"RESTORE-BACKUP-{backup_id}"},
        timeout=60,
    )
    assert rest.status_code == 200, f"real restore failed: {rest.status_code} {rest.text}"
    assert host.file(probe_path).content_string == orig_body, "Real restore did not restore original file contents!"


def test_final_zero_selinux_avcs_and_valid_audit_chain(host, run_start_avc_ts: str):
    """Hard gate: zero SELinux AVC denials across the entire session + intact SHA-256 audit hash chain."""
    # ausearch takes date and time as TWO separate arguments after -ts; rc=1 with '<no matches>' means 0 AVCs.
    avc = host.run(f"LC_TIME=en_US.UTF-8 ausearch --input-logs -m avc -ts {run_start_avc_ts}")
    combined = (avc.stdout + "\n" + avc.stderr).strip()
    assert avc.rc in (0, 1), f"ausearch failed unexpectedly (rc={avc.rc}):\n{combined}"
    assert "Invalid" not in combined and "Error" not in combined, f"ausearch parse error:\n{combined}"
    lines = [
        ln for ln in combined.splitlines()
        if "type=AVC" in ln and ("llstack" in ln or "lshttpd" in ln or "httpd_t" in ln or "redis_t" in ln)
    ]
    assert len(lines) == 0, "Unexpected SELinux AVC denials recorded during acceptance run:\n" + "\n".join(lines[:20])

    av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
    assert av.rc == 0, f"Final audit-verify failed:\n{av.stdout}\n{av.stderr}"
