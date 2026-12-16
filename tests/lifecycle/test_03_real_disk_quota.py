"""Real-OS kernel disk quota enforcement test on BOTH XFS (uquota) and ext4 (usrquota) 512 MiB loopback mounts."""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import PanelAPI, assert_zero_selinux_avcs, create_php_site  # noqa: E402


def _run_quota_pass(host, admin_api: PanelAPI, fs_type: str, token: str) -> None:
    """Mount a fresh 512 MiB sparse loopback FS at /srv/llstack/sites, apply 16 MiB user quota via panel API,
    verify 8 MiB write succeeds and an additional 16 MiB write fails with real kernel EDQUOT, then unmount cleanly."""
    img_path = f"/var/tmp/llstack-quota-{fs_type}-{token}.img"
    dropin_dir = "/etc/systemd/system/llstack-priv.service.d"
    dropin_file = f"{dropin_dir}/99-qa-quota.conf"
    site_id = ""
    mounted = False

    # Refuse to mount over non-empty /srv/llstack/sites so existing test sites are never shadowed.
    existing = host.check_output("ls -A /srv/llstack/sites").strip()
    assert existing == "", f"/srv/llstack/sites must be empty before loopback quota test, found: {existing}"

    try:
        # 512 MiB sparse image satisfies xfsprogs >= 5.19 minimum 300 MiB floor cleanly on EL9 & EL10.
        assert host.run(f"truncate -s 512M {img_path}").rc == 0
        if fs_type == "xfs":
            mk = host.run(f"mkfs.xfs -f -q {img_path}")
            assert mk.rc == 0, f"mkfs.xfs failed: {mk.stdout}\n{mk.stderr}"
            mnt = host.run(f"mount -o loop,uquota {img_path} /srv/llstack/sites")
            assert mnt.rc == 0, f"mount xfs uquota failed: {mnt.stdout}\n{mnt.stderr}"
            mounted = True
            # Relabel newly mounted root inode AFTER mount so SELinux Enforcing sees httpd_sys_rw_content_t.
            assert host.run("chmod 0755 /srv/llstack/sites && restorecon -RF /srv/llstack/sites").rc == 0
            expected_backend = "xfs_quota"
        else:
            mk = host.run(f"mkfs.ext4 -F -q {img_path}")
            assert mk.rc == 0, f"mkfs.ext4 failed: {mk.stdout}\n{mk.stderr}"
            mnt = host.run(f"mount -o loop,usrquota {img_path} /srv/llstack/sites")
            assert mnt.rc == 0, f"mount ext4 usrquota failed: {mnt.stdout}\n{mnt.stderr}"
            mounted = True
            # Relabel mountpoint root BEFORE quotacheck/quotaon because active aquota.user is kernel-immutable.
            assert host.run("chmod 0755 /srv/llstack/sites && restorecon -RF /srv/llstack/sites").rc == 0
            qc = host.run("quotacheck -cum /srv/llstack/sites && quotaon /srv/llstack/sites")
            assert qc.rc == 0, f"quotacheck/quotaon failed: {qc.stdout}\n{qc.stderr}"
            expected_backend = "setquota"

        # Point llstack-priv --quota-fs at /srv/llstack/sites via temporary systemd drop-in.
        dropin_body = (
            "[Service]\n"
            "ExecStart=\n"
            "ExecStart=/usr/bin/llstack-priv --socket /run/llstack/priv.sock --panel-user llstack "
            "--priv-log /var/log/llstack-priv/priv.log --registry /var/lib/llstack-priv/registry.json "
            "--quota-fs /srv/llstack/sites\n"
        )
        wr = host.run(
            f"mkdir -p {dropin_dir} && cat > {dropin_file} <<'EOF_DROPIN'\n{dropin_body}EOF_DROPIN\n"
            "systemctl daemon-reload && systemctl restart llstack-priv.service"
        )
        assert wr.rc == 0, f"failed to apply quota-fs drop-in: {wr.stderr}"
        time.sleep(0.8)

        # 1. Verify panel /api/v1/system/quota detects the active loopback quota backend.
        r_qs = admin_api.request("GET", "/api/v1/system/quota", timeout=15)
        assert r_qs.status_code == 200, f"GET /system/quota failed: {r_qs.status_code} {r_qs.text}"
        qs = r_qs.json()
        assert qs.get("available") is True, f"expected quota available=true on {fs_type}, got {qs}"
        assert qs.get("fs_type") == fs_type, f"expected fs_type={fs_type}, got {qs}"
        assert qs.get("backend") == expected_backend, f"expected backend={expected_backend}, got {qs}"

        # 2. Provision site on quota-enforced mount & enforce 16 MiB hard disk limit via full 6-field PUT /limits.
        domain = f"q-{fs_type}-{token}.llstack.test"
        site_id = create_php_site(admin_api, domain, php_version="8.5")
        r_lim = admin_api.request(
            "PUT",
            f"/api/v1/sites/{site_id}/limits",
            json={
                "cpu_max": "100000",
                "memory_max": 536870912,
                "memory_high": 402653184,
                "pids_max": 128,
                "disk_mb": 16,
                "inodes": 4096,
            },
            timeout=30,
        )
        assert r_lim.status_code == 200, f"PUT /limits failed on {fs_type}: {r_lim.status_code} {r_lim.text}"

        if fs_type == "xfs":
            rep = host.check_output(f"xfs_quota -x -c 'report -u -b -N' /srv/llstack/sites | grep 'www-{site_id}'")
            cols = rep.split()
            # Format: User Used Soft Hard Warn/Grace -> Hard is col[3] in 1 KiB blocks (16 MiB = 16384)
            assert len(cols) >= 4 and int(cols[3]) == 16384, f"expected xfs_quota Hard=16384 KiB, got: {rep}"

        # 3. Write 8 MiB as www-<site> -> MUST succeed.
        w_ok = host.run(
            f"su -s /bin/sh www-{site_id} -c "
            f"'dd if=/dev/zero of=/srv/llstack/sites/{site_id}/home/ok8m.bin bs=1M count=8 conv=fsync 2>&1'"
        )
        assert w_ok.rc == 0, f"8 MiB write under 16 MiB {fs_type} quota failed unexpectedly:\n{w_ok.stdout}\n{w_ok.stderr}"

        # 4. Attempt to write an additional 16 MiB (total 24 MiB > 16 MiB hard limit) -> MUST fail with EDQUOT!
        w_over = host.run(
            f"su -s /bin/sh www-{site_id} -c "
            f"'dd if=/dev/zero of=/srv/llstack/sites/{site_id}/home/over16m.bin bs=1M count=16 conv=fsync 2>&1'"
        )
        combined = (w_over.stdout + "\n" + w_over.stderr).lower()
        assert w_over.rc != 0 and ("quota exceeded" in combined or "no space left" in combined), (
            f"SECURITY/QUOTA FAILURE: 24 MiB write was NOT blocked by 16 MiB {fs_type} hard quota!\n"
            f"rc={w_over.rc}\n{w_over.stdout}\n{w_over.stderr}"
        )
    finally:
        if site_id:
            admin_api.request("DELETE", f"/api/v1/sites/{site_id}", timeout=90)
            host.run(f"systemctl stop llstack-lsphp@{site_id}.service >/dev/null 2>&1 || true")
            time.sleep(1.0)
        if mounted:
            if fs_type == "ext4":
                host.run("quotaoff /srv/llstack/sites >/dev/null 2>&1 || true")
            um = host.run("umount /srv/llstack/sites")
            if um.rc != 0:
                host.run("fuser -km /srv/llstack/sites >/dev/null 2>&1 || true; sleep 1; umount /srv/llstack/sites")
            host.run("restorecon -RF /srv/llstack/sites >/dev/null 2>&1 || true")
        host.run(f"rm -f {dropin_file} {img_path} && systemctl daemon-reload && systemctl restart llstack-priv.service")
        time.sleep(0.8)


def test_real_kernel_disk_quota_xfs_and_ext4(host, admin_api: PanelAPI, run_start_avc_ts: str):
    """Run real kernel EDQUOT hard-quota enforcement tests on both XFS (uquota) and ext4 (usrquota)."""
    token = secrets.token_hex(4)
    _run_quota_pass(host, admin_api, "xfs", token)
    _run_quota_pass(host, admin_api, "ext4", token)
    assert_zero_selinux_avcs(host, run_start_avc_ts, label="lifecycle-quota")
