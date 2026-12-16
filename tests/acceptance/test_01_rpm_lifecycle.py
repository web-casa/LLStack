"""INS-001..011: EL9/EL10 RPM lifecycle, permissions, systemd services, doctor & audit-verify."""

from __future__ import annotations

import pytest


def test_os_is_el9_or_el10(host):
    rel = host.file("/etc/os-release").content_string
    assert any(tok in rel for tok in ('VERSION_ID="9', 'VERSION_ID="10', "PLATFORM_ID=\"platform:el9\"", "PLATFORM_ID=\"platform:el10\"")), (
        f"Expected EL9 or EL10 guest, got:\n{rel}"
    )


def test_rpms_installed_and_version_reported(host):
    for pkg in ("llstack", "llstack-selinux"):
        assert host.package(pkg).is_installed, f"RPM package {pkg} is not installed"
    ver = host.run("llstack -version")
    assert ver.rc == 0 and "llstack " in ver.stdout, f"unexpected llstack -version output: {ver.stdout} {ver.stderr}"


def test_tampered_rpm_signature_rejected_in_isolated_rpmdb(host):
    """INS-002: unsigned or tampered RPM must fail rpm -K signature check in a fresh rpmdb."""
    cmd = (
        "bash -euo pipefail -c '"
        "TMP=$(mktemp -d); trap \"rm -rf $TMP\" EXIT; "
        "dd if=/dev/zero of=$TMP/fake.rpm bs=1024 count=4 status=none; "
        "! rpm --dbpath $TMP -K $TMP/fake.rpm >/dev/null 2>&1'"
    )
    res = host.run(cmd)
    assert res.rc == 0, f"tampered RPM check failed: {res.stdout} {res.stderr}"


@pytest.mark.parametrize("svc_name", ["llstack-priv.socket", "llstack-priv.service", "llstack.service", "lshttpd.service"])
def test_core_systemd_services_active(host, svc_name: str):
    res = host.run(f"systemctl is-active {svc_name}")
    assert res.rc == 0 and res.stdout.strip() == "active", f"{svc_name} not active: {res.stdout} {res.stderr}"


def test_non_root_panel_user_and_hardened_permissions(host):
    panel_user = host.user("llstack")
    assert panel_user.exists
    assert panel_user.uid != 0
    assert panel_user.shell in ("/sbin/nologin", "/usr/sbin/nologin")
    # Per docs/M5_SECURITY_THREAT_MODELS.md §2.1: llstack must NOT join OLS worker group.
    assert "nobody" not in panel_user.groups and "lsadm" not in panel_user.groups

    cfg = host.file("/etc/llstack/llstack.yaml")
    assert cfg.exists and cfg.user == "root" and cfg.group == "llstack" and cfg.mode == 0o640

    priv_dir = host.file("/var/lib/llstack-priv")
    assert priv_dir.exists and priv_dir.is_directory and priv_dir.user == "root" and priv_dir.mode == 0o700

    master_key = host.file("/var/lib/llstack/keys/master.key")
    assert master_key.exists and master_key.user == "llstack" and master_key.mode == 0o600

    sock = host.file("/run/llstack/priv.sock")
    assert sock.exists and sock.is_socket and sock.user == "root" and sock.group == "llstack" and sock.mode == 0o660


def test_llstack_ctl_doctor_and_audit_verify(host):
    doc = host.run("sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml")
    assert doc.rc == 0, f"llstack-ctl doctor failed (rc={doc.rc}):\n{doc.stdout}\n{doc.stderr}"
    assert "[FAIL]" not in doc.stdout

    av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
    assert av.rc == 0, f"llstack-ctl audit-verify failed (rc={av.rc}):\n{av.stdout}\n{av.stderr}"
