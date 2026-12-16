"""SELinux Enforcing confinement, domain split, SO_PEERCRED socket boundary & branding hygiene."""

from __future__ import annotations


def test_selinux_enforcing_mode(host):
    res = host.run("getenforce")
    assert res.rc == 0 and res.stdout.strip() == "Enforcing", f"SELinux is not Enforcing: {res.stdout}"


def test_selinux_process_domain_separation(host):
    """Unprivileged panel daemon must run in llstack_t and root helper in llstack_priv_t."""
    p_panel = host.run("ps -eo label,comm | awk '$2 == \"llstack\" {print $1; exit}'")
    p_priv = host.run("ps -eo label,comm | awk '$2 == \"llstack-priv\" {print $1; exit}'")
    assert ":llstack_t:" in p_panel.stdout, f"expected llstack in llstack_t, got: {p_panel.stdout!r}"
    assert ":llstack_priv_t:" in p_priv.stdout, f"expected llstack-priv in llstack_priv_t, got: {p_priv.stdout!r}"


def test_priv_socket_rejects_unauthorized_uid(host):
    """Non-llstack local users (e.g. nobody) MUST NOT be able to invoke llstack-priv over priv.sock."""
    probe = (
        "su -s /bin/sh nobody -c "
        "'python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); "
        "s.connect(\\\"/run/llstack/priv.sock\\\"); "
        "s.sendall(b\\\"{\\\\\\\"op\\\\\\\":\\\\\\\"priv.ping\\\\\\\",\\\\\\\"args\\\\\\\":{}}\\\\n\\\"); "
        "print(s.recv(512))\"'"
    )
    res = host.run(probe)
    assert res.rc != 0 or b'"ok":true' not in res.stdout.encode(), (
        f"Unauthorized UID was able to call priv.sock: rc={res.rc} out={res.stdout} err={res.stderr}"
    )


def test_no_host_sshd_modification(host):
    """Standalone pure-Go SFTP (:2222) must never plant files in /etc/ssh/sshd_config.d/."""
    res = host.run("find /etc/ssh/sshd_config.d -maxdepth 1 -iname '*llstack*' -o -iname '*aurapanel*' 2>/dev/null || true")
    assert res.stdout.strip() == "", f"Unexpected host sshd drop-ins found: {res.stdout}"


def test_no_legacy_aurapanel_in_packaged_config_and_units(host):
    res = host.run(
        "grep -in 'aurapanel' /etc/llstack/llstack.yaml /usr/lib/systemd/system/llstack*.service /usr/lib/systemd/system/llstack*.socket 2>/dev/null || true"
    )
    assert res.stdout.strip() == "", f"Found legacy AuraPanel brand residuals in packaged config/units:\n{res.stdout}"
