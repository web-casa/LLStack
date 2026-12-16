"""Shared helpers and fixtures for real-app compatibility suite (WordPress, WooCommerce, Laravel, Nextcloud, Drupal, Node.js)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import (  # noqa: E402
    PanelAPI,
    bootstrap_admin_api,
    capture_avc_start_ts,
    close_ssh_tunnels,
    collect_host_evidence,
    get_testinfra_host,
    open_ssh_tunnels,
)

# Mapping from PHP extension names (lowercase `php -m` output) to REMI subpackage suffixes.
_REMI_EXT_PACKAGE_MAP: dict[str, str] = {
    "gd": "gd",
    "intl": "intl",
    "mbstring": "mbstring",
    "xml": "xml",
    "dom": "xml",
    "simplexml": "xml",
    "xmlreader": "xml",
    "xmlwriter": "xml",
    "zip": "pecl-zip",
    "redis": "pecl-redis6",
    "pdo_mysql": "mysqlnd",
    "mysqli": "mysqlnd",
    "opcache": "opcache",
    "bcmath": "bcmath",
    "sodium": "sodium",
    "fileinfo": "common",
    "ctype": "common",
    "curl": "common",
    "filter": "common",
    "posix": "process",
    "exif": "common",
    "gmp": "gmp",
}


def ensure_php_runtime_and_extensions(host, php_version: str, required_exts: list[str]) -> str:
    """Ensure REMI PHP `php_version` (e.g. '8.4') + lsphp + required extensions exist on guest, returning the CLI path."""
    ver_compact = php_version.replace(".", "")
    php_cli = f"/opt/remi/php{ver_compact}/root/usr/bin/php"
    lsphp_bin = f"/opt/remi/php{ver_compact}/root/usr/bin/lsphp"

    # Install base REMI PHP CLI + LiteSpeed SAPI if missing.
    installed_new_runtime = False
    if not host.file(php_cli).exists or not host.file(lsphp_bin).exists:
        base_pkgs = [
            f"php{ver_compact}-php-cli",
            f"php{ver_compact}-php-litespeed",
            f"php{ver_compact}-php-common",
            f"php{ver_compact}-php-mysqlnd",
            f"php{ver_compact}-php-opcache",
        ]
        inst = host.run(f"dnf -y install {' '.join(base_pkgs)}")
        assert inst.rc == 0, f"failed to install REMI PHP {php_version} base packages:\n{inst.stdout[-1500:]}\n{inst.stderr[-1500:]}"
        installed_new_runtime = True

    assert host.file(php_cli).exists, f"PHP CLI missing after install: {php_cli}"
    assert host.file(lsphp_bin).exists, f"lsphp missing after install: {lsphp_bin}"

    # Ensure llstack.service has synced the newly installed PHP version into SQLite php_versions.
    sync_chk = host.run(
        f"sqlite3 /var/lib/llstack/llstack.db \"SELECT count(*) FROM php_versions WHERE version='{php_version}';\" 2>/dev/null || echo 0"
    )
    if installed_new_runtime or sync_chk.stdout.strip() != "1":
        rr = host.run(
            "systemctl restart llstack.service && "
            "for i in $(seq 1 30); do curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1 && exit 0; sleep 0.5; done; exit 1"
        )
        assert rr.rc == 0, f"failed restarting llstack.service to sync PHP {php_version}: {rr.stderr}"

    def _loaded_mods() -> set[str]:
        res = host.run(f"{php_cli} -m")
        assert res.rc == 0, f"{php_cli} -m failed: {res.stderr}"
        return {ln.strip().lower() for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith("[")}

    loaded = _loaded_mods()
    missing = [ext for ext in required_exts if ext.lower() not in loaded]
    if missing:
        pkgs: list[str] = []
        for ext in missing:
            suffix = _REMI_EXT_PACKAGE_MAP.get(ext.lower())
            if suffix:
                pkg = f"php{ver_compact}-php-{suffix}"
                if pkg not in pkgs:
                    pkgs.append(pkg)
        if pkgs:
            # Handle pecl-redis6 vs pecl-redis5 fallback gracefully across REMI branches (compatible with both dnf4/EL9 & dnf5/EL10).
            inst_ext = host.run(f"dnf -y install {' '.join(pkgs)}")
            if inst_ext.rc != 0 and any("pecl-redis6" in p for p in pkgs):
                alt_pkgs = [p.replace("pecl-redis6", "pecl-redis5") for p in pkgs]
                inst_ext = host.run(f"dnf -y install {' '.join(alt_pkgs)}")
            assert inst_ext.rc == 0, f"failed to install REMI PHP {php_version} extensions ({pkgs}):\n{inst_ext.stdout[-1500:]}\n{inst_ext.stderr[-1500:]}"

        loaded = _loaded_mods()
        still_missing = [ext for ext in required_exts if ext.lower() not in loaded]
        assert not still_missing, (
            f"PHP {php_version} ({php_cli}) is missing required extensions after preflight: {still_missing}\n"
            f"Loaded modules: {sorted(loaded)}"
        )

    return php_cli


@pytest.fixture(scope="session")
def ssh_config_path() -> str:
    cfg = os.environ.get("LLSTACK_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_SSH_CONFIG not set — skipping live VM compatibility suite")
    return cfg


@pytest.fixture(scope="session")
def ssh_host_alias() -> str:
    return os.environ.get("LLSTACK_SSH_HOST", "llstack-qa-guest").strip()


@pytest.fixture(scope="session")
def host(ssh_host_alias: str, ssh_config_path: str):
    return get_testinfra_host(ssh_host_alias, ssh_config_path)


@pytest.fixture(scope="session")
def run_start_avc_ts(host) -> str:
    return capture_avc_start_ts(host)


@pytest.fixture(scope="session")
def ssh_tunnels(ssh_host_alias: str, ssh_config_path: str):
    proc, info = open_ssh_tunnels(ssh_host_alias, ssh_config_path)
    try:
        yield info
    finally:
        close_ssh_tunnels(proc)


@pytest.fixture(scope="session")
def admin_api(host, ssh_tunnels) -> PanelAPI:
    return bootstrap_admin_api(host, ssh_tunnels["panel_url"])


@pytest.fixture(scope="session", autouse=True)
def collect_session_evidence(host, run_start_avc_ts: str):
    yield
    ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
    if ev_dir:
        collect_host_evidence(host, run_start_avc_ts, Path(ev_dir), prefix="compat-")
