"""Shared pytest-testinfra fixtures for LLStack v2 real-OS EL9/EL10 acceptance."""

from __future__ import annotations

import os
import secrets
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


@pytest.fixture(scope="session")
def ssh_config_path() -> str:
    cfg = os.environ.get("LLSTACK_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_SSH_CONFIG not set — skipping live VM acceptance suite")
    return cfg


@pytest.fixture(scope="session")
def ssh_host_alias() -> str:
    return os.environ.get("LLSTACK_SSH_HOST", "llstack-qa-guest").strip()


@pytest.fixture(scope="session")
def host(ssh_host_alias: str, ssh_config_path: str):
    """Testinfra SSH host backend using the isolated guest SSH config."""
    return get_testinfra_host(ssh_host_alias, ssh_config_path)


@pytest.fixture(scope="session")
def run_start_avc_ts(host) -> str:
    """Capture guest timestamp before tests run so final AVC sweep covers the entire session."""
    return capture_avc_start_ts(host)


@pytest.fixture(scope="session")
def ssh_tunnels(ssh_host_alias: str, ssh_config_path: str):
    """Open auto-reconnecting local SSH port forwards for Panel (:8080), SFTP (:2222), and LiteHTTPD (:80)."""
    proc, info = open_ssh_tunnels(ssh_host_alias, ssh_config_path)
    try:
        yield info
    finally:
        close_ssh_tunnels(proc)


@pytest.fixture(scope="session")
def admin_api(host, ssh_tunnels) -> PanelAPI:
    """Authenticate as admin (bootstrapping from .initial-admin-credentials or env override)."""
    return bootstrap_admin_api(host, ssh_tunnels["panel_url"])


@pytest.fixture(scope="session")
def qa_site(admin_api: PanelAPI, host):
    """Create a dedicated ephemeral test site and cleanly tear it down at session end."""
    suffix = secrets.token_hex(3)
    domain = f"qa-{suffix}.llstack.test"
    r = admin_api.request(
        "POST",
        "/api/v1/sites",
        json={"domain": domain, "php_version": "8.5"},
    )
    assert r.status_code in (200, 201), f"site create failed: {r.status_code} {r.text}"
    payload = r.json()
    site_id = payload.get("id") or (payload.get("site") or {}).get("id")
    assert site_id, f"missing site id in response: {payload}"

    # Ensure index.html exists for deterministic HTTP 200 & live log probes.
    probe_token = f"llstack-qa-ok-{suffix}"
    host.run(
        f"su -s /bin/sh www-{site_id} -c 'printf \"{probe_token}\\n\" > /srv/llstack/sites/{site_id}/home/index.html'"
    )

    info = {"id": site_id, "domain": domain, "probe_token": probe_token}
    try:
        yield info
    finally:
        # Disable M5 features if enabled and delete ephemeral test site cleanly.
        admin_api.request("PUT", "/api/v1/features/m5", json={"web_terminal": False, "litehttpd_advanced": False})
        admin_api.request("DELETE", f"/api/v1/sites/{site_id}")


@pytest.fixture(scope="session", autouse=True)
def collect_session_evidence(host, run_start_avc_ts: str):
    """Collect sanitized diagnostics into LLSTACK_EVIDENCE_DIR after the session."""
    yield
    ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
    if not ev_dir:
        return
    collect_host_evidence(host, run_start_avc_ts, Path(ev_dir))
