"""Shared fixtures for LLStack v2 real-OS lifecycle suite (RPM upgrade/rollback, v1 migration, real quotas, Pebble ACME)."""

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


@pytest.fixture(scope="session")
def ssh_config_path() -> str:
    cfg = os.environ.get("LLSTACK_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_SSH_CONFIG not set — skipping live VM lifecycle suite")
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
def collect_lifecycle_evidence(host, run_start_avc_ts: str):
    yield
    ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
    if ev_dir:
        collect_host_evidence(host, run_start_avc_ts, Path(ev_dir), prefix="lifecycle-")
