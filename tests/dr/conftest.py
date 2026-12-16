"""Dual-VM fixtures for L3 cross-node disaster recovery drill (e.g. EL9 VM 510 -> EL10 VM 511)."""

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
def src_ssh_config() -> str:
    cfg = os.environ.get("LLSTACK_SRC_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_SRC_SSH_CONFIG not set — skipping L3 cross-VM DR suite")
    return cfg


@pytest.fixture(scope="session")
def dst_ssh_config() -> str:
    cfg = os.environ.get("LLSTACK_DST_SSH_CONFIG", "").strip()
    if not cfg:
        pytest.skip("LLSTACK_DST_SSH_CONFIG not set — skipping L3 cross-VM DR suite")
    return cfg


@pytest.fixture(scope="session")
def src_host(src_ssh_config: str):
    alias = os.environ.get("LLSTACK_SRC_SSH_HOST", "llstack-qa-src").strip()
    return get_testinfra_host(alias, src_ssh_config)


@pytest.fixture(scope="session")
def dst_host(dst_ssh_config: str):
    alias = os.environ.get("LLSTACK_DST_SSH_HOST", "llstack-qa-dst").strip()
    return get_testinfra_host(alias, dst_ssh_config)


@pytest.fixture(scope="session")
def src_avc_ts(src_host) -> str:
    return capture_avc_start_ts(src_host)


@pytest.fixture(scope="session")
def dst_avc_ts(dst_host) -> str:
    return capture_avc_start_ts(dst_host)


@pytest.fixture(scope="session")
def src_tunnels(src_ssh_config: str):
    alias = os.environ.get("LLSTACK_SRC_SSH_HOST", "llstack-qa-src").strip()
    proc, info = open_ssh_tunnels(alias, src_ssh_config)
    try:
        yield info
    finally:
        close_ssh_tunnels(proc)


@pytest.fixture(scope="session")
def dst_tunnels(dst_ssh_config: str):
    alias = os.environ.get("LLSTACK_DST_SSH_HOST", "llstack-qa-dst").strip()
    proc, info = open_ssh_tunnels(alias, dst_ssh_config)
    try:
        yield info
    finally:
        close_ssh_tunnels(proc)


@pytest.fixture(scope="session")
def src_api(src_host, src_tunnels) -> PanelAPI:
    return bootstrap_admin_api(
        src_host,
        src_tunnels["panel_url"],
        user_env="LLSTACK_SRC_ADMIN_USER",
        pass_env="LLSTACK_SRC_ADMIN_PASS",
    )


@pytest.fixture(scope="session")
def dst_api(dst_host, dst_tunnels) -> PanelAPI:
    return bootstrap_admin_api(
        dst_host,
        dst_tunnels["panel_url"],
        user_env="LLSTACK_DST_ADMIN_USER",
        pass_env="LLSTACK_DST_ADMIN_PASS",
    )


@pytest.fixture(scope="session", autouse=True)
def collect_dual_evidence(src_host, dst_host, src_avc_ts: str, dst_avc_ts: str):
    yield
    ev_dir = os.environ.get("LLSTACK_EVIDENCE_DIR", "").strip()
    if ev_dir:
        out = Path(ev_dir)
        collect_host_evidence(src_host, src_avc_ts, out, prefix="dr-src-")
        collect_host_evidence(dst_host, dst_avc_ts, out, prefix="dr-dst-")
