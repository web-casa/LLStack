"""Final hard quality gate for the full 6-app compatibility suite."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import assert_zero_selinux_avcs  # noqa: E402


def test_compatibility_suite_zero_selinux_avcs_doctor_and_audit(host, run_start_avc_ts: str):
    """Hard gate: zero SELinux AVC denials + clean doctor + valid audit chain across all 6 real apps."""
    assert_zero_selinux_avcs(host, run_start_avc_ts, label="compatibility-all")
    doc = host.run("sudo -u llstack llstack-ctl doctor -config /etc/llstack/llstack.yaml")
    assert doc.rc == 0 and "[FAIL]" not in doc.stdout, f"doctor failed:\n{doc.stdout}\n{doc.stderr}"
    av = host.run("sudo -u llstack llstack-ctl audit-verify -config /etc/llstack/llstack.yaml")
    assert av.rc == 0, f"audit-verify failed:\n{av.stdout}\n{av.stderr}"
