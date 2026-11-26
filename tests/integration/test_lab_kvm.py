"""Real KVM VM lifecycle, snapshot, and 5-probe network isolation integration tests (Linux + KVM)."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.lab import LabManager, QemuDirectBackend


@pytest.mark.linux_only
@pytest.mark.integration
def test_real_kvm_vm_lifecycle_snapshot_isolation_and_cleanup(tmp_path):
    if os.name == "nt" or not os.access("/dev/kvm", os.R_OK | os.W_OK):
        pytest.skip("Requires Linux /dev/kvm")
    if not shutil.which("qemu-system-x86_64") or not shutil.which("qemu-img"):
        pytest.skip("Requires qemu-system-x86_64 and qemu-img")

    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    backend = QemuDirectBackend()
    mgr = LabManager(svc.db, svc.audit, svc.events, cfg.data_dir, backend=backend)

    # Create tiny disposable VM on isolated user/restrict=on or bridge network and boot under /dev/kvm
    vm = mgr.create_vm("alpine-minimal", "qa-vm1", network_mode="user")
    assert vm["state"] == "stopped"

    try:
        started = mgr.start_vm("qa-vm1")
        assert started["state"] == "running" and started["pid"]

        health = mgr.vm_health("qa-vm1")
        assert health["running"] is True and health["qmp_status"] is not None

        snap = mgr.snapshot_vm("qa-vm1", "clean-base")
        assert "clean-base" in snap["snapshots"]
        mgr.restore_vm("qa-vm1", "clean-base")

        # Independent isolation verification probes
        iso_report = mgr.verify_isolation("qa-vm1")
        assert iso_report.ok is True, iso_report.to_dict()
    finally:
        try:
            mgr.destroy_vm("qa-vm1")
        except Exception:
            pass
    assert mgr.list_vms() == []

    # Verify host left clean: no leftover qemu pid from qa-vm1
    ps = subprocess.run(["pgrep", "-f", "qa-vm1"], capture_output=True, text=True, check=False)
    assert ps.returncode != 0
    svc.db.close()
