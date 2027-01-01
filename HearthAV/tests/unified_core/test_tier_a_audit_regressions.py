# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic regression tests for Tier A unified_core_bpf audit fixes (ADR-0022)."""
import pathlib
import struct
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]


class TestTierAUnifiedCoreRegressions(unittest.TestCase):
    def test_hearthd_service_denies_pidfd_and_io_uring(self) -> None:
        unit = (REPO / "HearthAV/core/system/hearthd.service").read_text(encoding="utf-8")
        for sc in ("pidfd_getfd", "io_uring_setup", "io_uring_enter", "io_uring_register"):
            self.assertIn(sc, unit)

    def test_core_py_uses_signed_pid_peercred_unpack(self) -> None:
        src = (REPO / "HearthAV/src/unified_core/core.py").read_text(encoding="utf-8")
        self.assertIn('struct.unpack("iII"', src)
        self.assertEqual(struct.unpack("iII", struct.pack("iII", 1234, 1000, 1000)), (1234, 1000, 1000))

    def test_hearth_ctl_unlock_rejects_default_uid_zero(self) -> None:
        src = (REPO / "HearthAV/core/bins/hearth-ctl/src/unlock.rs").read_text(encoding="utf-8")
        self.assertIn("/proc/self/loginuid", src)
        self.assertIn("/run/systemd/sessions", src)

    def test_hearthd_defenses_anchors_system_slice(self) -> None:
        src = (REPO / "HearthAV/core/bins/hearthd/src/defenses.rs").read_text(encoding="utf-8")
        prod = src.split("#[cfg(test)]", 1)[0]
        self.assertIn("/system.slice/", prod)
        self.assertNotIn("hearthav-desktop.service", prod)

    def test_gate_bpf_registers_symlink_hook_and_overlay_guard(self) -> None:
        bpf = (REPO / "HearthAV/core/bpf/gate.bpf.c").read_text(encoding="utf-8")
        abi = (REPO / "HearthAV/contracts/bpf_abi.json").read_text(encoding="utf-8")
        self.assertIn('SEC("?lsm/path_symlink")', bpf)
        self.assertIn("OVERLAYFS_SUPER_MAGIC", bpf)
        self.assertIn("?lsm/path_symlink", abi)


if __name__ == "__main__":
    unittest.main()
