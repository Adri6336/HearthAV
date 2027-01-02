# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic adversarial regression tests for HDRAP-v1 Stream S6 immune repairs."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune_ipc as hi_ipc
import hearth_immune_reflex as hi_reflex


class TestS6HdrapImmuneRegressions(unittest.TestCase):
    """Verify fail-closed cgroup scan and PID-reuse defense in immune IPC."""

    def test_esys_guard_fails_closed_on_oversized_cgroup_procs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hav_s6_cg_") as td:
            cg = Path(td)
            procs = cg / "cgroup.procs"
            # Write > 65536 bytes of dummy PIDs so a protected PID could hide past 64 KiB.
            procs.write_text(("99999\n" * 12000), encoding="ascii")
            fake_core = MagicMock()
            fake_core.cgroup_is_protected.return_value = False
            fake_core.open_nosymlink.side_effect = lambda p, fl: os.open(p, fl)
            guard = hi_reflex.EsysGuard(core=fake_core)
            self.assertTrue(guard.is_protected_cgroup(cg))

    def test_control_peer_verification_fails_closed_on_pid_reuse_or_missing_starttime(self) -> None:
        fake_si = MagicMock()
        fake_si.is_tracked_child.return_value = False
        fake_si.SYSTEM_EXECUTABLES = frozenset({"/usr/bin/hearth-ctl"})
        fake_si._system_root_uids.return_value = frozenset({0})
        fake_si._has_unsafe_proc_environ.return_value = False
        fake_si._parse_raw_cmdline.return_value = [b"/usr/bin/hearth-ctl"]

        # 1. Missing/unreadable starttime fails closed.
        with patch.object(hi_ipc, "_read_proc_start_ticks_bounded", return_value=0):
            trusted, pdir, exe, _cmd, start = hi_ipc._load_live_control_peer(None, 4242, os.getuid(), fake_si)
            self.assertFalse(trusted)
            self.assertIsNone(pdir)
            self.assertEqual(exe, "")
            self.assertEqual(start, 0)

        # 2. Changed starttime between initial read and final check fails closed.
        with patch.object(hi_ipc, "_load_live_control_peer",
                          return_value=(False, Path("/proc/4242"), "/usr/bin/hearth-ctl", [b"hearth-ctl"], 1001)), \
                patch.object(hi_ipc, "_read_proc_start_ticks_bounded", return_value=2002), \
                patch.object(hi_ipc.os, "stat", return_value=os.stat_result((0o100755, 1, 1, 1, 0, 0, 10, 0, 0, 0))):
            self.assertFalse(hi_ipc.is_verified_control_peer(peer_pid=4242))

        # 3. Matching starttime succeeds for anchored root-owned system executable.
        with patch.object(hi_ipc, "_load_live_control_peer",
                          return_value=(False, Path("/proc/4242"), "/usr/bin/hearth-ctl", [b"hearth-ctl"], 1001)), \
                patch.object(hi_ipc, "_read_proc_start_ticks_bounded", return_value=1001), \
                patch.object(hi_ipc.os, "stat", return_value=os.stat_result((0o100755, 1, 1, 1, 0, 0, 10, 0, 0, 0))):
            self.assertTrue(hi_ipc.is_verified_control_peer(peer_pid=4242))


if __name__ == "__main__":
    unittest.main()
