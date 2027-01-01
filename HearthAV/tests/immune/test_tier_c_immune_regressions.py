# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Tier C immune, hi_core C11, FFI, and IPC security fixes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune_ipc as hipc
import hearth_immune_ledger as hled
import hearth_immune_verify as hverify
import hi_bindings


class TestTierCImmuneRegressions(unittest.TestCase):
    """Offline deterministic regressions covering Tier C1/C2 immune hardening."""

    def test_hi_core_protects_session_slice_and_keyring_agents(self) -> None:
        core = hi_bindings.get_core()
        self.assertTrue(core.cgroup_is_protected("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/session.slice"))
        self.assertTrue(core.cgroup_is_protected("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/gpg-agent.service"))
        self.assertTrue(core.cgroup_is_protected("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/ssh-agent.service"))
        self.assertTrue(core.cgroup_is_protected("/sys/fs/cgroup/system.slice/hearthav-monitor@alice.service"))

    def test_hi_bindings_rejects_symlink_library_and_bad_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "libhi_core.so"
            link.symlink_to(hi_bindings._default_hi_core_path())
            with self.assertRaises(hi_bindings.HIError):
                hi_bindings.HICore(link)
        core = hi_bindings.get_core()
        with self.assertRaises(hi_bindings.HIError):
            core.pidfd_signal(1 << 32, 0, 1)
        with self.assertRaises(hi_bindings.HIError):
            core.cgroup_throttle("/sys/fs/cgroup/fake", -1, 100000)

    def test_ipc_loads_control_json_rejects_deep_nesting_and_non_finite(self) -> None:
        deep = b"[" * 24 + b"0" + b"]" * 24
        self.assertIsNone(hipc._loads_control_json(deep))
        self.assertIsNone(hipc._loads_control_json(b'{"x": NaN}'))
        self.assertIsNone(hipc._loads_control_json(b" " * (hipc.MAX_CONTROL_BYTES + 1)))
        self.assertEqual(hipc._loads_control_json(b'{"cmd":"thaw"}'), {"cmd": "thaw"})

    def test_ledger_breaker_cross_checks_hash_chain_against_direct_flip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "ledger.db"
            led = hled.AuditLedger(db_path)
            try:
                led.add("circuit_breaker_tripped", "immune", reason="canary")
                led.save_breaker_state(False, [], [])
                is_open, _, _ = led.load_breaker_state()
                self.assertTrue(is_open)
            finally:
                led.close()

    def test_verifier_ignores_reused_pid_with_different_starttime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td) / "proc"
            pdir = proc_root / "5555"
            pdir.mkdir(parents=True)
            fields = ["S"] + ["0"] * 18 + ["999999", "0", "0"]
            (pdir / "stat").write_text(f"5555 (benign) {' '.join(fields)}\n", encoding="ascii")
            verifier = hverify.PostHealVerifier(proc_root=proc_root)
            rep = verifier.verify(
                "inc-reuse",
                expected_dead_pids=(5555,),
                expected_dead_starts={5555: 123456},
            )
            self.assertNotIn("SURVIVOR_PID", {f.code for f in rep.findings})
            rep_match = verifier.verify(
                "inc-alive",
                expected_dead_pids=(5555,),
                expected_dead_starts={5555: 999999},
            )
            self.assertIn("SURVIVOR_PID", {f.code for f in rep_match.findings})


if __name__ == "__main__":
    unittest.main()
