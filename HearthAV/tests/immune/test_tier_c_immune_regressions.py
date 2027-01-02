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

    def test_ledger_persists_canary_events_and_migrates_legacy_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE ledger_entries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    at INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    body TEXT NOT NULL,
                    previous TEXT NOT NULL,
                    hash TEXT NOT NULL
                );
                CREATE TABLE ledger_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    seq INTEGER NOT NULL,
                    head TEXT NOT NULL
                );
                CREATE TABLE circuit_breaker_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    is_open INTEGER NOT NULL,
                    m3_events TEXT NOT NULL,
                    fp_events TEXT NOT NULL
                );
                CREATE TABLE vault_proofs (
                    proof_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    pre_heal_sha256 TEXT,
                    restored_sha256 TEXT,
                    undo_vault_path TEXT,
                    mode INTEGER NOT NULL,
                    binding_sha256 TEXT NOT NULL
                );
                INSERT INTO ledger_meta(id, seq, head) VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');
                INSERT INTO circuit_breaker_state(id, is_open, m3_events, fp_events) VALUES (1, 0, '[]', '[]');
                """
            )
            conn.close()
            os.chmod(db_path, 0o600)

            ro = hled.AuditLedger(db_path, mode="ro")
            try:
                self.assertEqual(ro.load_canary_events(), [])
                self.assertEqual(ro.load_breaker_state(), (False, [], []))
            finally:
                ro.close()

            led = hled.AuditLedger(db_path, mode="rwc")
            try:
                sample_canary = [(1234.5, "sha:abc"), (1235.0, "lin:xyz")]
                led.save_canary_events(sample_canary)
                # Omitting canary_events must preserve existing persisted strikes.
                led.save_breaker_state(False, [(100.0, "sha:m3")], [])
            finally:
                led.close()

            reopened = hled.AuditLedger(db_path, mode="rwc")
            try:
                self.assertEqual(reopened.load_canary_events(), [(1234.5, "sha:abc"), (1235.0, "lin:xyz")])
                self.assertEqual(reopened.load_breaker_state(), (False, [(100.0, "sha:m3")], []))
                reopened.save_breaker_state(False, [], [], canary_events=[])
                self.assertEqual(reopened.load_canary_events(), [])
            finally:
                reopened.close()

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

    def test_rt1_verifier_bpf_path_prefix_and_deleted_upgrade(self) -> None:
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bpf_root = root / "bpf"
            for rel in ("evil/hearthd", "hearthd/map", "custom/prog_evil", "custom/prog/ok"):
                p = bpf_root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"")
            allow = {"hearthd", str(bpf_root / "custom/prog")}
            v = hverify.PostHealVerifier(proc_root=root / "proc", bpf_root=bpf_root, bpf_allowlist=allow)
            rep = v.verify(
                "inc-bpf",
                bpf_progs_snapshot=[{"name": "hearthd", "owner": "x", "pinned_path": str(bpf_root / "evil/hearthd")}],
            )
            arts = {f.artifact for f in rep.findings if f.code == "UNAUTHORIZED_BPF"}
            self.assertIn(str(bpf_root / "evil/hearthd"), arts)
            self.assertIn(str(bpf_root / "custom/prog_evil"), arts)
            self.assertNotIn(str(bpf_root / "hearthd/map"), arts)
            self.assertNotIn(str(bpf_root / "custom/prog/ok"), arts)

            pdir = root / "proc" / "777"
            pdir.mkdir(parents=True)
            (pdir / "stat").write_text("777 (app) S " + "0 " * 20 + "\n", encoding="ascii")
            old_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_dev=8, st_ino=1)
            new_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_dev=8, st_ino=2)
            with (
                patch.object(hverify.os, "readlink", return_value="/opt/app/bin (deleted)"),
                patch.object(hverify.os, "lstat", return_value=new_st),
                patch.object(hverify.os, "stat", return_value=old_st),
                patch.object(hverify.os.path, "realpath", side_effect=lambda p: p),
            ):
                rep_up = v.verify("inc-up")
                self.assertNotIn("FILELESS_RESIDUAL", {f.code for f in rep_up.findings})
            with (
                patch.object(hverify.os, "readlink", return_value="/opt/app/bin (deleted)"),
                patch.object(hverify.os, "lstat", return_value=old_st),
                patch.object(hverify.os, "stat", return_value=old_st),
                patch.object(hverify.os.path, "realpath", side_effect=lambda p: p),
            ):
                rep_same = v.verify("inc-same")
                self.assertIn("FILELESS_RESIDUAL", {f.code for f in rep_same.findings})


if __name__ == "__main__":
    unittest.main()
