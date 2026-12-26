# SPDX-License-Identifier: GPL-2.0-only
"""Offline regression, parity, fuzz, and safety tests for HearthMesh v1."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import core_alerts
import hearth_mesh
import hearth_mesh_rules as rules

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
CANARY = "HEARTH_MESH_CANARY_TOKEN_9f4b2c"


class TestHearthMeshProduction(unittest.TestCase):
    def test_rust_python_rule_and_cue_catalog_parity(self):
        rust_mod = Path(__file__).resolve().parents[2] / "core/crates/hearth-fusion/src/mesh/mod.rs"
        src = rust_mod.read_text(encoding="utf-8")
        rust_rules = set(re.findall(r'"(mesh\.[a-z0-9_]+)"', src))
        rust_cues = set(re.findall(r'"(cue\.[a-z0-9_]+)"', src))
        # Filter out non-catalog internal rule IDs
        rust_rules -= {"mesh.none", "mesh.echo_rejected", "mesh.shadow_cue"}
        self.assertEqual(rust_rules, set(rules.MESH_RULE_CATALOG.keys()))
        self.assertEqual(rust_cues, set(rules.MESH_CUE_CATALOG))
        for rid in rules.MESH_RULE_CATALOG:
            self.assertIn(rid, core_alerts.UNIFIED)

    def test_fail_closed_config_validation(self):
        self.assertEqual(rules.validate_mesh_config(None), {"mode": "shadow", "power": "battery", "valid": False})
        self.assertEqual(rules.validate_mesh_config({"mode": "invalid"}), {"mode": "shadow", "power": "battery", "valid": False})
        self.assertEqual(
            rules.validate_mesh_config({"mode": "adaptive", "power": "ac"}),
            {"mode": "adaptive", "power": "ac", "valid": True},
        )

    def test_micro_fragmented_four_plane_apt_and_zero_double_counting(self):
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        t0 = 1000 * SEC
        # Correlated same-cause 4-plane burst MUST stay <= R2
        for i, plane in enumerate((rules.PLANE_KERNEL, rules.PLANE_IMMUNE, rules.PLANE_DECEPTION, rules.PLANE_STATIC)):
            v = eng.ingest(rules.MeshObservation(
                ts_ns=t0 + i * 5 * MS, plane=plane, tactic=rules.TAC_IMPACT,
                e_value=3.6, pid=5008, start_ns=508, lineage_id=508, cause_key=28001,
            ))
            self.assertLessEqual(v.response_level, 2)

        # Genuine 4 orthogonal planes with distinct causes MUST hit >= R3
        for dt, plane, tac, ev, ck in (
            (0, rules.PLANE_STATIC, rules.TAC_EXECUTION, 3.8, 1001),
            (2 * SEC, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 3.6, 1002),
            (5 * SEC, rules.PLANE_MEMORY, rules.TAC_DEFENSE_EVASION, 4.2, 1003),
            (9 * SEC, rules.PLANE_NETWORK, rules.TAC_EXFIL_C2, 3.9, 1004),
        ):
            v = eng.ingest(rules.MeshObservation(
                ts_ns=t0 + dt, plane=plane, tactic=tac, e_value=ev,
                pid=2001, start_ns=10, lineage_id=101, cause_key=ck,
            ))
        self.assertGreaterEqual(v.response_level, 3)
        self.assertTrue(eng.is_pid_corroborated(2001, now_ns=t0 + 10 * SEC))

    def test_echo_loop_immunity_and_goyal_mimicry_resilience(self):
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        t0 = 2000 * SEC
        eng.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=4.3, pid=7003, start_ns=703, lineage_id=703, cause_key=73001,
        ))
        # Echo without physical evidence must be rejected
        echo = eng.ingest(rules.MeshObservation(
            ts_ns=t0 + 10 * MS, plane=rules.PLANE_MEMORY, tactic=rules.TAC_EXECUTION,
            e_value=9.0, pid=7003, start_ns=703, lineage_id=703, cause_key=73009,
            cue_nonce=1, independent_physical=False,
        ))
        self.assertEqual(echo.rule_id, "mesh.echo_rejected")
        self.assertEqual(echo.cues, ())

        # 150 benign mimicry gadgets cannot dilute prior static evidence
        for i in range(150):
            eng.ingest(rules.MeshObservation(
                ts_ns=t0 + (i + 1) * 15 * MS, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
                e_value=0.2, pid=7003, start_ns=703, lineage_id=703, cause_key=73100 + i,
            ))
        eng.ingest(rules.MeshObservation(
            ts_ns=t0 + 4 * SEC, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=5.2, pid=7003, start_ns=703, lineage_id=703, cause_key=73002,
        ))
        fin = eng.ingest(rules.MeshObservation(
            ts_ns=t0 + 5 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=4.5, pid=7003, start_ns=703, lineage_id=703, cause_key=73003,
        ))
        self.assertGreaterEqual(fin.response_level, 3)

    def test_cue_storm_battery_dos_and_esys_privacy_safety(self):
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        t0 = 3000 * SEC
        for i in range(3000):
            eng.ingest(rules.MeshObservation(
                ts_ns=t0 + i * 20 * MS, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
                e_value=4.2, pid=8000 + (i % 400), start_ns=900 + i, lineage_id=9000 + i, cause_key=80000 + i,
            ))
        st = eng.stats()
        self.assertLessEqual(st["cues_emitted"], 36)
        self.assertGreater(st["cues_clamped"], 2900)

        # Privacy canary zero-leakage & BigInt-safe redaction
        v = eng.ingest_raw({
            "ts_ns": t0 + 100 * SEC, "plane": rules.PLANE_INTENT, "tactic": rules.TAC_EXECUTION,
            "e_value": 5.5, "pid": 1, "start_ns": 1, "lineage_id": 999,
            "benign_role": "esys", "raw_secret_field": CANARY,
        })
        red = rules.redact_mesh_summary(v, {"total_events": 1 << 90, "learning_frozen": False})
        self.assertNotIn(CANARY, str(red))
        self.assertEqual(red["stats"]["total_events"], rules.MAX_U64)
        self.assertLessEqual(v.response_level, 2)

    def test_sysfs_power_detection_ignores_bluetooth_peripheral(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hid = root / "hidpp_battery_0"
            hid.mkdir()
            (hid / "scope").write_text("Device\n", encoding="ascii")
            (hid / "type").write_text("Battery\n", encoding="ascii")
            (hid / "status").write_text("Discharging\n", encoding="ascii")
            ac = root / "ucsi-source-psy"
            ac.mkdir()
            (ac / "type").write_text("USB_PD\n", encoding="ascii")
            (ac / "online").write_text("1\n", encoding="ascii")
            self.assertEqual(rules.detect_mesh_power_profile(root), "ac")

    def test_monitor_dispatch_bridge_queues_mem_cue_and_freezes_on_crossview(self):
        frozen_called = []
        pending_pids = {}
        mon = SimpleNamespace(
            mesh=hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery"),
            processes=SimpleNamespace(pending=pending_pids),
            bulk=(),
            lost_evidence=lambda: frozen_called.append(True),
        )
        v1 = hearth_mesh.dispatch_monitor_signal(
            mon, "review", "Kernel sensor", "Memory execution observed (PID 4242)", "sensor.memory_execution"
        )
        self.assertIsNotNone(v1)
        self.assertIn("4242", pending_pids)

        v2 = hearth_mesh.dispatch_monitor_signal(
            mon, "error", "HearthAV", "Repeated process checks disagreed", "coverage.cross_view"
        )
        self.assertIsNotNone(v2)
        self.assertEqual(v2.response_level, 5)
        self.assertTrue(frozen_called)


if __name__ == "__main__":
    unittest.main()
