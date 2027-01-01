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
        # Filter out non-alert internal sentinel
        rust_rules -= {"mesh.none"}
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
        cued_pids = []
        mon = SimpleNamespace(
            mesh=hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery"),
            processes=SimpleNamespace(cue_pid=lambda pid: cued_pids.append(pid)),
            bulk=(),
            lost_evidence=lambda: frozen_called.append(True),
        )
        v1 = hearth_mesh.dispatch_monitor_signal(
            mon, "review", "Gate", "Launch denied (PID 4242)", "gate.denied"
        )
        self.assertIsNotNone(v1)
        self.assertIn(4242, cued_pids)

        v2 = hearth_mesh.dispatch_monitor_signal(
            mon, "error", "HearthAV", "Repeated process checks disagreed", "coverage.cross_view"
        )
        self.assertIsNotNone(v2)
        self.assertEqual(v2.response_level, 5)
        self.assertEqual(len(frozen_called), 1)
        # Routine follow-up alert must NOT repeatedly loop lost_evidence()
        hearth_mesh.dispatch_monitor_signal(mon, "review", "Gate", "Normal review (PID 4300)", "gate.review")
        self.assertEqual(len(frozen_called), 1)

    def test_h9_redteam_anti_spoofing_power_shadow_and_u64_regressions(self):
        # RC-05: filename '(PID 1)' must NOT spoof PID 1 or frame PID 7777
        o1 = hearth_mesh.observation_from_alert(
            "deception.cred_read", "Blocked '/tmp/invoice (PID 1).txt' by dropper (PID 4567)", ts_ns=100 * SEC
        )
        self.assertIsNotNone(o1)
        self.assertEqual(o1.pid, 4567)
        o2 = hearth_mesh.observation_from_alert(
            "deception.major", "Canary hit on '/tmp/notes (PID 7777).docx'", ts_ns=101 * SEC
        )
        self.assertIsNotNone(o2)
        self.assertEqual(o2.pid, 0)

        # RC-10: full u64 range above 2^62 must NOT collide in ingest_raw
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for idx, pl in enumerate((rules.PLANE_STATIC, rules.PLANE_MEMORY, rules.PLANE_NETWORK)):
            eng.ingest_raw({
                "ts_ns": 200 * SEC + idx * SEC, "plane": pl, "tactic": rules.TAC_EXFIL_C2,
                "e_value": 5.0, "pid": 5101, "start_ns": 1, "lineage_id": 0xA000_0000_0000_0002,
                "cause_key": 700 + idx,
            })
        benign = eng.ingest_raw({
            "ts_ns": 205 * SEC, "plane": rules.PLANE_KERNEL, "tactic": rules.TAC_EXECUTION,
            "e_value": 1.4, "pid": 5102, "start_ns": 2, "lineage_id": 0x9000_0000_0000_0001,
            "cause_key": 799,
        })
        self.assertEqual(benign.response_level, 0)

        # RC-11: unknown battery status with offline AC fails safe to 'battery'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bat = root / "BAT0"
            bat.mkdir()
            (bat / "type").write_text("Battery\n", encoding="ascii")
            (bat / "status").write_text("Unknown\n", encoding="ascii")
            ac = root / "ACAD"
            ac.mkdir()
            (ac / "type").write_text("Mains\n", encoding="ascii")
            (ac / "online").write_text("0\n", encoding="ascii")
            self.assertEqual(rules.detect_mesh_power_profile(root), "battery")

        # RC-08/15: verified path classifier rejects /tmp/ & non-canonical paths; target-file denial never grants Esys
        self.assertEqual(rules.classify_verified_benign_role("/usr/bin/dpkg"), "pkg")
        self.assertEqual(rules.classify_verified_benign_role("/tmp/dpkg"), "")
        self.assertEqual(rules.classify_verified_benign_role("/usr/bin/../tmp/dpkg"), "")
        self.assertEqual(rules.classify_verified_benign_role("/usr/bin//dpkg"), "")
        o_den = hearth_mesh.observation_from_alert(
            "protect.denied", "Tamper attempt (PID 59100)", exe="/usr/lib/hearthav/monitor.py", ts_ns=300 * SEC
        )
        self.assertIsNotNone(o_den)
        self.assertEqual(o_den.benign_role, "")

        # RC-19/26: hard_integrity_frozen survives sync_learning_state(paused=False) and returns paused=True
        e_int = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e_int.ingest(rules.MeshObservation(
            ts_ns=400 * SEC, plane=rules.PLANE_INTEGRITY, tactic=rules.TAC_PRIV_ESC,
            e_value=15.0, hard_invariant=True,
        ))
        self.assertTrue(hearth_mesh.sync_learning_state(e_int, paused=False))
        self.assertTrue(e_int.learning_frozen)
        e_int.force_resume_after_integrity_reset()
        self.assertFalse(hearth_mesh.sync_learning_state(e_int, paused=False))
        self.assertFalse(e_int.learning_frozen)

        # RC-25: 2-plane benign firefox repeat MUST NOT break benign discount to R3
        e_ff = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for r in range(2):
            e_ff.ingest(rules.MeshObservation(
                ts_ns=(500 + r) * SEC, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
                e_value=4.8, pid=7500, start_ns=75, lineage_id=7500, benign_role="browser", cause_key=75000 + r * 2,
            ))
            v_ff = e_ff.ingest(rules.MeshObservation(
                ts_ns=(500 + r) * SEC + 50 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
                e_value=4.8, pid=7500, start_ns=75, lineage_id=7500, benign_role="browser", cause_key=75001 + r * 2,
            ))
            self.assertLessEqual(v_ff.response_level, 2)

    def test_h12_law5c_rc28_to_rc32_regressions(self) -> None:
        t0 = 90_000 * SEC

        # RC-28: Python _exec_roles active read + unverified execve revokes sticky esys_protected
        e28 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e28.register_exec_role(4200, 42000, "/usr/bin/gnome-shell")
        e28.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=5.2, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920001,
        ))
        v_esys = e28.ingest(rules.MeshObservation(
            ts_ns=t0 + 50 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.4, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920002,
        ))
        self.assertEqual(v_esys.response_level, 2)
        self.assertEqual(v_esys.rule_id, "mesh.esys_advisory_only")
        e28.register_exec_role(4200, 42000, "")
        v_imp = e28.ingest(rules.MeshObservation(
            ts_ns=t0 + 200 * MS, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=5.4, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920003,
        ))
        self.assertGreaterEqual(v_imp.response_level, 3)
        self.assertNotEqual(v_imp.rule_id, "mesh.esys_advisory_only")

        # RC-29: Dedicated Esys exec_roles tier survives 260 /usr/bin/gcc build execs
        e29 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e29.register_exec_role(4301, 43001, "/usr/bin/gnome-shell")
        for i in range(260):
            e29.register_exec_role(14300 + i, 50000 + i, "/usr/bin/gcc")
        e29.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=5.2, pid=4301, start_ns=43001, lineage_id=430001, cause_key=930001,
        ))
        v29 = e29.ingest(rules.MeshObservation(
            ts_ns=t0 + 50 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.4, pid=4301, start_ns=43001, lineage_id=430001, cause_key=930002,
        ))
        self.assertEqual(v29.response_level, 2)
        self.assertEqual(v29.rule_id, "mesh.esys_advisory_only")

        # RC-30: Rejected cross-plane move preserves old_plane (no R3->R1 downgrade)
        e30 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for j in range(6):
            e30.ingest(rules.MeshObservation(
                ts_ns=t0 + j * 10 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
                e_value=6.0, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950001 + j,
            ))
        pre30 = e30.ingest(rules.MeshObservation(
            ts_ns=t0 + 100 * MS, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=4.9, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950099,
        ))
        self.assertGreaterEqual(pre30.response_level, 3)
        post30 = e30.ingest(rules.MeshObservation(
            ts_ns=t0 + 150 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.0, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950099,
        ))
        self.assertGreaterEqual(post30.response_level, 3)
        self.assertIn(rules.PLANE_MEMORY, post30.active_planes)

        # RC-31: Generic Kernel summary never overwrites primary Memory plane
        e31 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e31.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=5.2, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960001,
        ))
        e31.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=6.2, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960001,
        ))
        v31 = e31.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_PERSISTENCE,
            e_value=4.8, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960002,
        ))
        self.assertGreaterEqual(v31.response_level, 3)
        self.assertIn(rules.PLANE_MEMORY, v31.active_planes)

        # RC-32: Bare-PID 3s TTL enforced before lineage_id > 0 merge
        e32 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e32.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=6.0, pid=70801, start_ns=0, lineage_id=0, cause_key=980001,
        ))
        v32 = e32.ingest(rules.MeshObservation(
            ts_ns=t0 + 3600 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=5.4, pid=70801, start_ns=0, lineage_id=708001, cause_key=980002,
        ))
        self.assertLess(v32.response_level, 3)
        self.assertNotIn(rules.PLANE_MEMORY, v32.active_planes)

    def test_h13_law5d_rc34_rc35_regressions(self) -> None:
        t0 = 120_000 * SEC

        # RC-34: Shared-lineage child running /usr/bin/dbus-daemon NEVER launders E_sys onto parent implant
        e34 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e34.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=3.2, pid=84002, start_ns=84002, lineage_id=840001, cause_key=840001,
        ))
        e34.ingest(rules.MeshObservation(
            ts_ns=t0 + 50 * MS, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=5.2, pid=84001, start_ns=84001, lineage_id=840001, cause_key=840002,
        ))
        e34.register_exec_role(84002, 84002, "/usr/bin/dbus-daemon")
        e34.unregister_exec_role(84002, 84002)
        v34 = e34.ingest(rules.MeshObservation(
            ts_ns=t0 + 150 * MS, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.4, pid=84001, start_ns=84001, lineage_id=840001, cause_key=840003,
        ))
        self.assertGreaterEqual(v34.response_level, 3)
        self.assertNotEqual(v34.rule_id, "mesh.esys_advisory_only")

        # RC-35: Bare-PID 3s TTL enforced even after bare PID merged into a non-synthetic lineage
        e35 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e35.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=6.0, pid=85001, start_ns=0, lineage_id=0, cause_key=850001,
        ))
        merged = e35.ingest(rules.MeshObservation(
            ts_ns=t0 + 2 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.4, pid=85001, start_ns=0, lineage_id=850001, cause_key=850002,
        ))
        self.assertGreaterEqual(merged.response_level, 3)
        recycled = e35.ingest(rules.MeshObservation(
            ts_ns=t0 + 3600 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=5.4, pid=85001, start_ns=0, lineage_id=0, cause_key=850003,
        ))
        self.assertLess(recycled.response_level, 3)
        self.assertNotIn(rules.PLANE_MEMORY, recycled.active_planes)
        self.assertNotIn(rules.PLANE_NETWORK, recycled.active_planes)

    def test_live_plugin_wiring_config_status_and_alert_rules(self) -> None:
        import alert_rules

        eng = hearth_mesh.HearthMeshEngine(mode="shadow", power="battery")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "balanced"}, verifier=False, economy=False)
        self.assertEqual(eng.mode, "adaptive")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "high"}, verifier=False, economy=True)
        self.assertEqual(eng.mode, "strict")
        self.assertEqual(eng.power, "battery")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "high"}, verifier=True, economy=True)
        self.assertEqual(eng.mode, "strict")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "balanced", "mesh_mode": "shadow"}, verifier=True, economy=True)
        self.assertEqual(eng.mode, "shadow")

        snap = hearth_mesh.status_snapshot(eng)
        self.assertTrue(snap["active"])
        self.assertEqual(snap["mode"], "shadow")
        stripped = hearth_mesh.strip_volatile_status({"mesh": snap})
        self.assertNotIn("total_events", stripped["mesh"])
        self.assertEqual(stripped["mesh"]["mode"], "shadow")

        kind_r3, rule_r3, _, _ = alert_rules.classify("review", "HearthMesh corroborated a multi-plane threat", rule_id="mesh.r3_corroborated_stasis")
        self.assertEqual(kind_r3, "kernel_policy")
        self.assertEqual(rule_r3, "mesh.r3_corroborated_stasis")
        kind_r1, rule_r1, _, _ = alert_rules.classify("review", "HearthMesh silently cued", rule_id="mesh.r1_silent_cue")
        self.assertEqual(kind_r1, "process")
        self.assertEqual(rule_r1, "mesh.r1_silent_cue")

    def test_s10_benign_role_discount_revocation_and_esys_hardening(self) -> None:
        from unittest import mock

        t0 = 150_000 * SEC

        # 1. Build/Ide/Browser/Container + Persistence revokes discount -> R3 with 2nd plane
        for idx, role in enumerate(("build", "ide", "browser", "container")):
            eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
            pid = 91_000 + idx
            lin = 910_000 + idx
            v1 = eng.ingest(rules.MeshObservation(
                ts_ns=t0, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
                e_value=4.9, pid=pid, start_ns=100, lineage_id=lin, benign_role=role, cause_key=10_001,
            ))
            self.assertLessEqual(v1.response_level, 2)
            v2 = eng.ingest(rules.MeshObservation(
                ts_ns=t0 + 100 * MS, plane=rules.PLANE_KERNEL, tactic=rules.TAC_PERSISTENCE,
                e_value=4.9, pid=pid, start_ns=100, lineage_id=lin, benign_role=role, cause_key=10_002,
            ))
            self.assertGreaterEqual(v2.response_level, 3)

        # 2. Pkg + Persistence stays discounted (0% FP on apt/dpkg/flatpak upgrades)
        pkg_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        pkg_eng.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=4.4, pid=92_001, start_ns=200, lineage_id=920_001, benign_role="pkg", cause_key=20_001,
        ))
        pkg_v = pkg_eng.ingest(rules.MeshObservation(
            ts_ns=t0 + 100 * MS, plane=rules.PLANE_KERNEL, tactic=rules.TAC_PERSISTENCE,
            e_value=4.4, pid=92_001, start_ns=200, lineage_id=920_001, benign_role="pkg", cause_key=20_002,
        ))
        self.assertLessEqual(pkg_v.response_level, 2)

        # 3. Corroborated Credential + ExfilC2 revokes discount on Pkg in both orderings
        for reverse in (False, True):
            eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
            obs_cred = rules.MeshObservation(
                ts_ns=t0 + (100 * MS if reverse else 0), plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
                e_value=5.0, pid=93_001, start_ns=300, lineage_id=930_001, benign_role="pkg", cause_key=30_001,
            )
            obs_exfil = rules.MeshObservation(
                ts_ns=t0 + (0 if reverse else 100 * MS), plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
                e_value=5.0, pid=93_001, start_ns=300, lineage_id=930_001, benign_role="pkg", cause_key=30_002,
            )
            if reverse:
                eng.ingest(obs_exfil)
                v = eng.ingest(obs_cred)
            else:
                eng.ingest(obs_cred)
                v = eng.ingest(obs_exfil)
            self.assertGreaterEqual(v.response_level, 3)

        # 4. ingest_raw() strips untrusted inline benign_role="esys" unless pid == 1
        raw_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        raw_eng.ingest_raw({
            "ts_ns": t0, "plane": rules.PLANE_MEMORY, "tactic": rules.TAC_DEFENSE_EVASION,
            "e_value": 5.4, "pid": 94_001, "start_ns": 401, "lineage_id": 940_001,
            "benign_role": "esys", "cause_key": 40_001,
        })
        spoofed = raw_eng.ingest_raw({
            "ts_ns": t0 + 50 * MS, "plane": rules.PLANE_NETWORK, "tactic": rules.TAC_EXFIL_C2,
            "e_value": 5.4, "pid": 94_001, "start_ns": 401, "lineage_id": 940_001,
            "benign_role": "esys", "cause_key": 40_002,
        })
        self.assertGreaterEqual(spoofed.response_level, 3)
        self.assertNotEqual(spoofed.rule_id, "mesh.esys_advisory_only")

        # 5. _read_proc_exe() rejects non-root, writable, non-regular, and deleted executables
        good_st = SimpleNamespace(st_mode=0o100755, st_uid=0, st_ino=1, st_dev=1)
        non_root_st = SimpleNamespace(st_mode=0o100755, st_uid=1000, st_ino=1, st_dev=1)
        writable_st = SimpleNamespace(st_mode=0o100775, st_uid=0, st_ino=1, st_dev=1)
        dir_st = SimpleNamespace(st_mode=0o040755, st_uid=0, st_ino=1, st_dev=1)
        with mock.patch("os.readlink", return_value="/usr/bin/gnome-shell"), mock.patch("os.stat", return_value=good_st):
            self.assertEqual(hearth_mesh._read_proc_exe(4242), "/usr/bin/gnome-shell")
        with mock.patch("os.readlink", return_value="/usr/bin/gnome-shell"), mock.patch("os.stat", return_value=non_root_st):
            self.assertEqual(hearth_mesh._read_proc_exe(4242), "")
        with mock.patch("os.readlink", return_value="/usr/bin/gnome-shell"), mock.patch("os.stat", return_value=writable_st):
            self.assertEqual(hearth_mesh._read_proc_exe(4242), "")
        with mock.patch("os.readlink", return_value="/usr/bin/gnome-shell"), mock.patch("os.stat", return_value=dir_st):
            self.assertEqual(hearth_mesh._read_proc_exe(4242), "")
        with mock.patch("os.readlink", return_value="/usr/bin/gnome-shell (deleted)"), mock.patch("os.stat", return_value=good_st):
            self.assertEqual(hearth_mesh._read_proc_exe(4242), "")

        # 6. _merge_entity_into does not leak esys_protected across mismatched (pid, start_ns)
        m_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        src = hearth_mesh._EntityState(entity_key=1, last_pid=100, last_start_ns=1000, esys_protected=True, discount_revoked=True)
        dst_diff = hearth_mesh._EntityState(entity_key=2, last_pid=200, last_start_ns=2000)
        m_eng._merge_entity_into(src, dst_diff, t0)
        self.assertFalse(dst_diff.esys_protected)
        self.assertTrue(dst_diff.discount_revoked)
        dst_same = hearth_mesh._EntityState(entity_key=3, last_pid=100, last_start_ns=1000)
        m_eng._merge_entity_into(src, dst_same, t0)
        self.assertTrue(dst_same.esys_protected)
        self.assertTrue(dst_same.discount_revoked)

    def test_s10_wall_turn_taking_parity_and_esys_spoof_rejection(self):
        t0 = 700_000_000_000
        # 1. Spoofed benign_role='esys' with untrusted /tmp/gnome-shell exe MUST be stripped.
        spoof = hearth_mesh.observation_from_alert(
            "sensor.credential_egress",
            "spoof test",
            pid=4501,
            start_ns=12350,
            lineage_id=4501,
            exe="/tmp/gnome-shell",
            benign_role="esys",
            ts_ns=t0,
        )
        self.assertIsNotNone(spoof)
        self.assertNotEqual(spoof.benign_role, "esys")

        # 2. Anti-echo on wall.mesh_egress_* cues.
        self.assertIsNone(hearth_mesh.observation_from_alert("wall.mesh_egress_hold", "cue", pid=5001, ts_ns=t0))

        # 3. wall.agentic_turn_taking maps to Network/ExfilC2 e=4.0, solo <= R1, corroborated >= R3.
        o_tt = hearth_mesh.observation_from_alert(
            "wall.agentic_turn_taking", "turn-taking", pid=5002, start_ns=20, lineage_id=5002, ts_ns=t0
        )
        self.assertIsNotNone(o_tt)
        self.assertEqual(o_tt.plane, hearth_mesh.PLANE_NETWORK)
        self.assertEqual(o_tt.tactic, hearth_mesh.TAC_EXFIL_C2)
        self.assertGreaterEqual(o_tt.e_value, 3.8)
        self.assertLessEqual(o_tt.e_value, 4.2)
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive")
        v_solo = eng.ingest(o_tt)
        self.assertLessEqual(v_solo.response_level, 1)
        o_k = hearth_mesh.observation_from_alert(
            "sensor.credential_egress", "cred", pid=5002, start_ns=20, lineage_id=5002, ts_ns=t0 + 1_000_000_000
        )
        v_corr = eng.ingest(o_k)
        self.assertGreaterEqual(v_corr.response_level, 3)

    def test_h8_wave_c_rc02_rc03_rc04_regressions(self) -> None:
        t0 = 800_000_000_000

        # RC-02: Split-brain Graph::serial vs start^(pid<<32) fuses for exact same (pid, start_ns)
        # in BOTH arrival orders, while recycled PIDs (different start_ns) and different PIDs stay isolated.
        for wall_first in (False, True):
            eng = hearth_mesh.HearthMeshEngine(mode="adaptive")
            pid, start = 51234, 88_000_000_000
            fusion_lin = 1
            wall_lin = start ^ (pid << 32)
            o_host = rules.MeshObservation(
                ts_ns=t0 + (SEC if wall_first else 0), plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
                e_value=5.0, pid=pid, start_ns=start, lineage_id=fusion_lin, cause_key=701,
            )
            o_wall = rules.MeshObservation(
                ts_ns=t0 + (0 if wall_first else SEC), plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
                e_value=4.0, pid=pid, start_ns=start, lineage_id=wall_lin, cause_key=702,
            )
            if wall_first:
                v1 = eng.ingest(o_wall)
                v2 = eng.ingest(o_host)
            else:
                v1 = eng.ingest(o_host)
                v2 = eng.ingest(o_wall)
            self.assertLessEqual(v1.response_level, 2)
            self.assertGreaterEqual(v2.response_level, 3)
            # Recycled PID with new start_ns must NEVER fuse with prior entity
            v_recycled = eng.ingest(rules.MeshObservation(
                ts_ns=t0 + 2 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
                e_value=4.0, pid=pid, start_ns=start + 1_000_000, lineage_id=2, cause_key=703,
            ))
            self.assertLess(v_recycled.response_level, 3)

        # RC-03 / RT09: Compromised R3 PID execve("/usr/bin/dbus-daemon") MUST NOT acquire E_sys immunity
        m9 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        pid9, start9, lin9 = 41009, 900_000, 0x9090_0001
        m9.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=6.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=101))
        v9_pre = m9.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=6.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=102))
        self.assertGreaterEqual(v9_pre.response_level, 3)
        self.assertTrue(m9.is_pid_corroborated(pid9, start9, now_ns=t0 + SEC))
        m9.register_exec_role(pid9, start9, "/usr/bin/dbus-daemon")
        self.assertTrue(m9.is_pid_corroborated(pid9, start9, now_ns=t0 + 2 * SEC))
        v9_post = m9.ingest(rules.MeshObservation(ts_ns=t0 + 2 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_PERSISTENCE, e_value=9.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=103))
        self.assertGreaterEqual(v9_post.response_level, 3)
        self.assertNotEqual(v9_post.rule_id, "mesh.esys_advisory_only")

        # RC-03 / RT10: Re-exec of /usr/bin/git MUST NOT clear discount_revoked
        m10 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        pid10, start10, lin10 = 41010, 910_000, 0x9090_0002
        m10.register_exec_role(pid10, start10, "/usr/bin/cargo")
        m10.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=8.0, pid=pid10, start_ns=start10, lineage_id=lin10, cause_key=201))
        m10.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=5.0, pid=pid10, start_ns=start10, lineage_id=lin10, cause_key=202))
        m10.register_exec_role(pid10, start10, "/usr/bin/git")
        ent10 = m10._latch.get(lin10) or m10._cold.get(lin10)
        self.assertIsNotNone(ent10)
        self.assertTrue(ent10.discount_revoked)

        # RC-03 / RT11: Spawning benign child PID in shared lineage MUST NOT clear discount_revoked
        m11 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        lin11 = 0x9090_0003
        m11.register_exec_role(41011, 920_000, "/usr/bin/firefox")
        m11.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=8.0, pid=41011, start_ns=920_000, lineage_id=lin11, cause_key=301))
        m11.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=5.0, pid=41011, start_ns=920_000, lineage_id=lin11, cause_key=302))
        m11.ingest(rules.MeshObservation(ts_ns=t0 + 2 * SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION, e_value=2.0, pid=41012, start_ns=920_500, lineage_id=lin11, benign_role="build", cause_key=303))
        ent11 = m11._latch.get(lin11) or m11._cold.get(lin11)
        self.assertIsNotNone(ent11)
        self.assertTrue(ent11.discount_revoked)

        # RC-04 / RT12: Backup, PwdMgr, Gaming, Server all revoke discounts on Cred+Exfil & Persist+Exfil
        for idx, role in enumerate(("backup", "pwdmgr", "gaming", "server")):
            for tac in (rules.TAC_CREDENTIAL, rules.TAC_PERSISTENCE):
                m12 = hearth_mesh.HearthMeshEngine(mode="adaptive")
                pid12, start12, lin12 = 42000 + idx, 930_000 + idx, 0x9090_1000 + idx
                m12.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=tac, e_value=8.0, pid=pid12, start_ns=start12, lineage_id=lin12, benign_role=role, cause_key=401))
                v12 = m12.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=8.0, pid=pid12, start_ns=start12, lineage_id=lin12, benign_role=role, cause_key=402))
                self.assertGreaterEqual(v12.response_level, 3, f"role={role} tac={tac}")

        # RC-04 / RT13: wall_alert_evidence >= 3.6 + 3.2 corroborated floor on Browser Cred+Exfil
        mapped = rules.wall_alert_evidence("wall.asymmetric_egress")
        self.assertIsNotNone(mapped)
        self.assertGreaterEqual(mapped[2], 3.6)
        for exfil_e in (mapped[2], 3.4, 3.2):
            m13 = hearth_mesh.HearthMeshEngine(mode="adaptive")
            m13.register_exec_role(43013, 940_000, "/usr/bin/firefox")
            m13.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=8.0, pid=43013, start_ns=940_000, lineage_id=0x9090_2001, cause_key=501))
            v13 = m13.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=exfil_e, pid=43013, start_ns=940_000, lineage_id=0x9090_2001, cause_key=502))
            self.assertGreaterEqual(v13.response_level, 3, f"Browser Cred+Exfil(e={exfil_e}) must hit >= R3")

        # Benign twins RT34 (Browser JIT+HTTPS), RT35 (Build cargo), RT36 (PID 1 E_sys) stay 0% FP
        m34 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        m34.register_exec_role(60034, 700_000, "/usr/bin/firefox")
        m34.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_MEMORY, tactic=rules.TAC_DEFENSE_EVASION, e_value=3.5, pid=60034, start_ns=700_000, lineage_id=0xBEEF_0034, cause_key=801))
        v34 = m34.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=2.5, pid=60034, start_ns=700_000, lineage_id=0xBEEF_0034, cause_key=802))
        self.assertLessEqual(v34.response_level, 2)

        m35 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        m35.register_exec_role(60035, 701_000, "/usr/bin/cargo")
        m35.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION, e_value=2.4, pid=60035, start_ns=701_000, lineage_id=0xBEEF_0035, cause_key=811))
        v35 = m35.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=2.2, pid=60035, start_ns=701_000, lineage_id=0xBEEF_0035, cause_key=812))
        self.assertLessEqual(v35.response_level, 1)

        m36 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        m36.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_PERSISTENCE, e_value=9.0, pid=1, start_ns=1, lineage_id=0xBEEF_0036, cause_key=821))
        v36 = m36.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=9.0, pid=1, start_ns=1, lineage_id=0xBEEF_0036, cause_key=822))
        self.assertLessEqual(v36.response_level, 2)
        self.assertEqual(v36.rule_id, "mesh.esys_advisory_only")

    def test_deep_probe_voi_anti_echo_and_battery_gating(self) -> None:
        # Catalog & cost parity constants
        self.assertIn(rules.CUE_DEEP_PROBE, rules.MESH_CUE_CATALOG)
        self.assertEqual(rules.CUE_ENERGY_COST[rules.CUE_DEEP_PROBE], 4.50)
        self.assertEqual(rules.CUE_TOKEN_COST[rules.CUE_DEEP_PROBE], 1.50)
        self.assertEqual(rules.CUE_TOKEN_COST[rules.CUE_MEM_INSPECT], 1.00)
        self.assertEqual(rules.CUE_TOKEN_COST[rules.CUE_PROBE_SCAN], 1.00)
        self.assertEqual(rules.CUE_TOKEN_COST[rules.CUE_WALL_WATCH_IOC], 0.35)

        # EVSI-Cue v2 closes Gap 12: high-u grey-zone files fire on Battery AND AC,
        # while low-u benign files are skipped even on AC power.
        voi_batt = rules.compute_deep_probe_voi(1.2, 0.8, 0.8, power="battery", strict_mode=False)
        voi_batt_strict = rules.compute_deep_probe_voi(1.2, 0.8, 0.8, power="battery", strict_mode=True)
        voi_ac = rules.compute_deep_probe_voi(1.2, 0.8, 0.8, power="ac", strict_mode=False)
        voi_ac_low_u = rules.compute_deep_probe_voi(0.18, 0.05, 0.05, power="ac", strict_mode=False)
        self.assertGreater(voi_batt, 0.0)
        self.assertGreater(voi_batt_strict, voi_batt)
        self.assertGreater(voi_ac, voi_batt)
        self.assertLess(voi_ac_low_u, 0.0)

        # Non-finite values fail closed
        self.assertLess(rules.compute_deep_probe_voi(float("nan"), float("inf"), 1.0, power="ac"), 0.0)

        # Anti-echo: non-physical observations never emit CUE_DEEP_PROBE
        echo_obs = rules.MeshObservation(
            ts_ns=100 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=2.5, pid=9001, start_ns=100, lineage_id=9001,
            artifact_ino=77, independent_physical=False,
        )
        self.assertFalse(rules.should_emit_deep_probe(echo_obs, 3.0, 0.9, 0.9, "ac", False))

        # Live engine emits CUE_DEEP_PROBE on AC for grey-zone static file, suppresses repeat via cooldown
        eng_ac = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        obs = rules.MeshObservation(
            ts_ns=200 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=3.2, pid=9002, start_ns=200, lineage_id=9002,
            artifact_ino=88, cause_key=88001,
        )
        v1 = eng_ac.ingest(obs)
        self.assertTrue(any(c.cue_kind == rules.CUE_DEEP_PROBE for c in v1.cues))
        v2 = eng_ac.ingest(rules.MeshObservation(
            ts_ns=201 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=3.2, pid=9002, start_ns=200, lineage_id=9002,
            artifact_ino=88, cause_key=88002,
        ))
        self.assertFalse(any(c.cue_kind == rules.CUE_DEEP_PROBE for c in v2.cues))

        # Battery mode suppresses borderline grey-zone static DeepProbe escalation
        eng_bat = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        vb = eng_bat.ingest(rules.MeshObservation(
            ts_ns=300 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=3.2, pid=9003, start_ns=300, lineage_id=9003,
            artifact_ino=89, cause_key=89001,
        ))
        self.assertFalse(any(c.cue_kind == rules.CUE_DEEP_PROBE for c in vb.cues))

        # Defensive execution helper safely no-ops for invalid PIDs / missing module
        rules.execute_deep_probe_cue(SimpleNamespace(), 0)
        rules.execute_deep_probe_cue(SimpleNamespace(), 1)
        rules.execute_deep_probe_cue(SimpleNamespace(), 99999999)


if __name__ == "__main__":
    unittest.main()
