# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic unit & adversarial tests for hearth_immune_ml.py."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune
import hearth_immune_ml as iml
import hi_bindings


class TestHearthImmuneML(unittest.TestCase):
    def test_quiescent_delta_lif_skips_idle_ticks_and_wakes_on_threat(self) -> None:
        sentinel = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.30, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.0]
        skips = 0
        for _ in range(120):
            res = sentinel.observe("daemon-1", idle, 6.0)
            self.assertEqual(res.recommended_level, 0)
            self.assertLess(res.score, 0.20)
            if res.skipped_quiescent:
                skips += 1
        self.assertGreaterEqual(skips, 100)  # >83% quiescent skip even with 24-tick heartbeat

        # Sudden ransomware burst wakes immediately and recommends M1 or M2
        ransom = [1.0, 1.0, 0.0, 0.30, 0.0, 0.0, 0.0, 0.72, 0.78, 0.0, 0.25, 0.0, 0.72, 0.85, 0.0, 0.0]
        res_atk = sentinel.observe("daemon-1", ransom, 6.0)
        self.assertFalse(res_atk.skipped_quiescent)
        self.assertGreaterEqual(res_atk.recommended_level, 1)
        self.assertGreaterEqual(res_atk.score, 0.35)
        self.assertTrue(res_atk.top_factors)

    def test_state_boundedness_and_hostile_fuzz_safety(self) -> None:
        sentinel = iml.LiquidImmuneSentinel()
        hostile = [
            ([float("nan")] * 16, 3.0),
            ([float("inf")] * 16, float("inf")),
            ([-1e12] * 16, -5.0),
            ([1e12] * 16, 0.0),
            ([], 1e9),
            ([0.5, "bad", None, 2.0], "bad_dt"),
        ]
        for vec, dt in hostile:
            res = sentinel.observe("fuzz-lin", vec, dt)  # type: ignore[arg-type]
            self.assertTrue(math.isfinite(res.score))
            self.assertTrue(0.0 <= res.score <= 1.0)
            self.assertLessEqual(res.state_norm, 1.00001)
            self.assertIn(res.recommended_level, (0, 1, 2))

    def test_boiling_frog_poisoning_and_w2_7_rollback(self) -> None:
        sentinel = iml.LiquidImmuneSentinel()
        for k in range(400):
            alpha = (k + 1) / 400.0
            vec = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.5 * alpha, 0.5 * alpha, 0.0, 0.15, 0.0, 0.4 * alpha, 0.6 * alpha, 0.0, 0.0]
            sentinel.observe("bf-lin", vec, 6.0, allow_adapt=True, is_benign_hint=True)
        # Threshold MUST stay strictly clamped within anchor + MAX_PID_UPWARD_SHIFT
        info = sentinel.telemetry_summary()
        self.assertLessEqual(info["threshold_m1"], iml.DEFAULT_ANCHOR_M1 + iml.MAX_PID_UPWARD_SHIFT + 1e-6)

        # W2-7 freeze prevents any threshold movement, rollback restores exact anchor
        sentinel.freeze_calibration()
        q_before = sentinel.telemetry_summary()["threshold_m1"]
        sentinel.observe("bf-lin", [0.0] * 16, 3.0, allow_adapt=True, is_benign_hint=True)
        self.assertEqual(sentinel.telemetry_summary()["threshold_m1"], q_before)
        sentinel.rollback_calibration()
        self.assertAlmostEqual(sentinel.telemetry_summary()["threshold_m1"], iml.DEFAULT_ANCHOR_M1, places=5)

    def test_hmac_checkpoint_roundtrip_and_tamper_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "ml"
            key = secrets.token_bytes(32)
            s1 = iml.LiquidImmuneSentinel(state_dir=sdir, sign_key=key)
            s1.observe("p1", [0.0] * 16, 3.0, allow_adapt=True, is_benign_hint=True)
            path = s1.checkpoint_state()
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

            s2 = iml.LiquidImmuneSentinel(state_dir=sdir, sign_key=key)
            self.assertTrue(s2.load_state())
            self.assertEqual(s2.telemetry_summary()["threshold_m1"], s1.telemetry_summary()["threshold_m1"])

            # Tamper q_m1 on disk -> MUST fail closed!
            obj = json.loads(path.read_text(encoding="ascii"))
            obj["state"]["q_m1"] = 0.99
            path.write_text(json.dumps(obj), encoding="ascii")
            s3 = iml.LiquidImmuneSentinel(state_dir=sdir, sign_key=key)
            with self.assertRaises(ValueError):
                s3.load_state()

    def test_bounded_lru_lineage_cap(self) -> None:
        sentinel = iml.LiquidImmuneSentinel(max_lineages=32)
        for i in range(100):
            sentinel.observe(f"lin-{i}", [0.0] * 16, 3.0)
        self.assertEqual(sentinel.telemetry_summary()["active_lineages"], 32)

    def test_closed_loop_immune_engine_ml_never_evicts_uncorroborated_and_protects_esys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            sys_r = root / "sys"
            docs = home / "Documents"
            for d in (home, sys_r, docs):
                d.mkdir(parents=True)
            eng = hearth_immune.ImmuneEngine(
                state_dir=root / "state",
                home_root=home,
                sys_root=sys_r,
                protected_roots=[docs],
                preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
            )
            try:
                ransom = [1.0, 1.0, 0.0, 0.30, 0.0, 0.0, 0.0, 0.72, 0.78, 0.0, 0.25, 0.0, 0.72, 0.85, 0.0, 0.0]
                # 1. Uncorroborated threat MUST cap at M1 or M2 (never M3/M4!)
                ass, rep = eng.assess_telemetry("lin-ransom", ransom, 3.0, corroborated=False)
                self.assertGreaterEqual(ass.recommended_level, 1)
                self.assertIsNotNone(rep)
                assert rep is not None
                self.assertIn(rep.final_response, (hi_bindings.ResponseLevel.M1, hi_bindings.ResponseLevel.M2))
                self.assertNotEqual(rep.final_response, hi_bindings.ResponseLevel.M3)

                # 2. E_sys PID 1 MUST stay ALLOWED_M0 even on high ML threat score!
                _, rep_esys = eng.assess_telemetry("lin-esys", ransom, 3.0, pids=(1,), corroborated=True)
                self.assertIsNotNone(rep_esys)
                assert rep_esys is not None
                self.assertEqual(rep_esys.status, hi_bindings.HealStatus.ALLOWED_M0)

                # 3. thaw_incident() MUST unfreeze ml_sentinel calibration
                self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])
                eng.thaw_incident(rep.incident_id, mark_false_positive=False)
                self.assertFalse(eng.ml_sentinel.telemetry_summary()["frozen"])
            finally:
                eng.close()

    def test_monotone_anti_camouflage_and_suspend_gap_retention(self) -> None:
        # Benign padding (threads, reads, JIT) MUST NOT reduce active ransomware score
        base_atk = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.30, 0.65, 0.0, 0.14, 0.0, 0.40, 0.70, 0.0, 0.0]
        padded_atk = [0.0, 0.0, 0.0, 0.70, 1.0, 0.80, 0.0, 0.92, 0.65, 0.0, 0.95, 0.0, 0.40, 0.70, 0.0, 0.0]
        s_a, s_b = iml.LiquidImmuneSentinel(), iml.LiquidImmuneSentinel()
        for _ in range(10):
            ra = s_a.observe("a", base_atk, 3.0)
            rb = s_b.observe("b", padded_atk, 3.0)
        self.assertGreaterEqual(rb.score, ra.score - 1e-5)
        self.assertGreaterEqual(rb.recommended_level, 1)

        # Stage-1 credential harvest survives a 599s suspend gap + 15 idle ticks
        s_gap = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        cred = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.30, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.78]
        exfil = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.40, 0.10, 0.65, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0]
        for _ in range(3):
            s_gap.observe("gap", idle, 3.0)
        for _ in range(2):
            s_gap.observe("gap", cred, 3.0)
        s_gap.observe("gap", idle, 599.0)
        for _ in range(15):
            s_gap.observe("gap", idle, 15.0)
        peak_s2 = max(s_gap.observe("gap", exfil, 3.0).recommended_level for _ in range(6))
        self.assertGreaterEqual(peak_s2, 1)

    def test_risk_priority_cache_long_cgroup_isolation_and_strict_checkpoint(self) -> None:
        s = iml.LiquidImmuneSentinel(max_lineages=32)
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        atk = [1.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.70, 0.30, 0.35, 0.50, 0.15, 0.0, 0.45, 0.70, 0.0, 0.0]
        for _ in range(5):
            s.observe("hot-target", atk, 3.0)
        for i in range(60):
            s.observe(f"cold-decoy-{i}", idle, 3.0)
        self.assertEqual(s.telemetry_summary()["active_lineages"], 32)
        self.assertGreater(s.observe("hot-target", idle, 3.0).e_value, 10.0)

        # Long (>128 char) sibling cgroup paths MUST NOT collide and emitted lineage_id stays <= 96 chars
        prefix = "/sys/fs/cgroup/user.slice/" + ("x" * 130)
        ra = s.observe(prefix + "_attacker", atk, 3.0)
        rb = s.observe(prefix + "_benign", idle, 3.0)
        self.assertLessEqual(len(ra.lineage_id), 96)
        self.assertNotEqual(ra.lineage_id, rb.lineage_id)
        self.assertEqual(rb.recommended_level, 0)
        self.assertAlmostEqual(rb.e_value, 1.0, places=4)

        # Strict atomic load_state rejects bool/str-nan/missing-key without mutating live state
        with tempfile.TemporaryDirectory() as tmp:
            key = secrets.token_bytes(32)
            s_ck = iml.LiquidImmuneSentinel(state_dir=Path(tmp), sign_key=key)
            q_before = s_ck.telemetry_summary()["threshold_m1"]
            bad_payloads = [
                {"version": True, "state": {"anchor_sha256": s_ck._anchor_sha256, "q_m1": 0.39}},
                {
                    "version": 1,
                    "state": {
                        "anchor_m1": s_ck._anchor_m1, "anchor_m2": s_ck._anchor_m2,
                        "q_m1": 0.38, "pid_integral": "nan", "pid_prev_err": 0.0,
                        "frozen": False, "quarantined_adapt": 0, "anchor_sha256": s_ck._anchor_sha256,
                    },
                },
                {"version": 1, "state": {"anchor_sha256": s_ck._anchor_sha256, "q_m1": 0.399}},
            ]
            p = Path(tmp) / iml.CHECKPOINT_NAME
            for env in bad_payloads:
                env["mac"] = iml._sign_payload(env["state"], key)
                p.write_text(json.dumps(env), encoding="ascii")
                os.chmod(p, 0o600)
                with self.assertRaises(ValueError):
                    s_ck.load_state()
                self.assertEqual(s_ck.telemetry_summary()["threshold_m1"], q_before)

    def test_deep_eco_and_benign_jitter_skip_preservation(self) -> None:
        s = iml.LiquidImmuneSentinel()
        base = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        alt = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.115, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        for t in range(100):
            s.observe("eco-daemon", base, 35.0)
            s.observe("jitter-daemon", base if t % 2 == 0 else alt, 6.0)
        self.assertGreaterEqual(s.telemetry_summary()["wakeup_skip_pct"], 85.0)


if __name__ == "__main__":
    unittest.main()
