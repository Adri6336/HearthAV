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
            finally:
                eng.close()


if __name__ == "__main__":
    unittest.main()
