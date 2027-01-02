# SPDX-License-Identifier: GPL-2.0-only
"""Wave 5C unit tests: Conformal PID bounded upward adaptation, 6-family swarm, and stress eval."""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune_ml as iml


class TestWave5CImmuneCalibration(unittest.TestCase):
    def test_conformal_pid_bounded_upward_adaptation_and_checkpoint_roundtrip(self) -> None:
        """Elevated-normal verified benign ticks gently raise q_m1 within [0.31, 0.40]."""
        sentinel = iml.LiquidImmuneSentinel()
        elev = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.1, 0.1, 0.2, 0.12, 0.0, 0.0, 0.0, 0.8, 0.0]
        hi = iml.DEFAULT_ANCHOR_M1 + iml.MAX_PID_UPWARD_SHIFT
        lo = iml.DEFAULT_ANCHOR_M1 - iml.MAX_PID_DOWNWARD_SHIFT

        # End-to-end observe(): ticks 1-12 stay < 0.14; ticks 13-14 hit 0.1417 & 0.18 with e_val == 1.0.
        for t in range(1, 15):
            res = sentinel.observe("benign_elev_0", elev, 3.0, allow_adapt=True, is_benign_hint=True)
            self.assertGreaterEqual(res.threshold_m1, lo - 1e-6)
            self.assertLessEqual(res.threshold_m1, hi + 1e-6)
            self.assertLessEqual(res.recommended_level, 2)
            if t == 12:
                self.assertEqual(sentinel.telemetry_summary()["threshold_m1"], iml.DEFAULT_ANCHOR_M1)
        first_rise = sentinel.telemetry_summary()["threshold_m1"]
        self.assertGreater(first_rise, iml.DEFAULT_ANCHOR_M1)
        self.assertLess(first_rise - iml.DEFAULT_ANCHOR_M1, 0.005)

        # Sustained elevated-normal verified benign updates clamp strictly at anchor + MAX_PID_UPWARD_SHIFT.
        st = iml._LineageState("benign_elev_steady")
        for _ in range(250):
            sentinel._update_conformal_pid(st, 0.25, 0.25)
            self.assertGreaterEqual(sentinel._q_m1, lo - 1e-9)
            self.assertLessEqual(sentinel._q_m1, hi + 1e-9)

        summary = sentinel.telemetry_summary()
        self.assertAlmostEqual(summary["threshold_m1"], hi, places=5)
        self.assertEqual(summary["quarantined_adapt"], 0)
        self.assertGreaterEqual(sentinel._pid_integral, 0.0)
        self.assertLessEqual(sentinel._pid_integral, 0.20)
        self.assertLessEqual(abs(sentinel._pid_prev_err), 1.0)

        with tempfile.TemporaryDirectory() as tmp:
            key = secrets.token_bytes(32)
            sdir = Path(tmp) / "ml"
            path = sentinel.checkpoint_state(sdir, key)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            reloaded = iml.LiquidImmuneSentinel(state_dir=sdir, sign_key=key)
            self.assertTrue(reloaded.load_state())
            self.assertAlmostEqual(reloaded.telemetry_summary()["threshold_m1"], hi, places=5)

    def test_conformal_pid_boiling_frog_unhinted_and_frozen_resistance(self) -> None:
        """High-risk scores, rising e-values, unhinted ticks, and frozen state never raise q_m1."""
        sentinel = iml.LiquidImmuneSentinel()
        elev = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.1, 0.1, 0.2, 0.12, 0.0, 0.0, 0.0, 0.8, 0.0]

        # Unhinted or allow_adapt=False ticks never adapt q_m1 even in [0.14, 0.32).
        for _ in range(14):
            sentinel.observe("unhinted", elev, 3.0, allow_adapt=True, is_benign_hint=False)
            sentinel.observe("noadapt", elev, 3.0, allow_adapt=False, is_benign_hint=True)
        self.assertEqual(sentinel.telemetry_summary()["threshold_m1"], iml.DEFAULT_ANCHOR_M1)
        self.assertEqual(sentinel.telemetry_summary()["quarantined_adapt"], 0)

        # Direct boundary checks: max(raw_prob, eff_score) >= anchor_m1 - 0.03 (0.32) quarantines.
        st = iml._LineageState("bf")
        st.e_val = 1.0
        sentinel._update_conformal_pid(st, 0.32, 0.32)
        sentinel._update_conformal_pid(st, 0.32, 0.20)
        sentinel._update_conformal_pid(st, 0.20, 0.32)
        self.assertEqual(sentinel._q_m1, iml.DEFAULT_ANCHOR_M1)
        self.assertEqual(sentinel._quarantined_adapt, 3)

        # Rising e-value (> 1.25) quarantines even when eff_score is inside [0.14, 0.32).
        st.e_val = 1.26
        sentinel._update_conformal_pid(st, 0.20, 0.20)
        self.assertEqual(sentinel._q_m1, iml.DEFAULT_ANCHOR_M1)
        self.assertEqual(sentinel._quarantined_adapt, 4)

        # End-to-end sustained high-risk ticks quarantine once e_val > 1.25 or score >= 0.32.
        s_attack = iml.LiquidImmuneSentinel()
        for _ in range(30):
            s_attack.observe("sustained_elev", elev, 3.0, allow_adapt=True, is_benign_hint=True)
        info_atk = s_attack.telemetry_summary()
        self.assertGreater(info_atk["quarantined_adapt"], 0)
        self.assertLessEqual(info_atk["threshold_m1"], iml.DEFAULT_ANCHOR_M1 + iml.MAX_PID_UPWARD_SHIFT)
        # Continuing high-risk ticks after quarantine must not move q_m1 at all.
        q_locked = info_atk["threshold_m1"]
        for _ in range(20):
            s_attack.observe("sustained_elev", elev, 3.0, allow_adapt=True, is_benign_hint=True)
        self.assertEqual(s_attack.telemetry_summary()["threshold_m1"], q_locked)

        # Frozen sentinel ignores elevated-normal benign ticks without changing q_m1.
        s_frz = iml.LiquidImmuneSentinel()
        s_frz.freeze_calibration()
        st_f = iml._LineageState("frz")
        s_frz._update_conformal_pid(st_f, 0.20, 0.20)
        self.assertEqual(s_frz._q_m1, iml.DEFAULT_ANCHOR_M1)
        self.assertEqual(s_frz._quarantined_adapt, 0)

    def test_conformal_pid_calm_decay_returns_to_anchor(self) -> None:
        """Calm ticks (eff_score < 0.14) decay pid_integral and q_m1 back to anchor_m1."""
        sentinel = iml.LiquidImmuneSentinel()
        st = iml._LineageState("adapt")
        hi = iml.DEFAULT_ANCHOR_M1 + iml.MAX_PID_UPWARD_SHIFT
        for _ in range(200):
            sentinel._update_conformal_pid(st, 0.25, 0.25)
        self.assertAlmostEqual(sentinel._q_m1, hi, places=6)
        self.assertGreater(sentinel._pid_integral, 0.0)
        self.assertLessEqual(sentinel._pid_integral, 0.20)

        prev_int = sentinel._pid_integral
        calm = [0.0] * 16
        sentinel.observe("calm_lin", calm, 3.0, allow_adapt=True, is_benign_hint=True)
        self.assertAlmostEqual(sentinel._q_m1, hi - 0.0005, places=6)
        self.assertAlmostEqual(sentinel._pid_integral, prev_int * 0.95, places=7)
        self.assertEqual(sentinel._pid_prev_err, 0.0)

        for idx in range(120):
            sentinel.observe(f"calm_lin_{idx}", calm, 3.0, allow_adapt=True, is_benign_hint=True)
        self.assertAlmostEqual(sentinel.telemetry_summary()["threshold_m1"], iml.DEFAULT_ANCHOR_M1, places=5)
        self.assertEqual(sentinel._q_m1, iml.DEFAULT_ANCHOR_M1)

    def test_six_family_swarm_and_five_family_innocent_immunity(self) -> None:
        """6 concurrent encrypting families trigger storm bonus; <=5 never weaponize 1-tick clean daemon."""
        v_atk = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.35, 0.0, 0.14, 0.0, 0.40, 0.60, 0.0, 0.0]
        v_clean_hi = [0.0, 0.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.38, 0.48, 0.0, 0.14, 0.0, 0.25, 0.48, 0.0, 0.0]
        v_clean_lo = [0.0, 0.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.38, 0.48, 0.0, 0.14, 0.0, 0.25, 0.36, 0.0, 0.0]
        phi_hi = iml._project_phi(v_clean_hi)
        self.assertEqual(phi_hi[7], 0.0)
        self.assertGreaterEqual(max(phi_hi[7], phi_hi[10]), 0.45)

        clock = [5000.0]
        with patch.object(iml, "_boottime_now", side_effect=lambda: clock[0]):
            # 4 attackers + 1 innocent clean-origin daemon = 5 distinct families -> NOT weaponized.
            s5 = iml.LiquidImmuneSentinel()
            for f in range(4):
                clock[0] += 1.0
                s5.observe(f"stormfam{f}_worker", v_atk, 3.0)
            clock[0] += 1.0
            r5 = s5.observe("innocent_clean", v_clean_hi, 3.0)
            self.assertEqual(len(s5._swarm_global_enc_fams), 5)
            self.assertEqual(r5.recommended_level, 0)
            self.assertLess(r5.raw_prob, 0.05)

            # 5 attackers + 6th encrypting family within 60s -> storm bonus fires cleanly.
            s6 = iml.LiquidImmuneSentinel()
            for f in range(5):
                clock[0] += 1.0
                s6.observe(f"stormfam{f}_worker", v_atk, 3.0)
            clock[0] += 1.0
            r6 = s6.observe("sixth_family", v_clean_hi, 3.0)
            self.assertEqual(len(s6._swarm_global_enc_fams), 6)
            self.assertIn(r6.recommended_level, (1, 2))
            self.assertGreater(r6.raw_prob, r5.raw_prob + 0.20)

            # Even with 6 families active, low enc_act (< 0.45) 1-tick clean daemon stays M0.
            clock[0] += 1.0
            r_lo = s6.observe("quiet_journald", v_clean_lo, 3.0)
            self.assertEqual(r_lo.recommended_level, 0)

            # After > 60s expiry, stale storm families do not trigger on a fresh 1-tick clean daemon.
            clock[0] += 61.0
            r_exp = s6.observe("fresh_after_ttl", v_clean_hi, 3.0)
            self.assertEqual(r_exp.recommended_level, 0)

    def test_hard_benign_stress_scenarios_zero_fps(self) -> None:
        """All hard-benign desktop stress profiles stay strictly M0 across sustained ticks."""
        profiles = {
            "browser_jit": [0.0, 0.0, 0.0, 0.5, 0.25, 0.0, 0.0, 0.0, 0.0, 0.4, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0],
            "gcc_rustc_build": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.6, 0.7, 0.0, 0.0, 0.0, 0.5, 0.05, 0.0, 0.0],
            "gzip_gpg_ffmpeg": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.8, 0.0, 0.0, 0.0, 0.01, 0.9, 0.0, 0.0],
        }
        for name, vec in profiles.items():
            s = iml.LiquidImmuneSentinel()
            res = [s.observe(name, vec, 3.0, allow_adapt=True, is_benign_hint=True) for _ in range(60)]
            self.assertEqual(max(r.recommended_level for r in res), 0, f"FP on {name}")
            self.assertLess(max(r.score for r in res), iml.DEFAULT_ANCHOR_M1)

        # Multi-app desktop session: 5 concurrent clean-origin apps sharing one sentinel.
        desktop_apps = {
            **profiles,
            "vscode_lsp": [0.0, 0.0, 0.0, 0.45, 0.10, 0.20, 0.0, 0.40, 0.35, 0.25, 0.45, 0.0, 0.08, 0.04, 0.0, 0.0],
            "desktop_idle": [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.01, 0.10, 0.12, 0.0, 0.0, 0.0, 0.0, 0.0],
        }
        shared = iml.LiquidImmuneSentinel()
        for _ in range(60):
            for app_name, vec in desktop_apps.items():
                r = shared.observe(app_name, vec, 3.0, allow_adapt=True, is_benign_hint=True)
                self.assertEqual(r.recommended_level, 0, f"FP on desktop app {app_name}")

    def test_synthetic_attack_recall_capped_at_m2(self) -> None:
        """All synthetic attacks trigger M1 or M2 (100% recall) and ML alone never exceeds M2."""
        attacks = {
            "fast_ransomware": (
                [1.0, 1.0, 0.0, 0.30, 0.0, 0.0, 0.0, 0.72, 0.78, 0.0, 0.25, 0.0, 0.72, 0.85, 0.0, 0.0],
                3.0,
                30,
            ),
            "slow_drip_25x5m": (
                [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.12, 0.12, 0.0, 0.12, 0.0, 0.135, 0.85, 0.0, 0.0],
                300.0,
                25,
            ),
            "credential_exfil": (
                [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.28, 0.0, 0.60, 0.12, 0.0, 0.0, 0.0, 0.0, 0.78],
                3.0,
                30,
            ),
            "fileless_rwx": (
                [0.0, 1.0, 1.0, 0.50, 0.80, 0.50, 0.40, 0.10, 0.0, 0.50, 0.30, 0.50, 0.0, 0.0, 0.0, 0.0],
                3.0,
                30,
            ),
        }
        detected = 0
        for name, (vec, dt, ticks) in attacks.items():
            s = iml.LiquidImmuneSentinel()
            res = [s.observe(name, vec, dt) for _ in range(ticks)]
            peak_lvl = max(r.recommended_level for r in res)
            self.assertIn(peak_lvl, (1, 2), f"Unexpected level {peak_lvl} for {name}")
            if peak_lvl >= 1:
                detected += 1

        # 6-family concurrent swarm attack (all 1-tick clean-origin, phi[7] == 0, enc_act >= 0.45).
        v_sw = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.35, 0.0, 0.14, 0.0, 0.25, 0.48, 0.0, 0.0]
        clock = [9000.0]
        s_sw = iml.LiquidImmuneSentinel()
        with patch.object(iml, "_boottime_now", side_effect=lambda: clock[0]):
            sw_res = []
            for idx in range(6):
                clock[0] += 1.0
                sw_res.append(s_sw.observe(f"swarm_fam_{idx}", v_sw, 3.0))
        sw_peak = max(r.recommended_level for r in sw_res)
        self.assertIn(sw_peak, (1, 2))
        if sw_peak >= 1:
            detected += 1

        self.assertEqual(detected, 5)


if __name__ == "__main__":
    unittest.main()
