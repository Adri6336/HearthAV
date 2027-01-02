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
            s.observe("ultra-eco-daemon", base, 301.0)
        self.assertGreaterEqual(s.telemetry_summary()["wakeup_skip_pct"], 88.0)

    def test_global_16feature_monotonicity_and_write_delta_invariance(self) -> None:
        # Raising ANY of the 16 features (including write_delta=1.0, threads, sockets) must never reduce score
        base_slow = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.12, 0.12, 0.0, 0.12, 0.0, 0.135, 0.85, 0.0, 0.0]
        wd_padded = list(base_slow)
        wd_padded[8] = 1.0  # write_delta=1.0 junk-write padding (L5-RC1)
        wd_padded[7] = 0.90  # read_delta
        wd_padded[10] = 0.95  # threads
        s_a, s_b = iml.LiquidImmuneSentinel(), iml.LiquidImmuneSentinel()
        for _ in range(40):
            ra = s_a.observe("slow", base_slow, 8.0)
            rb = s_b.observe("slow_pad", wd_padded, 8.0)
        self.assertGreaterEqual(rb.raw_prob, ra.raw_prob - 1e-6)
        self.assertGreaterEqual(rb.score, ra.score - 1e-6)
        self.assertEqual(rb.recommended_level, 2)

        # Single-tick coordinate monotonicity across all 16 features
        base = [0.1] * 16
        s0 = iml.LiquidImmuneSentinel()
        r0 = s0.observe("m", base, 3.0)
        for j in range(16):
            bumped = list(base)
            bumped[j] = 0.95
            sj = iml.LiquidImmuneSentinel()
            rj = sj.observe("m", bumped, 3.0)
            self.assertGreaterEqual(rj.raw_prob, r0.raw_prob - 1e-6, f"Feature {j} broke monotonicity")

    def test_64kib_lineage_isolation_and_per_family_hot_diversity(self) -> None:
        # L5-RC4: 5,000-byte lineage IDs differing only at byte 1500 must NOT collide
        a_id = ("a" * 1500) + "ATTACKER" + ("z" * 3492)
        b_id = ("a" * 1500) + "BENIGN00" + ("z" * 3492)
        self.assertNotEqual(iml._canonical_lineage_id(a_id), iml._canonical_lineage_id(b_id))

        # L5-RC5: Subtle Stage-1 target survives a 160-worker single-family hot flood
        s = iml.LiquidImmuneSentinel(max_lineages=64)
        cred = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.28, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.78]
        hot_decoy = [1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.5, 0.4, 0.4, 0.0, 0.2, 0.0, 0.5, 0.8, 0.0, 0.0]
        exfil = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.40, 0.10, 0.65, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0]
        for _ in range(3):
            s.observe("subtle_cred_target", cred, 3.0)
        for i in range(160):
            s.observe(f"flood_bot_{i}", hot_decoy, 3.0)
        peak = max(s.observe("subtle_cred_target", exfil, 3.0).recommended_level for _ in range(5))
        self.assertGreaterEqual(peak, 1)

    def test_enc_swarm_bg_immunity_and_nan_threshold_fail_closed(self) -> None:
        # L5-RC3: Unrelated active background ticks must not decay enc swarm, and git push stays M0
        s = iml.LiquidImmuneSentinel()
        bg = [0.0, 0.0, 0.0, 0.45, 0.0, 0.30, 0.0, 0.50, 0.35, 0.25, 0.40, 0.0, 0.0, 0.0, 0.0, 0.0]
        enc = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.45, 0.0, 0.15, 0.0, 0.28, 0.55, 0.0, 0.0]
        git_push = [0.0, 0.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.45, 0.10, 0.65, 0.15, 0.0, 0.0, 0.0, 0.0, 0.32]
        peaks = []
        for w in range(8):
            peaks.append(s.observe(f"ransom_w{w}", enc, 3.0).recommended_level)
            for b in range(4):
                s.observe(f"bg_{b}", bg, 3.0)
        self.assertGreaterEqual(max(peaks), 1)
        self.assertEqual(s.observe("git_push", git_push, 3.0).recommended_level, 0)

        # L5-RC7: NaN / Inf m1_threshold passed to ImmuneEngine.handle_signal fails closed to M1
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in (root / "home" / "Documents", root / "sys"):
                d.mkdir(parents=True)
            eng = hearth_immune.ImmuneEngine(
                state_dir=root / "state",
                home_root=root / "home",
                sys_root=root / "sys",
                protected_roots=[root / "home" / "Documents"],
                preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
            )
            try:
                sig = hearth_immune.ThreatSignal(
                    incident_id="nan-thr-1",
                    score=0.55,
                    corroborated=False,
                    detector_sources=("liquid_sentinel",),
                    pids=(),
                    lineage_id="nan-thr-test",
                )
                rep = eng.handle_signal(
                    sig,
                    m1_threshold=float("nan"),
                    m2_threshold=float("inf"),
                )
                self.assertEqual(rep.final_response, hi_bindings.ResponseLevel.M1)
                self.assertEqual(rep.status, hi_bindings.HealStatus.THROTTLED_M1)
                # m1=0.60, m2=NaN -> m2 default MUST clamp to >= m1 + 0.20 = 0.80 so score=0.72 -> M1
                sig2 = hearth_immune.ThreatSignal(
                    incident_id="nan-thr-2",
                    score=0.72,
                    corroborated=False,
                    detector_sources=("liquid_sentinel",),
                    pids=(),
                    lineage_id="nan-thr-test-2",
                )
                rep2 = eng.handle_signal(sig2, m1_threshold=0.60, m2_threshold=float("nan"))
                self.assertEqual(rep2.final_response, hi_bindings.ResponseLevel.M1)
            finally:
                eng.close()

    def test_law5b_cliff_free_partial_enc_3tier_cache_and_scoped_swarm(self) -> None:
        # L5B-RC5: 70 KiB lineage IDs differing at byte 35,000 must NOT collide
        z = "Z" * 70_000
        self.assertNotEqual(
            iml._canonical_lineage_id(z[:35000] + "A" + z[35001:]),
            iml._canonical_lineage_id(z[:35000] + "B" + z[35001:]),
        )

        # L5B-RC4: 520 distinct non-hex hot families must NOT evict dormant Stage-1 cred latch
        s_mf = iml.LiquidImmuneSentinel()
        v_s1 = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.65]
        s_mf.observe("stage1_target", v_s1, 3.0)
        v_hot = [1.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.40, 0.0, 0.0, 0.50, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        letters = "ghijklmnopqrstuvwxyz"
        for i in range(520):
            fam = f"fam_{letters[(i // 400) % 20]}{letters[(i // 20) % 20]}{letters[i % 20]}"
            s_mf.observe(fam, v_hot, 3.0)
        self.assertIn("stage1_target", s_mf._lineages)

        # L5B-RC3: Scoped encryption swarm never weaponizes unrelated single-tick journald
        s_sw = iml.LiquidImmuneSentinel()
        v_atk = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.35, 0.0, 0.14, 0.0, 0.40, 0.60, 0.0, 0.0]
        for i in range(4):
            s_sw.observe(f"ransom_w_{i}", v_atk, 3.0)
        v_jour = [0.0, 0.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.38, 0.48, 0.0, 0.14, 0.0, 0.24, 0.44, 0.0, 0.0]
        self.assertEqual(s_sw.observe("innocent_journald", v_jour, 3.0).recommended_level, 0)

        # L5B-RC1: LockBit partial-file encryption (ren=0.45, ent=0.37) triggers >=M1
        s_lb = iml.LiquidImmuneSentinel()
        v_lb = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.40, 0.45, 0.0, 0.14, 0.0, 0.45, 0.37, 0.0, 0.0]
        self.assertGreaterEqual(max(s_lb.observe("lb", v_lb, 3.0).recommended_level for _ in range(15)), 1)

    def test_law5c_zero_idle_detonation_and_latch_family_diversity(self) -> None:
        # L5C-RC1: Benign 42s container pull followed by 20 min idle MUST stay M0 and skip >80% of idle ticks
        s = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        pull = [0.0, 0.0, 0.0, 0.48, 0.0, 0.35, 0.45, 0.55, 0.68, 0.65, 0.58, 0.0, 0.26, 0.42, 0.0, 0.0]
        for _ in range(14):
            self.assertEqual(s.observe("k3s", pull, 3.0).recommended_level, 0)
        # First idle tick transitions last_active_x; subsequent 20x60s idle ticks MUST stay M0 and skip!
        s.observe("k3s", idle, 3.0)
        idle_res = [s.observe("k3s", idle, 60.0) for _ in range(20)]
        self.assertEqual(max(r.recommended_level for r in idle_res), 0)
        self.assertGreaterEqual(sum(1 for r in idle_res if r.skipped_quiescent), 16)

        # L5C-RC4: 150 single-family Stage-1 latches MUST NOT evict an unrelated Stage-1 victim latch
        s_lf = iml.LiquidImmuneSentinel()
        v_vic = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.65]
        v_fld = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.72]
        s_lf.observe("victim_latch", v_vic, 3.0)
        for i in range(150):
            s_lf.observe(f"flood_latch_{i:03d}", v_fld, 3.0)
        self.assertIn("victim_latch", s_lf._lineages)

    def test_law5d_periodic_2job_daemon_m0_and_systemd_prefix_isolation(self) -> None:
        # L5D-RC1 (Theorem 2): Periodic 2-job containerd (Job 1 -> 15m idle -> Job 2) MUST stay M0!
        s = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        pull = [0.0, 0.0, 0.0, 0.48, 0.0, 0.35, 0.45, 0.55, 0.68, 0.65, 0.58, 0.0, 0.26, 0.42, 0.0, 0.0]
        for _ in range(14):
            self.assertEqual(s.observe("containerd", pull, 3.0).recommended_level, 0)
        s.observe("containerd", idle, 3.0)
        for _ in range(15):
            self.assertEqual(s.observe("containerd", idle, 60.0).recommended_level, 0)
        for _ in range(14):
            self.assertEqual(s.observe("containerd", pull, 3.0).recommended_level, 0)

        # L5D-RC2: systemd_rogue_0..3 MUST NOT collide with or throttle systemd-journald
        s_sys = iml.LiquidImmuneSentinel()
        v_rogue = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.35, 0.0, 0.14, 0.0, 0.40, 0.60, 0.0, 0.0]
        for i in range(4):
            s_sys.observe(f"systemd_rogue_{i}", v_rogue, 3.0)
        v_jrn = [0.0, 0.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.38, 0.48, 0.0, 0.14, 0.0, 0.24, 0.44, 0.0, 0.0]
        self.assertEqual(s_sys.observe("systemd-journald", v_jrn, 3.0).recommended_level, 0)

    def test_law5e_sliding_ttl_cron_bateman_multijob_and_suffix_safety(self) -> None:
        from unittest.mock import patch

        # L5E-RC1: Solo daily logrotate cron 24h later MUST NEVER self-detonate to M1/M2!
        clock = [1000.0]
        s_cron = iml.LiquidImmuneSentinel()
        v_log = [0.0, 0.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.36, 0.44, 0.0, 0.14, 0.0, 0.24, 0.38, 0.0, 0.0]
        with patch.object(iml, "_boottime_now", side_effect=lambda: clock[0]):
            for _ in range(10):
                clock[0] += 3.0
                self.assertEqual(s_cron.observe("logrotate_1001", v_log, 3.0).recommended_level, 0)
            clock[0] += 86400.0  # +24 hours later, fresh PID runs solo
            for _ in range(10):
                clock[0] += 3.0
                self.assertEqual(s_cron.observe("logrotate_2002", v_log, 3.0).recommended_level, 0)

        # L5E-RC2: 3-job periodic syncthing (10m gaps) & 5-job hourly containerd MUST stay M0!
        s_per = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        sync = [0.0, 0.0, 0.0, 0.35, 0.0, 0.15, 0.10, 0.42, 0.48, 0.45, 0.35, 0.0, 0.22, 0.40, 0.0, 0.0]
        for job in range(3):
            for _ in range(15):
                self.assertEqual(s_per.observe("syncthing", sync, 3.0).recommended_level, 0)
            if job < 2:
                s_per.observe("syncthing", idle, 3.0)
                for _ in range(10):
                    self.assertEqual(s_per.observe("syncthing", idle, 60.0).recommended_level, 0)

        # L5E-RC3: docker-ce & ssh-add stay isolated; 8 rogue fams never weaponize 1-tick journald
        self.assertEqual(iml._lineage_family("docker-ce"), "docker-ce")
        self.assertEqual(iml._lineage_family("ssh-add"), "ssh-add")
        s_wep = iml.LiquidImmuneSentinel()
        v_atk = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.35, 0.35, 0.0, 0.14, 0.0, 0.40, 0.60, 0.0, 0.0]
        for f in range(8):
            for _ in range(2):
                s_wep.observe(f"roguefam{f}_worker", v_atk, 3.0)
        v_innocent = [0.0, 0.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.35, 0.40, 0.0, 0.14, 0.0, 0.25, 0.36, 0.0, 0.0]
        self.assertEqual(s_wep.observe("systemd-journald", v_innocent, 3.0).recommended_level, 0)

    def test_law5f_bateman_latch_retention_and_zero_equilibrium_idle_decay(self) -> None:
        # L5F-RC1: Dormant Bateman u_lat MUST stay in _latch_keys across 10m suspend + 600-process churn!
        s_ch = iml.LiquidImmuneSentinel()
        idle = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0]
        pulse = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.24, 0.30, 0.0, 0.14, 0.0, 0.24, 0.44, 0.0, 0.0]
        peak_lvl = 0
        for rnd in range(12):
            r = s_ch.observe("trickle_survivor", pulse, 3.0)
            peak_lvl = max(peak_lvl, r.recommended_level)
            s_ch.observe("trickle_survivor", idle, 600.0)
            for d in range(600):
                s_ch.observe(f"ephemeral_{rnd}_{d}", idle, 3.0)
        self.assertEqual(peak_lvl, 2)

        # L5F-RC2: Zero-equilibrium fast units guarantee strict pure-idle non-growth (never M0 -> M1 while idle!)
        s_id = iml.LiquidImmuneSentinel()
        cred = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.66]
        for _ in range(4):
            r_act = s_id.observe("idle_test", cred, 3.0)
        prev = r_act.score
        for _ in range(30):
            r_idle = s_id.observe("idle_test", idle, 3.0)
            self.assertLessEqual(r_idle.score, prev + 1e-5)
            prev = r_idle.score

    def test_law5g_downloads_appimage_and_battery_build_m0(self) -> None:
        # L5G-RC2: Launching benign ~/Downloads/*.AppImage (download=1.0, zero malicious channels) MUST stay M0!
        s_dl = iml.LiquidImmuneSentinel()
        appimage = [1.0, 0.0, 0.0, 0.55, 0.0, 0.35, 0.0, 0.30, 0.20, 0.25, 0.40, 0.0, 0.0, 0.0, 0.0, 0.0]
        for _ in range(30):
            self.assertEqual(s_dl.observe("obsidian_appimage", appimage, 3.0).recommended_level, 0)

        # L5G-RC1: Laptop-battery (dt=12s) gcc & git gc builds (ent <= 0.08) MUST stay M0!
        s_bat = iml.LiquidImmuneSentinel()
        gcc_v = [0.0, 0.0, 0.0, 0.45, 0.0, 0.30, 0.20, 0.50, 0.55, 0.0, 0.60, 0.0, 0.12, 0.06, 0.0, 0.0]
        git_v = [0.0, 0.0, 0.0, 0.40, 0.0, 0.25, 0.10, 0.55, 0.50, 0.0, 0.45, 0.0, 0.10, 0.08, 0.0, 0.0]
        for _ in range(25):
            self.assertEqual(s_bat.observe("gcc_battery", gcc_v, 12.0).recommended_level, 0)
            self.assertEqual(s_bat.observe("git_gc_battery", git_v, 12.0).recommended_level, 0)

    def test_live_behavior_mem_delta_monitor_and_status_integration(self) -> None:
        from contextlib import redirect_stdout
        import io
        import subprocess
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        import behavior
        import mem_inspector_rules as mrules
        import monitor

        with tempfile.TemporaryDirectory(prefix="hav_ml_wire_") as tmp:
            root = Path(tmp)
            home = root / "home"
            docs = home / "Documents"
            state = home / ".local/state/hearthav-desktop"
            docs.mkdir(parents=True)
            state.mkdir(parents=True, mode=0o700)

            # 1. Changes.immune_activity stays 0.0 on 1 benign save, rises on encrypted extension rush
            changes = behavior.Changes(lambda *a, **kw: None)
            benign_doc = docs / "notes.txt"
            benign_doc.write_text("plain routine notes\n", encoding="utf-8")
            changes.record(benign_doc, 10.0, behavior.CLOSE_WRITE)
            self.assertEqual(changes.immune_activity(10.5), (0.0, 0.0))

            for i in range(5):
                enc = docs / f"doc{i}.pdf.locked"
                enc.write_bytes(os.urandom(4096))
                changes.record(enc, 12.0 + i * 0.1, behavior.MOVED_TO)
            ren_rate, ent_shift = changes.immune_activity(12.6)
            self.assertGreater(ren_rate, 0.5)
            # File names alone carry no measurement of content changes.
            self.assertEqual(ent_shift, 0.0)

            # 2. Monitor._sync_immune binds sign_key + observer and publishes live ml_sentinel in status
            mon = monitor.Monitor.__new__(monitor.Monitor)
            mon.settings = {"immune_heal": True, "watch_processes": True, "learn": True}
            mon.profile = SimpleNamespace(paused=False)
            mon.immune = None
            mon.immune_readonly_home = False
            mon._immune_readonly_reported = False
            mon._immune_ml_levels = {}
            mon.bulk = [docs]
            mon.burst = changes
            mon.startup = SimpleNamespace(last_change_at=-1e9)
            mon.deception = None
            mon.processes = behavior.Processes(lambda *a, **kw: None, [home / "Downloads"])
            mon.log = Mock()
            mon.reviews = Mock()

            with patch.object(monitor, "HOME", home), \
                    patch.object(monitor.events, "STATE", state), \
                    patch.object(monitor, "_home_is_readonly", return_value=False):
                mon._sync_immune()
                self.assertIsNotNone(mon.immune)
                self.addCleanup(lambda: mon.immune.close() if mon.immune else None)
                self.assertIsNotNone(mon.immune._sign_key)
                self.assertIsNotNone(mon.immune.ml_sentinel._sign_key)
                self.assertEqual(mon.processes.immune_observer, mon._observe_immune_telemetry)

                # 3. _safe_lineage_id preserves hyphenated family names while isolating PIDs
                lin_id = behavior._safe_lineage_id(("4242", b"99123", "/usr/bin/systemd-journald"))
                self.assertEqual(iml._lineage_family(lin_id), "systemd-journald")

                # 4. Processes._dispatch_immune_observation merges HearthMem delta -> assess_telemetry
                # Inject only the memory findings. The action layer still
                # needs a live, isolated fixture with a real process lifetime.
                child = subprocess.Popen(
                    [sys.executable, "-IB", "-c", "import time;time.sleep(30)"],
                    start_new_session=True,
                )
                self.addCleanup(child.wait, timeout=5)
                self.addCleanup(child.kill)
                base = f"/proc/{child.pid}"
                ident = behavior.process_identity(base, str(child.pid))
                rep_mem = mrules.InspectionReport(
                    pid=child.pid,
                    exe="/memfd:stage (deleted)",
                    mem_read_mode="tier1_vm_readv",
                    findings=[
                        mrules.MemFinding("mem.memfd_fileless_exec", "T1620", "high", "memfd"),
                        mrules.MemFinding("mem.cow_text_patch", "T1055", "high", "cow"),
                        mrules.MemFinding("mem.ai_apt_fileless_agent", "T1059", "high", "apt"),
                    ],
                )
                delta = mrules.to_immune_threat_delta(rep_mem)
                areas = behavior.ExecutableAreas(b"7f001000-7f002000 rwxp 00000000 00:00 0\n")
                mon.processes._pending_immune_obs[ident] = (
                    [1.0, 1.0, 1.0, 0.30, 1.0, 1.0, 0.0, 0.72, 0.78, 0.20, 0.25, 1.0],
                    3.0,
                    False,
                    True,
                    8192,
                )
                with (
                    patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
                ):
                    mon.processes._dispatch_immune_observation(
                        ident, base, ident[2], ident[0], areas, set(), delta
                    )
                    # Repeat at same threat level must deduplicate and not spam log.emit
                    first_emit_count = mon.log.emit.call_count
                    mon.processes._pending_immune_obs[ident] = (
                        [1.0, 1.0, 1.0, 0.30, 1.0, 1.0, 0.0, 0.72, 0.78, 0.20, 0.25, 1.0],
                        3.0,
                        False,
                        True,
                        8192,
                    )
                    mon.processes._dispatch_immune_observation(
                        ident, base, ident[2], ident[0], areas, set(), delta
                    )

                self.assertGreaterEqual(first_emit_count, 1)
                self.assertEqual(mon.log.emit.call_count, first_emit_count)
                emitted_rules = [c.kwargs.get("rule_id") for c in mon.log.emit.call_args_list]
                self.assertTrue(any(r in ("immune.ml_throttled", "immune.ml_frozen") for r in emitted_rules))

                # 5. Live snapshot includes ml_sentinel telemetry and strips volatile tick counts in state_key
                snap = mon._immune_status_snapshot()
                self.assertTrue(snap["active"])
                self.assertIn("ml_sentinel", snap)
                self.assertGreaterEqual(snap["ml_sentinel"]["total_ticks"], 2)
                sk = mon._status_state_key({"immune": snap, "updated": 1, "monotonic": 2})
                self.assertNotIn("total_ticks", sk["immune"]["ml_sentinel"])

                # 6. `hearthav immune status` prefers live monitor ml_sentinel when running
                buf = io.StringIO()
                with patch.object(hearth_immune, "_default_home_and_state", return_value=(home, state / "immune")), \
                        patch.object(hearth_immune, "_live_monitor_immune_status", return_value=snap), \
                        redirect_stdout(buf):
                    rc = hearth_immune.cli(["status"])
                self.assertEqual(rc, 0)
                cli_out = json.loads(buf.getvalue())
                self.assertTrue(cli_out["live_monitor_active"])
                self.assertGreaterEqual(cli_out["ml_sentinel"]["total_ticks"], 2)

    def test_immune_engine_checkpoint_persistence_tamper_and_cli_thaw(self) -> None:
        from contextlib import redirect_stdout
        import io
        import signal
        import subprocess
        import time

        with tempfile.TemporaryDirectory(prefix="hav_ml_thaw_") as tmp:
            root = Path(tmp)
            home = root / "home"
            sys_r = root / "sys"
            docs = home / "Documents"
            sdir = root / "immune_state"
            for d in (home, sys_r, docs, sdir):
                d.mkdir(parents=True, exist_ok=True)
            key = hearth_immune._load_or_create_immune_key(sdir, create=True)
            assert key is not None

            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                eng = hearth_immune.ImmuneEngine(
                    state_dir=sdir,
                    home_root=home,
                    sys_root=sys_r,
                    protected_roots=[docs],
                    preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
                    sign_key=key,
                )
                ransom = [1.0, 1.0, 0.0, 0.30, 0.0, 0.0, 0.0, 0.72, 0.78, 0.0, 0.25, 0.0, 0.72, 0.85, 0.0, 0.0]
                _ass, rep = eng.assess_telemetry(
                    "ransom-test", ransom, 3.0, pids=(proc.pid,), corroborated=False, incident_id="ml-thaw-1"
                )
                self.assertIsNotNone(rep)
                assert rep is not None
                self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])
                # Close persists immune-ml-v1.json automatically
                eng.close()
                ck_path = sdir / "ml" / iml.CHECKPOINT_NAME
                self.assertTrue(ck_path.is_file())

                # Reopening loads persisted frozen state automatically
                eng2 = hearth_immune.ImmuneEngine(
                    state_dir=sdir, home_root=home, sys_root=sys_r, protected_roots=[docs], sign_key=key
                )
                try:
                    self.assertFalse(eng2.ml_checkpoint_error)
                    self.assertTrue(eng2.ml_sentinel.telemetry_summary()["frozen"])
                finally:
                    eng2.close(save_checkpoint=False)

                # Separate CLI process `hearthav immune thaw` resumes process & unfreezes calibration
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = hearth_immune.cli([
                        "--state-dir", str(sdir),
                        "--home-root", str(home),
                        "--sys-root", str(sys_r),
                        "thaw", "ml-thaw-1",
                    ])
                self.assertEqual(rc, 0)
                thaw_out = json.loads(buf.getvalue())
                self.assertTrue(thaw_out["thawed"])
                self.assertFalse(thaw_out["ml_frozen"])
                # Verify process resumed (not stopped in 'T')
                time.sleep(0.05)
                stat_txt = Path(f"/proc/{proc.pid}/stat").read_text(encoding="ascii")
                self.assertNotEqual(stat_txt.rsplit(") ", 1)[-1].split()[0], "T")

                # Tamper checkpoint on disk -> fails closed and read-only status preserves error flag
                obj = json.loads(ck_path.read_text(encoding="ascii"))
                obj["state"]["q_m1"] = 0.99
                ck_path.write_text(json.dumps(obj), encoding="ascii")
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = hearth_immune.cli([
                        "--state-dir", str(sdir),
                        "--home-root", str(home),
                        "--sys-root", str(sys_r),
                        "status",
                    ])
                self.assertEqual(rc2, 0)
                st_out = json.loads(buf2.getvalue())
                self.assertTrue(st_out["ml_checkpoint_error"])
                self.assertAlmostEqual(st_out["ml_sentinel"]["threshold_m1"], iml.DEFAULT_ANCHOR_M1, places=5)
            finally:
                try:
                    os.kill(proc.pid, signal.SIGCONT)
                except OSError:
                    pass
                proc.kill()
                proc.wait(timeout=5)

    def test_concurrent_live_m1_throttle_cli_thaw_permanently_releases_via_ipc_and_fallback(self) -> None:
        from contextlib import redirect_stdout
        import io
        import select
        import signal
        import subprocess
        import threading
        import time

        for use_ipc in (True, False):
            with self.subTest(use_ipc=use_ipc), tempfile.TemporaryDirectory(prefix="hav_ml_conc_") as tmp:
                root = Path(tmp)
                home = root / "home"
                sys_r = root / "sys"
                docs = home / "Documents"
                sdir = root / "im"  # Short path so AF_UNIX sun_path stays well under 104 bytes.
                for d in (home, sys_r, docs, sdir):
                    d.mkdir(parents=True, exist_ok=True)
                key = hearth_immune._load_or_create_immune_key(sdir, create=True)
                assert key is not None

                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                stop_srv = threading.Event()
                srv_thread = None
                thaw_notified: list[tuple[str, str, bool]] = []
                eng = hearth_immune.ImmuneEngine(
                    state_dir=sdir,
                    home_root=home,
                    sys_root=sys_r,
                    protected_roots=[docs],
                    preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
                    sign_key=key,
                )
                try:
                    if use_ipc:
                        started = eng.start_control_server(
                            on_thaw=lambda inc, lin, fp: thaw_notified.append((inc, lin, fp))
                        )
                        self.assertTrue(started)

                        def _poll_loop() -> None:
                            fd = eng.control_fd()
                            while not stop_srv.is_set() and fd is not None:
                                r, _, _ = select.select([fd], [], [], 0.05)
                                if r:
                                    eng.poll_control()

                        srv_thread = threading.Thread(target=_poll_loop, daemon=True)
                        srv_thread.start()

                    # Trigger live M1 throttling (active SIGSTOP/SIGCONT damper worker thread)
                    # WITHOUT closing `eng`!
                    inc_id = f"ml-conc-{'ipc' if use_ipc else 'fb'}-1"
                    sig = hi_bindings.ThreatSignal(
                        incident_id=inc_id,
                        lineage_id="conc-throttle-lin",
                        pids=(proc.pid,),
                        score=0.48,
                        corroborated=False,
                        detector_sources=("immune_ml.liquid_ct",),
                    )
                    rep = eng.handle_signal(sig)
                    self.assertEqual(rep.status, hi_bindings.HealStatus.THROTTLED_M1)
                    eng.ml_sentinel.freeze_calibration()
                    self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])
                    tstate = eng.reflex._throttled.get(inc_id)
                    self.assertIsNotNone(tstate)
                    assert tstate is not None
                    damper_thread = tstate.thread
                    self.assertIsNotNone(damper_thread)
                    assert damper_thread is not None
                    self.assertTrue(damper_thread.is_alive())

                    # Separate CLI thaw while `eng` remains live and actively throttling.
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = hearth_immune.cli([
                            "--state-dir", str(sdir),
                            "--home-root", str(home),
                            "--sys-root", str(sys_r),
                            "thaw", inc_id, "--false-positive",
                        ])
                    self.assertEqual(rc, 0)
                    thaw_out = json.loads(buf.getvalue())
                    self.assertTrue(thaw_out["thawed"])
                    self.assertFalse(thaw_out["ml_frozen"])
                    self.assertEqual(
                        thaw_out["handled_by"],
                        "live_monitor" if use_ipc else "direct_fallback",
                    )

                    # Damper thread must terminate permanently and never re-stop the process.
                    damper_thread.join(timeout=0.5)
                    self.assertFalse(damper_thread.is_alive())
                    self.assertNotIn(inc_id, eng.reflex._throttled)
                    for _ in range(8):
                        time.sleep(0.015)
                        stat_txt = Path(f"/proc/{proc.pid}/stat").read_text(encoding="ascii")
                        self.assertNotEqual(stat_txt.rsplit(") ", 1)[-1].split()[0], "T")

                    # Live engine calibration and circuit breaker stay synchronized and checkpoint cleanly.
                    eng.sync_external_control()
                    self.assertFalse(eng.ml_sentinel.telemetry_summary()["frozen"])
                    self.assertEqual(len(eng.circuit_breaker._fp_events), 1)
                    if use_ipc:
                        self.assertEqual(len(thaw_notified), 1)
                        self.assertEqual(thaw_notified[0][0], inc_id)
                        self.assertTrue(thaw_notified[0][2])
                    eng.checkpoint_ml()
                    ck = json.loads((sdir / "ml" / iml.CHECKPOINT_NAME).read_text(encoding="ascii"))
                    self.assertFalse(ck["state"]["frozen"])
                finally:
                    stop_srv.set()
                    if srv_thread is not None:
                        srv_thread.join(timeout=1.0)
                    eng.close()
                    try:
                        os.kill(proc.pid, signal.SIGCONT)
                    except OSError:
                        pass
                    proc.kill()
                    proc.wait(timeout=5)

    def test_live_monitor_pre_write_preservation_and_automatic_ransomware_rollback(self) -> None:
        import signal
        import subprocess
        import time
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        import behavior
        import monitor

        with tempfile.TemporaryDirectory(prefix="hav_ml_shadow_live_") as tmp:
            root = Path(tmp)
            home = root / "home"
            docs = home / "Documents"
            state = root / "state"
            for d in (home, docs, state):
                d.mkdir(parents=True, exist_ok=True)
            tax_doc = docs / "tax_2026.txt"
            safe_doc = docs / "notes.md"
            tax_orig = b"Original 2026 Tax Filing - Confidential\n"
            safe_orig = b"Untouched meeting notes\n"
            tax_doc.write_bytes(tax_orig)
            safe_doc.write_bytes(safe_orig)

            mon = monitor.Monitor.__new__(monitor.Monitor)
            mon.settings = {"watch_processes": True, "immune_heal": True, "learn": False}
            mon.profile = SimpleNamespace(paused=True)
            mon.immune = None
            mon.immune_readonly_home = False
            mon._immune_readonly_reported = False
            mon._immune_ml_levels = {}
            mon.bulk = [docs]
            mon.roots = []
            mon.root_paths = set()
            mon.log = Mock()
            mon.reviews = Mock()
            mon.deception = None
            mon.burst = behavior.Changes(Mock())
            mon.startup = SimpleNamespace(last_change_at=-1e9)
            mon.processes = behavior.Processes(Mock(), [])
            mon.tasks = Mock()
            mon.quick = Mock()
            mon.sweeps = []
            mon.reset_at = None
            mon.problem = Mock()

            hearth_immune.initialize_baseline(home=home, state_dir=state / "immune")
            fake_statvfs = SimpleNamespace(f_flag=0)
            writer_proc = None
            attacker_proc = None
            try:
                with patch.object(monitor, "HOME", home), \
                        patch.object(monitor.events, "STATE", state), \
                        patch.object(monitor.os, "statvfs", return_value=fake_statvfs):
                    mon._sync_immune()
                    assert mon.immune is not None
                    self.assertGreaterEqual(mon.immune.shadow.stats()["clean_baseline_entries"], 2)
                    self.assertIsNone(mon.processes.immune_pre_write_observer)
                    self.assertEqual(mon.processes.immune_protected_roots, (docs.resolve(),))

                    # New document created during calm period is preserved by calm bulk sweep.
                    draft_doc = docs / "draft.txt"
                    draft_orig = b"Draft architecture notes v1\n"
                    draft_doc.write_bytes(draft_orig)
                    mon._preserve_bulk_dir_clean(docs)
                    self.assertGreaterEqual(mon.immune.shadow.stats()["clean_baseline_entries"], 3)

                    # An idle editor must never acquire a permanent rollback alias.
                    writer_proc = subprocess.Popen(
                        [sys.executable, "-c",
                         "import sys, time; f = open(sys.argv[1], 'r+b'); time.sleep(30)",
                         str(draft_doc)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        if behavior._proc_protected_write_paths(f"/proc/{writer_proc.pid}", (docs,)):
                            break
                        time.sleep(0.02)
                    writer_base = f"/proc/{writer_proc.pid}"
                    w_ident = behavior.process_identity(writer_base, str(writer_proc.pid))
                    areas = behavior.ExecutableAreas(b"")
                    mon.processes._pending_immune_obs[w_ident] = ([0.0] * 12, 3.0, True, False, 0)
                    with patch.object(monitor.self_identity, "is_hearthav_process", return_value=False):
                        mon.processes._dispatch_immune_observation(
                            w_ident, writer_base, w_ident[2], w_ident[0], areas, set(), {}
                        )
                    w_lin = behavior._safe_lineage_id(w_ident)
                    self.assertNotIn((str(draft_doc.resolve()), w_lin), mon.immune.shadow._path_lineage_entry)
                    self.assertTrue(mon.immune.shadow.baseline_matches_path(draft_doc))
                    writer_proc.kill()
                    writer_proc.wait(timeout=5)
                    writer_proc = None

                    # A fresh guest-only writer holds the two fixture documents.
                    # Sample before it saves one and removes the other.
                    attacker_proc = subprocess.Popen(
                        [sys.executable, "-IB", "-c", """
from pathlib import Path
import sys
import time
doc, draft = map(Path, sys.argv[1:])
with doc.open('r+b') as first, draft.open('r+b') as second:
    print('ready', flush=True)
    assert sys.stdin.readline() == 'save\\n'
    first.write(b'fixture revision')
    draft.unlink()
print('saved', flush=True)
time.sleep(30)
""", str(tax_doc), str(draft_doc)],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    self.addCleanup(attacker_proc.stdin.close)
                    self.addCleanup(attacker_proc.stdout.close)
                    self.assertEqual(attacker_proc.stdout.readline(), b"ready\n")
                    base = f"/proc/{attacker_proc.pid}"
                    actor = behavior.process_identity(base, str(attacker_proc.pid))
                    mon.processes._prune_immune_observations({actor})
                    mon.processes._pending_immune_obs[actor] = ([0.0] * 12, 3.0, True, False, 0)
                    mon.processes._dispatch_immune_observation(actor, base, actor[2], actor[0], areas, set(), {})
                    before_write = behavior.io_counters(base)[1]
                    attacker_proc.stdin.write(b"save\n")
                    attacker_proc.stdin.flush()
                    self.assertEqual(attacker_proc.stdout.readline(), b"saved\n")
                    self.assertTrue(tax_doc.read_bytes().startswith(b"fixture revision"))
                    self.assertFalse(draft_doc.exists())
                    # An unrelated editor saves work during the same interval.
                    notes = safe_orig + b"Meeting notes from a parallel session\n"
                    safe_doc.write_bytes(notes)
                    now = time.monotonic()
                    for idx in range(4):
                        mon.burst.record(docs / f"f{idx}.txt.locked", now, behavior.MOVED_TO)
                    mon.burst.record(tax_doc, now, behavior.CLOSE_WRITE)
                    mon.burst.record(draft_doc, now, behavior.DELETE)
                    mon.burst.record(safe_doc, now, behavior.CLOSE_WRITE)
                    delta = behavior.io_counters(base)[1] - before_write
                    self.assertGreater(delta, 0)
                    self.assertFalse(mon.processes.recovery_paths(mon.burst, int(actor[0]), int(actor[1]), now))
                    mon.processes._pending_immune_obs[actor] = ([0.0] * 12, 3.0, False, False, delta)
                    mon.processes._dispatch_immune_observation(actor, base, actor[2], actor[0], areas, set(), {})

                    # Active burst must NOT overwrite clean baseline shadows with encrypted data!
                    mon._preserve_bulk_dir_clean(docs)

                    # Confirmed deception.major triggers M2->M3->M4 automatic rollback!
                    observed = (attacker_proc.pid, monitor.hearth_mesh.read_proc_start_ticks(attacker_proc.pid))
                    self.assertGreater(observed[1], 0)
                    mon.deception = SimpleNamespace(recent_attributed_proc=Mock(return_value=observed))
                    with patch.object(monitor.self_identity, "is_hearthav_process", return_value=False), \
                            patch.object(monitor.self_identity, "hearthav_sibling_pids", return_value=()):
                        mon._dispatch_immune_major()

                    attacker_proc.wait(timeout=5)
                    self.assertIsNotNone(attacker_proc.poll())
                    attacker_proc = None

                    # Only the two documents observed with this writer are restored.
                    self.assertEqual(tax_doc.read_bytes(), tax_orig)
                    self.assertEqual(draft_doc.read_bytes(), draft_orig)
                    self.assertEqual(safe_doc.read_bytes(), notes)
                    self.assertFalse(mon.immune.shadow._baseline_bindings)

                    # Verify SHA-256 RestoreProofs exist in AuditLedger for 1-click undo.
                    proofs = mon.immune.ledger._conn.execute(
                        "SELECT incident_id, target_path FROM vault_proofs WHERE operation='shadow_rollback'"
                    ).fetchall()
                    restored_paths = {row[1] for row in proofs}
                    self.assertEqual(restored_paths, {str(tax_doc.resolve()), str(draft_doc.resolve())})
                    inc_id = proofs[0][0]
                    undo_rcpt = mon.immune.undo_incident(inc_id, actor="user")
                    self.assertGreaterEqual(undo_rcpt.restored_count, 2)
                    self.assertFalse(undo_rcpt.failed)
                    self.assertEqual(safe_doc.read_bytes(), notes)
            finally:
                if mon.immune is not None:
                    mon.immune.close()
                for p in (writer_proc, attacker_proc):
                    if p is not None:
                        try:
                            os.kill(p.pid, signal.SIGCONT)
                        except OSError:
                            pass
                        p.kill()
                        p.wait(timeout=5)

    def test_boottime_now_uses_clock_boottime_with_monotonic_fallback(self) -> None:
        from unittest.mock import patch

        with patch.object(iml.time, "clock_gettime", return_value=4321.5) as cg:
            self.assertEqual(iml._boottime_now(), 4321.5)
            cg.assert_called_once_with(iml.time.CLOCK_BOOTTIME)

        with patch.object(iml, "time") as fake_time:
            del fake_time.CLOCK_BOOTTIME
            fake_time.monotonic.return_value = 99.25
            self.assertEqual(iml._boottime_now(), 99.25)
            fake_time.monotonic.assert_called_once()

    def test_rt1_obs_ts_clamp_and_sustained_high_entropy_write_escalation(self) -> None:
        # Backdated/replayed obs_ts clamps dt_f=0.0 and does not rewind last_obs_ts or inflate accumulator.
        s_ts = iml.LiquidImmuneSentinel()
        in_place = [0.0] * 12 + [0.0, 1.0, 0.0, 0.0]
        s_ts.observe("ts-lin", in_place, 3.0, obs_ts=100.0)
        acc0 = s_ts._lineages["ts-lin"].ent_write_acc
        s_ts.observe("ts-lin", in_place, 60.0, obs_ts=90.0)
        self.assertEqual(s_ts._lineages["ts-lin"].last_obs_ts, 100.0)
        self.assertEqual(s_ts._lineages["ts-lin"].ent_write_acc, acc0)

        # Sustained in-place (ren=0.0, ent=1.0) and slow (ren=0.011, ent=1.0) escalate to M1/M2.
        for ren in (0.0, 0.011):
            s_atk = iml.LiquidImmuneSentinel()
            vec = [0.0] * 12 + [ren, 1.0, 0.0, 0.0]
            peak = max(s_atk.observe(f"enc-{ren}", vec, 3.0).recommended_level for _ in range(45))
            self.assertIn(peak, (1, 2), ren)

        # Benign gzip/gpg/ffmpeg (ent=0.90, ren=0.01) remains strictly M0 even over 120 ticks.
        s_ben = iml.LiquidImmuneSentinel()
        gzip_v = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.8, 0.0, 0.0, 0.0, 0.01, 0.9, 0.0, 0.0]
        self.assertEqual(max(s_ben.observe("gzip", gzip_v, 3.0).recommended_level for _ in range(120)), 0)


if __name__ == "__main__":
    unittest.main()
