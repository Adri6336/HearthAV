# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive HearthMesh v2 (Session 14) unit, parity, security, and integration tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import random
import select
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import behavior
import core_alerts
import hearth_mesh
import hearth_mesh_bridge as bridge
import hearth_mesh_rules as rules
import monitor

SEC = 1_000_000_000
MS = 1_000_000
CANARY = "HM2_PII_CANARY_98f3a1_secret_user_path"
HMAC_KEY = b"hm2-unit-test-key-32-bytes-01234"


class TestHearthMeshV2Core(unittest.TestCase):
    def test_design_contract_constants_and_mixture_exact_weights(self) -> None:
        self.assertEqual(rules.FIXED_MEMORY_BUDGET_BYTES, 655_360)
        self.assertEqual(rules.MAX_CLUSTER_HOT, 64)
        self.assertEqual(rules.MAX_CLUSTER_COLD, 64)
        self.assertEqual(rules.MAX_CLUSTER_RECORDS, 16)
        self.assertEqual(rules.MAX_CLUSTER_CONTRIB_PER_PID, 2.0)
        self.assertEqual(rules.CHECKPOINT_MAX_BYTES, 32_768)
        self.assertEqual(rules.CHECKPOINT_VERSION, 2)
        self.assertEqual(rules.CHECKPOINT_MAGIC, b"HMESHV2\0")
        self.assertAlmostEqual(
            rules.W_NULL + rules.W_AVG + len(rules.COHERENT_PAIRS) * rules.W_PAIR + rules.W_PROD,
            1.0,
            places=12,
        )
        self.assertEqual(rules.mode_thresholds("adaptive"), (1.05, 1.95, 2.65, 3.95))
        self.assertEqual(rules.mode_thresholds("strict"), (0.90, 1.70, 2.30, 3.45))

    def test_round1_blue_hardening_regressions(self) -> None:
        t0 = 6000 * SEC

        # RC-02: E_sys sibling cannot launder into SessionCluster
        e02 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e02.register_exec_role(1050, 1050, "/usr/bin/gnome-shell")
        e02.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=5.0, pid=1050, start_ns=1050, lineage_id=1050,
            cause_key=600201, session_key=0xE002,
        ))
        v02 = e02.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.0, pid=6002, start_ns=6002, lineage_id=6002,
            cause_key=600202, session_key=0xE002,
        ))
        self.assertLess(v02.response_level, 3)

        # RC-03: Escalated cluster survives 70 weak dummy sessions
        e03 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e03.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=4.5, pid=6031, start_ns=6031, lineage_id=6031,
            cause_key=603101, session_key=0xA102,
        ))
        e03.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=4.5, pid=6032, start_ns=6032, lineage_id=6032,
            cause_key=603201, session_key=0xA102,
        ))
        for d in range(70):
            sk = 0xF000 + d
            e03.ingest(rules.MeshObservation(
                ts_ns=t0 + 2 * SEC + d * 100 * MS, plane=rules.PLANE_KERNEL,
                tactic=rules.TAC_CREDENTIAL, e_value=2.5,
                pid=12000 + d * 2, start_ns=12000 + d * 2, lineage_id=12000 + d * 2,
                cause_key=820000 + d * 2, session_key=sk,
            ))
            e03.ingest(rules.MeshObservation(
                ts_ns=t0 + 2 * SEC + d * 100 * MS + 50 * MS, plane=rules.PLANE_STATIC,
                tactic=rules.TAC_PERSISTENCE, e_value=2.5,
                pid=12001 + d * 2, start_ns=12001 + d * 2, lineage_id=12001 + d * 2,
                cause_key=820001 + d * 2, session_key=sk,
            ))
        v03 = e03.ingest(rules.MeshObservation(
            ts_ns=t0 + 20 * SEC, plane=rules.PLANE_STATIC, tactic=rules.TAC_PERSISTENCE,
            e_value=3.0, pid=6033, start_ns=6033, lineage_id=6033,
            cause_key=603301, session_key=0xA102,
        ))
        self.assertEqual(v03.response_level, 3)
        self.assertEqual(v03.rule_id, "mesh.r3_cluster_swarm")

        # RC-09 & RC-10: esys_protected persists across checkpoint, bad inode e & bool age rejected, hot cap <= 64
        e09 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e09.register_exec_role(1050, 1050, "/usr/bin/gnome-shell")
        e09.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=4.5, pid=1050, start_ns=1050, lineage_id=1050, cause_key=60901,
        ))
        blob = e09.export_checkpoint(HMAC_KEY, now_boottime_ns=t0 + 2 * SEC)
        imp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        self.assertTrue(imp.import_checkpoint(blob, HMAC_KEY, now_boottime_ns=t0 + 5 * SEC))
        post = imp.ingest(rules.MeshObservation(
            ts_ns=t0 + 6 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=5.5, pid=1050, start_ns=1050, lineage_id=1050, cause_key=60902,
        ))
        self.assertLessEqual(post.response_level, 2)
        self.assertEqual(post.rule_id, "mesh.esys_advisory_only")

        bad_ino = bridge.encode_checkpoint_envelope(
            b'{"inodes":[[10,0,1,2,-999.0,"static","execution"]]}', HMAC_KEY, now_boottime_ns=t0
        )
        bool_age = bridge.encode_checkpoint_envelope(
            b'{"entities":[[1,true,false,false,false,[]]]}', HMAC_KEY, now_boottime_ns=t0
        )
        self.assertIsNone(bridge.verify_and_decode_checkpoint(bad_ino, HMAC_KEY))
        self.assertIsNone(bridge.verify_and_decode_checkpoint(bool_age, HMAC_KEY))

        import json
        cl_blob = bridge.encode_checkpoint_envelope(
            json.dumps({"clusters": [[1000 + i, 0, False, []] for i in range(10)]}).encode("utf-8"),
            HMAC_KEY, now_boottime_ns=t0,
        )
        e10 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for i in range(64):
            e10._clusters_hot[2000 + i] = hearth_mesh._SessionCluster(session_key=2000 + i, last_seen_ns=t0, latched=True)
        self.assertTrue(e10.import_checkpoint(cl_blob, HMAC_KEY, now_boottime_ns=t0))
        self.assertLessEqual(len(e10._clusters_hot), rules.MAX_CLUSTER_HOT)

        # RC-11: Out-of-range temperatures fall back to safe defaults inside engine
        e11 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e11.set_power_telemetry(rules.PowerTelemetry(on_ac=False, soc_frac=0.80, cpu_temp_c=65261.85, nvme_temp_c=250.0))
        self.assertAlmostEqual(
            rules.shadow_price_lambda(e11.power_telemetry(), power="battery"),
            rules.shadow_price_lambda(rules.PowerTelemetry(on_ac=False, soc_frac=0.80), power="battery"),
            places=6,
        )

        # RC-12: MI factors and deep_escalation novelty match Rust
        self.assertAlmostEqual(rules.cue_mi_factor(rules.CUE_DEEP_PROBE, rules.TAC_EXECUTION, rules.PLANE_NETWORK), 1.35)
        self.assertAlmostEqual(rules.cue_mi_factor(rules.CUE_PROBE_SCAN, rules.TAC_EXECUTION, rules.PLANE_STATIC), 1.20)
        e_dp_nov = rules.compute_evsi_cue(
            rules.CUE_DEEP_PROBE, 1.1, 3.0, epistemic_u=0.75, delta_u_exp=0.80,
            plane=rules.PLANE_STATIC, active_planes=(rules.PLANE_STATIC,),
        )
        self.assertGreater(e_dp_nov, 0.0)

        # RC-13: set_mode("off") clears SessionCluster state
        e13 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e13.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=4.5, pid=9421, start_ns=9421, lineage_id=9421, session_key=0x4242, cause_key=4201,
        ))
        self.assertEqual(e13.cluster_count, 1)
        e13.set_mode("off")
        self.assertEqual(e13.cluster_count, 0)

        # RC-14: TAINT_IO_URING at e < 1.5 without out_of_envelope stays < R2
        e14 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v14 = e14.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=1.3, pid=6141, start_ns=6141, lineage_id=6141,
            benign_role="container", taint_flags=rules.TAINT_IO_URING, cause_key=614101,
        ))
        self.assertLess(v14.response_level, 2)

    def test_round2_blue_hardening_regressions(self) -> None:
        import json
        t0 = 7000 * SEC
        key16 = b"0123456789abcdef"

        # RC2-01: Reject pid=1 inside checkpoint cluster record & filter in summary()
        pid1_blob = bridge.encode_checkpoint_envelope(
            json.dumps({"clusters": [[0xAA13, 100, True, [[911013, 1, "kernel", "credential", 1.9, 100]]]]}).encode("utf-8"),
            key16, now_boottime_ns=t0,
        )
        self.assertIsNone(bridge.verify_and_decode_checkpoint(pid1_blob, key16, now_boottime_ns=t0 + 5 * SEC))
        cl = hearth_mesh._SessionCluster(session_key=0xAA13, last_seen_ns=t0, latched=True)
        cl.records.append(hearth_mesh._ClusterRecord(911013, 1, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 1.9, t0))
        self.assertEqual(cl.summary(t0)[3], 0)

        # RC2-06: Reject future saved_boottime_ns > now + 60s
        fut_blob = bridge.encode_checkpoint_envelope(
            b'{"clusters":[]}', key16, now_boottime_ns=t0 + 10_000 * SEC
        )
        self.assertIsNone(bridge.verify_and_decode_checkpoint(fut_blob, key16, now_boottime_ns=t0 + 5 * SEC))

        # RC2-03: Double checkpoint RT preserves exact tactic_count=2 (no inflation to 3)
        src = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        src.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_INITIAL_ACCESS,
            e_value=2.0, pid=7002, start_ns=7002, lineage_id=7002, cause_key=700201,
        ))
        src.ingest(rules.MeshObservation(
            ts_ns=t0 + 10 * SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=2.5, pid=7002, start_ns=7002, lineage_id=7002, cause_key=700202,
        ))
        b1 = src.export_checkpoint(key16, now_boottime_ns=t0 + 15 * SEC)
        mid = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        self.assertTrue(mid.import_checkpoint(b1, key16, now_boottime_ns=t0 + 20 * SEC))
        b2 = mid.export_checkpoint(key16, now_boottime_ns=t0 + 25 * SEC)
        dst = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        self.assertTrue(dst.import_checkpoint(b2, key16, now_boottime_ns=t0 + 30 * SEC))
        post = dst.ingest(rules.MeshObservation(
            ts_ns=t0 + 31 * SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=2.5, pid=7002, start_ns=7002, lineage_id=7002, cause_key=700203,
        ))
        self.assertEqual(post.response_level, 1)
        self.assertEqual(post.tactic_count, 2)

        # RC2-05 & RC2-07: Malformed static e_value & quiet edge_kind="none" hit Tier-0 fast-path
        eng_fp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for bad_e in (float("nan"), -5.0, float("inf"), 1.0, 1.25):
            v = eng_fp.ingest(rules.MeshObservation(
                ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
                e_value=bad_e, pid=7005, start_ns=7005, lineage_id=7005, cause_key=700501,
            ))
            self.assertTrue(v.skipped_fastpath)
            self.assertEqual(v.cues, ())
        # All-null planes yield exactly 0.0 log-e
        self.assertAlmostEqual(rules.convex_mixture_log_e({}), 0.0, places=12)
        # Single-plane max cap stays strictly below R3_V2 (2.65)
        single = rules.convex_mixture_log_e({rules.PLANE_NETWORK: 50.0})
        self.assertLess(single, 2.65)

    def test_extended_observation_defaults_and_clock_boottime(self) -> None:
        obs = rules.MeshObservation(ts_ns=100, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION, e_value=2.0)
        self.assertEqual(obs.epistemic_u, -1.0)
        self.assertEqual(obs.delta_u_exp, -1.0)
        self.assertEqual(obs.dissonance, 0.0)
        self.assertEqual(obs.session_key, 0)
        self.assertEqual(obs.taint_flags, 0)
        self.assertFalse(obs.out_of_envelope)
        bt = rules.mesh_boottime_ns()
        self.assertGreater(bt, 0)

    def test_session_cluster_swarm_vs_build_storm_twins(self) -> None:
        t0 = 1000 * SEC
        # 12 benign build children emitting Execution/Recon MUST NEVER escalate or create cluster noise
        eng_b = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for i in range(12):
            v = eng_b.ingest(rules.MeshObservation(
                ts_ns=t0 + i * 20 * MS, plane=rules.PLANE_KERNEL,
                tactic=rules.TAC_EXECUTION if i % 2 == 0 else rules.TAC_RECON,
                e_value=4.5, pid=3000 + i, start_ns=100 + i, lineage_id=3000 + i,
                session_key=0xB1D0, cause_key=5000 + i,
            ))
            self.assertLess(v.response_level, 3)
        self.assertEqual(eng_b.cluster_count, 0)

        # Single noisy child emitting multiple high-salience alerts MUST NOT trigger swarm (>= 2 PIDs required)
        eng_s = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for idx, (pl, tac, ck) in enumerate((
            (rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 6001),
            (rules.PLANE_NETWORK, rules.TAC_EXFIL_C2, 6002),
        )):
            eng_s.ingest(rules.MeshObservation(
                ts_ns=t0 + idx * SEC, plane=pl, tactic=tac, e_value=6.0,
                pid=4100, start_ns=10, lineage_id=4100, session_key=0x5A01, cause_key=ck,
            ))
        self.assertEqual(eng_s.cluster_count, 1)

        # Same cause_key across 3 children counts ONCE
        eng_dup = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for i, pl in enumerate((rules.PLANE_KERNEL, rules.PLANE_NETWORK, rules.PLANE_STATIC)):
            v = eng_dup.ingest(rules.MeshObservation(
                ts_ns=t0 + i * SEC, plane=pl, tactic=rules.TAC_CREDENTIAL if i == 0 else rules.TAC_EXFIL_C2,
                e_value=6.0, pid=4200 + i, start_ns=20 + i, lineage_id=4200 + i,
                session_key=0x5A02, cause_key=77777,
            ))
            self.assertLess(v.response_level, 3)

        # Multi-PID AI-APT swarm (2 distinct PIDs, 2 distinct planes, 2 distinct salient tactics, distinct causes) -> R3+
        eng_apt = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v1 = eng_apt.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=7.5, pid=5001, start_ns=51, lineage_id=5001, session_key=0xABCD, cause_key=8001,
        ))
        self.assertLess(v1.response_level, 3)
        v2 = eng_apt.ingest(rules.MeshObservation(
            ts_ns=t0 + 2 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=7.5, pid=5002, start_ns=52, lineage_id=5002, session_key=0xABCD, cause_key=8002,
        ))
        self.assertGreaterEqual(v2.response_level, 3)
        self.assertTrue(eng_apt.is_pid_corroborated(5002, 52, now_ns=t0 + 3 * SEC))
        self.assertFalse(eng_apt.is_pid_corroborated(5001, 51, now_ns=t0 + 3 * SEC))

        # E_sys child in swarm session stays capped at <= R2
        v_esys = eng_apt.ingest(rules.MeshObservation(
            ts_ns=t0 + 3 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2,
            e_value=7.5, pid=1, start_ns=1, lineage_id=9999, session_key=0xABCD, cause_key=8003,
            benign_role="esys",
        ))
        self.assertLessEqual(v_esys.response_level, 2)

    def test_op_efuse_v2_precedence_ordering_and_calibrator_freeze(self) -> None:
        t0 = 2000 * SEC
        # Forward kill-chain order (Recon -> Credential) MUST beat reverse (Credential -> Recon)
        e_fwd = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e_fwd.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_NETWORK, tactic=rules.TAC_RECON,
            e_value=3.0, pid=6001, start_ns=1, lineage_id=6001, cause_key=9001,
        ))
        v_fwd = e_fwd.ingest(rules.MeshObservation(
            ts_ns=t0 + 10 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_CREDENTIAL,
            e_value=4.0, pid=6001, start_ns=1, lineage_id=6001, cause_key=9002,
        ))

        e_rev = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e_rev.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_NETWORK, tactic=rules.TAC_CREDENTIAL,
            e_value=4.0, pid=6002, start_ns=2, lineage_id=6002, cause_key=9101,
        ))
        v_rev = e_rev.ingest(rules.MeshObservation(
            ts_ns=t0 + 10 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_RECON,
            e_value=3.0, pid=6002, start_ns=2, lineage_id=6002, cause_key=9102,
        ))
        self.assertGreater(v_fwd.log_e_total, v_rev.log_e_total)

        # Anchor-bounded calibrator clamped to [0.85, 1.15] & frozen strictly under learning_frozen
        cal = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for _ in range(50):
            cal.record_benign_feedback(3)
        self.assertAlmostEqual(cal.rule_multiplier(3), 0.85, places=6)
        for _ in range(80):
            cal.record_confirmed_tp(3)
        self.assertAlmostEqual(cal.rule_multiplier(3), 1.15, places=6)
        cal.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_DEFENSE_EVASION,
            e_value=1.0, telemetry_loss=True,
        ))
        self.assertTrue(cal.learning_frozen)
        before = cal.rule_multiplier(3)
        cal.record_benign_feedback(3)
        self.assertEqual(cal.rule_multiplier(3), before)

    def test_op_efuse_v2_ville_bound_monte_carlo_10k(self) -> None:
        rng = random.Random(20261227)
        trials = 10_000
        exceed_20 = 0
        exceed_38_5 = 0
        for _ in range(trials):
            # Null e-values: Exp(1) has exact E[e] = 1.0 under H_0
            pe = {p: rng.expovariate(1.0) for p in rules.ORDERED_PLANES}
            # Floor at 1.0 only via standard mixture evaluation
            e_mix = math.exp(rules.convex_mixture_log_e({p: max(v, 0.0) for p, v in pe.items()}))
            if e_mix >= 20.0:
                exceed_20 += 1
            if e_mix >= 38.5:
                exceed_38_5 += 1
        self.assertLessEqual(exceed_20 / trials, 0.05)
        self.assertLessEqual(exceed_38_5 / trials, 0.026)
        # Verify exact unbiased H_0 mixture directly matches analytical form!
        unbiased_20 = 0
        unbiased_38_5 = 0
        for _ in range(trials):
            vals = [rng.expovariate(1.0) for _ in range(8)]
            avg_e = sum(vals) / 8.0
            pairs = (
                vals[3] * vals[1] + vals[2] * vals[3] + vals[5] * vals[1]
                + vals[0] * vals[3] + vals[4] * vals[1] + vals[1] * vals[6]
            )
            prod_e = 1.0
            for v in vals:
                prod_e *= v
            e_mix = 0.02 + 0.04 * avg_e + 0.04 * pairs + 0.70 * prod_e
            if e_mix >= 20.0:
                unbiased_20 += 1
            if e_mix >= 38.5:
                unbiased_38_5 += 1
        self.assertLessEqual(unbiased_20 / trials, 0.05)
        self.assertLessEqual(unbiased_38_5 / trials, 0.026)

    def test_evsi_cue_v2_battery_closure_ac_skip_and_thermal_monotonicity(self) -> None:
        # Gap 12 closure: grey-zone high-u static file fires DeepProbe on Adaptive Battery
        t0 = 3000 * SEC
        bat = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v_grey = bat.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=3.0, pid=7001, start_ns=71, lineage_id=7001, artifact_ino=101,
            cause_key=10101, epistemic_u=0.75, delta_u_exp=0.80,
        ))
        self.assertTrue(any(c.cue_kind == rules.CUE_DEEP_PROBE for c in v_grey.cues))

        # Low-u benign static file on AC is skipped (stops AC over-cueing)
        ac = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        v_low = ac.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=1.5, pid=7002, start_ns=72, lineage_id=7002, artifact_ino=102,
            cause_key=10202, epistemic_u=0.08, delta_u_exp=0.10,
        ))
        self.assertFalse(any(c.cue_kind == rules.CUE_DEEP_PROBE for c in v_low.cues))

        # Already-decided entity skips redundant active cues on Battery
        redund = rules.compute_evsi_cue(
            rules.CUE_MEM_INSPECT, 4.2, 4.0, epistemic_u=0.20, delta_u_exp=0.25,
            active_planes=(rules.PLANE_MEMORY,), power="battery",
        )
        self.assertLess(redund, 0.0)

        # Thermal/SoC/C0-piggyback monotonicity
        lam_cool = rules.shadow_price_lambda(rules.PowerTelemetry(on_ac=False, soc_frac=0.90, cpu_temp_c=45.0))
        lam_low_soc = rules.shadow_price_lambda(rules.PowerTelemetry(on_ac=False, soc_frac=0.20, cpu_temp_c=45.0))
        lam_hot = rules.shadow_price_lambda(rules.PowerTelemetry(on_ac=False, soc_frac=0.20, cpu_temp_c=88.0, nvme_temp_c=72.0))
        lam_piggy = rules.shadow_price_lambda(rules.PowerTelemetry(on_ac=False, soc_frac=0.20, cpu_temp_c=88.0, nvme_temp_c=72.0, c0_piggyback=True))
        self.assertLess(lam_cool, lam_low_soc)
        self.assertLess(lam_low_soc, lam_hot)
        self.assertAlmostEqual(lam_piggy, lam_hot * 0.20, places=9)

    def test_confused_deputy_revocation_and_taint_spawn_attenuation(self) -> None:
        t0 = 4000 * SEC
        # Normal IDE staying inside workspace retains full discount
        eng_ok = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v_ok = eng_ok.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=2.4, pid=8001, start_ns=81, lineage_id=8001, benign_role="ide",
            out_of_envelope=False, cause_key=2001,
        ))
        self.assertLessEqual(v_ok.response_level, 1)

        # Prompt-injected IDE with out_of_envelope immediately revokes discount, escalates >= R2, emits Scrutiny + MemInspect
        eng_bad = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v_bad = eng_bad.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL,
            e_value=3.2, pid=8002, start_ns=82, lineage_id=8002, benign_role="ide",
            out_of_envelope=True, cause_key=2002,
        ))
        self.assertGreaterEqual(v_bad.response_level, 2)
        cues = {c.cue_kind for c in v_bad.cues}
        self.assertIn(rules.CUE_WALL_EGRESS_SCRUTINY, cues)
        self.assertIn(rules.CUE_MEM_INSPECT, cues)

        # Taint-conditioned spawn hop attenuation: 0.90 vs 0.78
        self.assertEqual(rules.hop_attenuation_for_taint(0), 0.78)
        self.assertEqual(rules.hop_attenuation_for_taint(rules.TAINT_MEMFD), 0.90)
        self.assertEqual(rules.hop_attenuation_for_taint(rules.TAINT_DOWNLOAD), 0.90)
        self.assertEqual(rules.hop_attenuation_for_taint(rules.TAINT_AGENT), 0.90)

        eng_sp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        eng_sp.ingest(rules.MeshObservation(
            ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION,
            e_value=5.0, pid=8100, start_ns=10, lineage_id=8100, cause_key=3001,
        ))
        v_clean_sp = eng_sp.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=1.5, pid=8101, start_ns=11, lineage_id=8101,
            edge_kind="spawn", target_lineage=8100, taint_flags=0, cause_key=3002,
        ))
        v_taint_sp = eng_sp.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=1.5, pid=8102, start_ns=12, lineage_id=8102,
            edge_kind="spawn", target_lineage=8100, taint_flags=rules.TAINT_MEMFD, cause_key=3003,
        ))
        self.assertGreater(v_taint_sp.log_e_total, v_clean_sp.log_e_total)

    def test_hmac_checkpoint_roundtrip_tamper_symlink_and_pii_canary(self) -> None:
        t0 = 5000 * SEC
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        eng.ingest_raw({
            "ts_ns": t0, "plane": rules.PLANE_KERNEL, "tactic": rules.TAC_CREDENTIAL,
            "e_value": 5.5, "pid": 9001, "start_ns": 91, "lineage_id": 9001,
            "cause_key": 4001, "session_key": 0xCAFE, "raw_path": CANARY,
        })
        eng.record_confirmed_tp(5)
        blob = eng.export_checkpoint(HMAC_KEY, now_boottime_ns=t0 + 10 * SEC)
        self.assertLessEqual(len(blob), rules.CHECKPOINT_MAX_BYTES)
        self.assertTrue(blob.startswith(rules.CHECKPOINT_MAGIC))
        self.assertNotIn(CANARY.encode("utf-8"), blob)

        # Round-trip preserves entity & calibrator
        eng2 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        self.assertTrue(eng2.import_checkpoint(blob, HMAC_KEY, now_boottime_ns=t0 + 20 * SEC))
        self.assertAlmostEqual(eng2.rule_multiplier(5), eng.rule_multiplier(5), places=4)

        # Tampered byte rejected fail-closed
        tampered = bytearray(blob)
        tampered[-1] ^= 0xFF
        eng3 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        self.assertFalse(eng3.import_checkpoint(bytes(tampered), HMAC_KEY))
        self.assertEqual(eng3.rule_multiplier(5), 1.0)

        # Truncated & wrong-version rejected
        self.assertFalse(eng3.import_checkpoint(blob[:-4], HMAC_KEY))
        bad_ver = bytearray(blob)
        struct.pack_into("<I", bad_ver, 8, 1)
        self.assertFalse(eng3.import_checkpoint(bytes(bad_ver), HMAC_KEY))

        # File safety: atomic write 0o600, symlink rejected
        with tempfile.TemporaryDirectory() as td:
            ckpt = Path(td) / "mesh.ckpt"
            self.assertTrue(eng.save_checkpoint_file(ckpt, HMAC_KEY))
            self.assertEqual(os.stat(ckpt).st_mode & 0o777, 0o600)
            eng4 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
            self.assertTrue(eng4.load_checkpoint_file(ckpt, HMAC_KEY))
            sym = Path(td) / "mesh_link.ckpt"
            sym.symlink_to(ckpt)
            eng5 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
            self.assertFalse(eng5.load_checkpoint_file(sym, HMAC_KEY))

    def test_power_telemetry_sysfs_ignores_device_scope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ps = Path(td) / "ps"
            ps.mkdir()
            (ps / "AC").mkdir()
            (ps / "AC" / "type").write_text("Mains\n")
            (ps / "AC" / "online").write_text("0\n")
            (ps / "BAT0").mkdir()
            (ps / "BAT0" / "type").write_text("Battery\n")
            (ps / "BAT0" / "status").write_text("Discharging\n")
            (ps / "BAT0" / "capacity").write_text("42\n")
            (ps / "hidpp_mouse").mkdir()
            (ps / "hidpp_mouse" / "type").write_text("Battery\n")
            (ps / "hidpp_mouse" / "scope").write_text("Device\n")
            (ps / "hidpp_mouse" / "capacity").write_text("100\n")
            th = Path(td) / "thermal"
            th.mkdir()
            (th / "thermal_zone0").mkdir()
            (th / "thermal_zone0" / "type").write_text("x86_pkg_temp\n")
            (th / "thermal_zone0" / "temp").write_text("78000\n")
            tel = rules.read_power_telemetry(ps, th, Path(td) / "missing")
            self.assertFalse(tel.on_ac)
            self.assertAlmostEqual(tel.soc_frac, 0.42, places=3)
            self.assertAlmostEqual(tel.cpu_temp_c, 78.0, places=2)


class TestHearthMeshV2BridgeAndDesktop(unittest.TestCase):
    def test_core_alerts_accepts_cue_deep_probe(self) -> None:
        self.assertIn("cue.deep_probe", core_alerts.UNIFIED)

    def test_cue_anti_echo_zero_synthetic_physical_obs(self) -> None:
        for cue in (
            rules.CUE_MEM_INSPECT,
            rules.CUE_PROBE_SCAN,
            rules.CUE_DEEP_PROBE,
            rules.CUE_IMMUNE_PRE_SHADOW,
            rules.CUE_DECEPTION_ARM_LURE,
        ):
            self.assertIsNone(bridge.observation_from_alert(cue, "directive (PID 4242)", pid=4242))

        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        cued = []
        wake = bridge.MeshPushWake()
        try:
            mon = SimpleNamespace(
                mesh=eng,
                mesh_wake=wake,
                processes=SimpleNamespace(cue_pid=lambda p: cued.append(p)),
            )
            res = bridge.dispatch_monitor_signal(
                mon, "review", "HearthMesh", "cue directive", rules.CUE_MEM_INSPECT, context={"pid": 4242}
            )
            self.assertIsNone(res)
            self.assertEqual(eng.stats()["total_events"], 0)
            self.assertEqual(cued, [4242])
            self.assertEqual(wake.drain(), [4242])
        finally:
            wake.close()

    def test_push_wake_latency_sub_15ms_and_inspect_cued_now(self) -> None:
        wake = bridge.MeshPushWake()
        try:
            t0 = time.perf_counter()
            wake.wake(os.getpid())
            ready = select.select([wake.fileno()], [], [], 0.2)[0]
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertIn(wake.fileno(), ready)
            self.assertLess(dt_ms, 15.0)
            self.assertEqual(wake.drain(), [os.getpid()])
        finally:
            wake.close()
        procs = behavior.Processes(lambda *a, **kw: None, ())
        self.assertFalse(procs.inspect_cued_now(0))
        self.assertFalse(procs.inspect_cued_now(99999999))

    def test_deep_probe_worker_bounded_dedup_and_closed_loop(self) -> None:
        started = threading.Event()
        release = threading.Event()
        done = threading.Event()
        seen: list[dict] = []

        def fake_probe(path: Path):
            started.set()
            release.wait(timeout=1.0)
            return {
                "e_deep": 6.2,
                "opinion": {"u": 0.12, "dissonance": 0.4},
                "provenance": {"tampered": True},
                "microvm_recommended": True,
                "chameleon": True,
            }

        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        mon = SimpleNamespace(mesh=eng)

        def on_res(pid, tgt, key, verdict):
            seen.append(verdict)
            bridge.handle_deep_probe_result(mon, pid, tgt, key, verdict, verify_owner=False)
            done.set()

        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "sample.bin"
            f1.write_bytes(b"benign")
            worker = bridge.DeepProbeWorker(
                on_result=on_res,
                probe_fn=fake_probe,
                budget=bridge.DeepProbeBudget(battery_cooldown_s=0.0, ac_cooldown_s=0.0),
            )
            try:
                self.assertTrue(worker.submit(os.getpid(), f1))
                self.assertTrue(started.wait(timeout=1.0))
                # Duplicate (dev, ino) while in-flight is deduplicated
                self.assertFalse(worker.submit(os.getpid(), f1))
                release.set()
                self.assertTrue(done.wait(timeout=2.0))
                self.assertEqual(len(seen), 1)
                self.assertGreaterEqual(eng.stats()["total_events"], 1)
            finally:
                release.set()
                worker.close()

    def test_emit_hearthshell_intent_zero_pii_and_ipc_roundtrip(self) -> None:
        received: list[bytes] = []
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "wall-cues"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            srv.bind(str(sock_path))
            srv.listen(4)

            def _accept():
                conn, _ = srv.accept()
                try:
                    received.append(conn.recv(1024))
                    conn.send(b"ok")
                finally:
                    conn.close()

            th = threading.Thread(target=_accept, daemon=True)
            th.start()
            try:
                report = {
                    "tier_num": 4,
                    "extracted_iocs": {"domains": ["drop.example"], "urls": []},
                    "raw_text": CANARY,
                }
                ok = bridge.emit_hearthshell_intent(report, sock_path=sock_path, verify_owner=False)
                self.assertTrue(ok)
                th.join(timeout=1.0)
            finally:
                srv.close()
        self.assertEqual(len(received), 1)
        self.assertLessEqual(len(received[0]), 512)
        self.assertNotIn(CANARY.encode("utf-8"), received[0])
        self.assertNotIn(b"drop.example", received[0])
        frame = json.loads(received[0])
        self.assertEqual(frame["type_tag"], "mesh-obs")
        self.assertEqual((frame["plane"], frame["tactic"]), (5, 1))
        self.assertEqual(frame["e_value"], 5.0)
        self.assertEqual(frame["artifact_ino"], 0)
        self.assertTrue(0 < frame["peer_hash"] < 1 << 64)
        self.assertEqual(set(frame), {
            "type_tag", "plane", "tactic", "e_value", "artifact_ino", "peer_hash",
            "cause_key", "epistemic_u", "delta_u_exp", "dissonance", "independent_physical",
        })

    def test_probe_packet_has_no_claim_of_process_or_response_authority(self) -> None:
        for tampered in (False, True):
            observation = bridge._observation_from_deep_probe(
                304, (10, 204), {"e_deep": 92.0, "provenance": {"tampered": tampered},
                                 "opinion": {"u": 1.1, "dissonance": 0.125}},
                start_ticks=842, ts_ns=400,
            )
            self.assertEqual(observation.pid, 304)
            self.assertIs(observation.hard_invariant, tampered)
            with patch.object(bridge, "_send_authenticated_wall_cue_frame", return_value=True) as send:
                self.assertTrue(bridge.send_mesh_obs_ipc(observation))
            self.assertTrue(send.call_args.kwargs["verify_owner"])
            self.assertEqual(send.call_args.args[0], {
                "type_tag": "mesh-obs", "plane": 0, "tactic": 5 if tampered else 2,
                "e_value": 50.0, "artifact_ino": observation.artifact_ino, "peer_hash": 0,
                "cause_key": observation.cause_key, "epistemic_u": 1.0,
                "delta_u_exp": -1.0, "dissonance": 0.125, "independent_physical": True,
            })

    def test_invalid_or_untargetable_observation_never_connects(self) -> None:
        common = dict(ts_ns=9, plane="static", tactic="execution", e_value=3, artifact_ino=4)
        with patch.object(bridge, "_send_authenticated_wall_cue_frame") as send:
            self.assertFalse(bridge.emit_hearthshell_intent({"tier_num": 4}))
            for change in (
                {"plane": "integrity"}, {"tactic": "persistence"}, {"plane": []},
                {"artifact_ino": 0}, {"artifact_ino": True}, {"artifact_ino": -1},
                {"artifact_ino": 1 << 64}, {"peer_hash": 15}, {"cause_key": CANARY},
                {"independent_physical": False}, {"independent_physical": 1},
                {"plane": "intent", "tactic": "initial_access", "peer_hash": 10},
                {"e_value": 1 << 5000},
            ):
                obs = rules.MeshObservation(**(common | change))
                self.assertFalse(bridge.send_mesh_obs_ipc(obs))
            send.assert_not_called()

    def test_frames_stay_finite_and_bounded_and_propagate_rejection(self) -> None:
        limit = (1 << 64) - 1
        obs = rules.MeshObservation(
            90, "static", "execution", math.nan, artifact_ino=limit, cause_key=limit,
            epistemic_u=-math.inf, dissonance=math.inf, delta_u_exp=0.123456,
            benign_role=CANARY, edge_kind=CANARY, session_key=43, verified_trap=True,
            taint_flags=12, out_of_envelope=True, hard_invariant=True, cue_nonce=2,
        )
        with patch.object(bridge, "_send_authenticated_wall_cue_frame", return_value=False) as send:
            self.assertFalse(bridge.send_mesh_obs_ipc(obs))
        frame = send.call_args.args[0]
        wire = json.dumps(frame, allow_nan=False, separators=(",", ":"))
        self.assertLessEqual(len(wire), 512)
        self.assertNotIn(CANARY, wire)
        self.assertEqual(frame["e_value"], 1.0)
        self.assertEqual(frame["epistemic_u"], -1.0)
        self.assertEqual(frame["dissonance"], 0.0)
        self.assertEqual(frame["delta_u_exp"], 0.1235)
        self.assertTrue(set(frame).isdisjoint({
            "pid", "start_ns", "lineage", "hard_invariant", "verified_trap", "taint_flags",
            "out_of_envelope", "session_key", "cue_seq",
        }))

    def test_monitor_configure_dynamic_ac_battery_sync_bug_fixed(self) -> None:
        src = Path(monitor.__file__).read_text(encoding="utf-8")
        # Live Bug 1: no `self.wall_cue_sink = ... or hearth_mesh.configure_monitor_mesh(...)` short-circuit!
        self.assertNotIn("wall_cue_sink\", None) or hearth_mesh.configure_monitor_mesh", src)
        self.assertIn("default_sink = hearth_mesh.configure_monitor_mesh", src)
        # Ensure bash_inspector has ZERO top-level import of hearth_mesh*
        bs_src = (Path(__file__).resolve().parents[2] / "src/hearthshell/bash_inspector.py").read_text(encoding="utf-8")
        for line in bs_src.splitlines()[:80]:
            self.assertNotIn("hearth_mesh", line)

    def test_mesh_rule_catalog_rust_python_parity_and_core_alerts(self) -> None:
        import re
        import time
        mod_rs = (Path(__file__).resolve().parents[2] / "core/crates/hearth-fusion/src/mesh/mod.rs").read_text(encoding="utf-8")
        m = re.search(r"pub const MESH_RULE_CATALOG:.*?=\s*&\[(.*?)\];", mod_rs, re.S)
        self.assertIsNotNone(m)
        rust_rules = set(re.findall(r'"(mesh\.[a-z0-9_]+)"', m.group(1)))
        self.assertEqual(rust_rules, set(rules.MESH_RULE_CATALOG.keys()))
        self.assertIn("mesh.r3_cluster_swarm", rust_rules)
        now = time.monotonic_ns()
        pkt = [now, "lsm", "balanced", False, False, True, [
            [1, "cue.deep_probe", 4242, now],
            [2, "mesh.r3_cluster_swarm", 4243, now],
        ]]
        core_alerts.validate_unified(pkt, now)

    def test_round3_checkpoint_cause_slots_and_cluster_cap_regressions(self) -> None:
        key = b"round3-regression-key-32-bytes!!"
        t0 = 10_000_000_000
        # RC3-01: 10-tactic hot entity survives double checkpoint RT without [:8] truncation.
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        tactics_k = [
            rules.TAC_RECON,
            rules.TAC_INITIAL_ACCESS,
            rules.TAC_EXECUTION,
            rules.TAC_PERSISTENCE,
            rules.TAC_PRIV_ESC,
        ]
        tactics_n = [
            rules.TAC_DEFENSE_EVASION,
            rules.TAC_CREDENTIAL,
            rules.TAC_LATERAL,
            rules.TAC_EXFIL_C2,
            rules.TAC_IMPACT,
        ]
        for idx, tac in enumerate(tactics_k):
            eng.ingest(rules.MeshObservation(
                ts_ns=t0 + idx * 1_000_000_000,
                pid=9001,
                start_ns=9001,
                lineage_id=9001,
                plane=rules.PLANE_KERNEL,
                tactic=tac,
                e_value=2.6,
                cause_key=70_000 + idx,
            ))
        for idx, tac in enumerate(tactics_n):
            eng.ingest(rules.MeshObservation(
                ts_ns=t0 + (idx + 5) * 1_000_000_000,
                pid=9001,
                start_ns=9001,
                lineage_id=9001,
                plane=rules.PLANE_NETWORK,
                tactic=tac,
                e_value=2.6,
                cause_key=70_100 + idx,
            ))
        now = t0 + 12_000_000_000
        blob1 = eng.export_checkpoint(key, now_boottime_ns=now)
        eng2 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        self.assertTrue(eng2.import_checkpoint(blob1, key, now_boottime_ns=now + 1_000_000_000))
        blob2 = eng2.export_checkpoint(key, now_boottime_ns=now + 2_000_000_000)
        eng3 = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        self.assertTrue(eng3.import_checkpoint(blob2, key, now_boottime_ns=now + 3_000_000_000))
        v = eng3.ingest(rules.MeshObservation(
            ts_ns=now + 4_000_000_000,
            pid=9001,
            start_ns=9001,
            lineage_id=9001,
            plane=rules.PLANE_KERNEL,
            tactic=rules.TAC_RECON,
            e_value=1.5,
            cause_key=70_999,
        ))
        self.assertEqual(v.tactic_count, 10)
        self.assertEqual(v.response_level, 3)

        # RC3-02: 128 valid cluster rows pass verify_and_decode_checkpoint; 129 fail closed.
        import json

        def _payload(n: int) -> bytes:
            rows = [[idx + 1, 100, False, [[80_000 + idx, 100 + idx, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 1.5, 10]]] for idx in range(n)]
            return json.dumps({"entities": [], "inodes": [], "clusters": rows, "calibrator": []}, separators=(",", ":")).encode("utf-8")

        b128 = bridge.encode_checkpoint_envelope(_payload(128), key, now_boottime_ns=now)
        b129 = bridge.encode_checkpoint_envelope(_payload(129), key, now_boottime_ns=now)
        self.assertIsNotNone(bridge.verify_and_decode_checkpoint(b128, key, now_boottime_ns=now))
        self.assertIsNone(bridge.verify_and_decode_checkpoint(b129, key, now_boottime_ns=now))

    def test_c1_1_ville_confused_deputy_and_canary_floor(self) -> None:
        # 1. Sub-unit / zero / negative / non-finite handling in convex_mixture_log_e
        all_zero = rules.convex_mixture_log_e({p: 0.0 for p in rules.ORDERED_PLANES})
        self.assertAlmostEqual(all_zero, math.log(rules.W_NULL), places=12)
        all_neg = rules.convex_mixture_log_e({p: -2.0 for p in rules.ORDERED_PLANES})
        self.assertAlmostEqual(all_neg, math.log(rules.W_NULL), places=12)
        half_mix = rules.convex_mixture_log_e({p: 0.5 for p in rules.ORDERED_PLANES})
        expected_half = math.log(0.02 + 0.04 * 0.5 + 0.24 * 0.25 + 0.70 * (0.5 ** 8))
        self.assertAlmostEqual(half_mix, expected_half, places=12)
        self.assertLess(half_mix, 0.0)
        self.assertAlmostEqual(
            rules.convex_mixture_log_e({rules.PLANE_STATIC: float("nan"), rules.PLANE_KERNEL: float("inf")}),
            0.0,
            places=12,
        )

        # 2. A8_malicious_nonbrowser_ext: role="" with out_of_envelope=True triggers confused_deputy >= R2
        t0 = 9_000 * SEC
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        obs_ext = bridge.observation_from_alert(
            "browser.extension", "ext modified", pid=8101, start_ns=10, exe="/usr/bin/python3", ts_ns=t0,
        )
        self.assertIsNotNone(obs_ext)
        self.assertTrue(obs_ext.out_of_envelope)
        self.assertEqual(obs_ext.benign_role, "")
        v_ext = eng.ingest(obs_ext)
        self.assertGreaterEqual(v_ext.response_level, 2)
        self.assertIn(rules.CUE_WALL_EGRESS_SCRUTINY, {c.cue_kind for c in v_ext.cues})
        # Benign role="" with out_of_envelope=False is unaffected (stays fast-path skipped / R0)
        v_benign = eng.ingest(rules.MeshObservation(
            ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=1.0, pid=8102, start_ns=11, lineage_id=8102, out_of_envelope=False,
        ))
        self.assertTrue(v_benign.skipped_fastpath)
        self.assertEqual(v_benign.response_level, 0)
        # Protected E_sys with out_of_envelope=True never emits confused-deputy cues
        v_esys = eng.ingest(rules.MeshObservation(
            ts_ns=t0 + 2 * SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION,
            e_value=1.0, pid=1, start_ns=1, lineage_id=1, benign_role="esys", out_of_envelope=True,
        ))
        self.assertEqual(v_esys.response_level, 0)
        self.assertEqual(v_esys.cues, ())

        # 3. A8_honey_decoy_touch_browser_role: deception.canary_mutation / deception.major clear log_e >= 2.1 -> R3
        for rid in ("deception.canary_mutation", "deception.major"):
            eng_d = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
            obs_d = bridge.observation_from_alert(
                rid, "canary hit", pid=8200, start_ns=20, benign_role="browser", ts_ns=t0,
            )
            self.assertIsNotNone(obs_d)
            self.assertTrue(obs_d.hard_invariant)
            self.assertTrue(obs_d.verified_trap)
            self.assertGreaterEqual(obs_d.e_value, 15.0)
            v_d = eng_d.ingest(obs_d)
            self.assertGreaterEqual(v_d.log_e_total, 2.1, rid)
            self.assertEqual(v_d.response_level, 3, rid)
            self.assertEqual(v_d.rule_id, "mesh.r3_corroborated_stasis", rid)
        # Non-trap deception.* stays conservative at 4.2
        obs_nt = bridge.observation_from_alert("deception.meta_recon", "recon", pid=8201, start_ns=21, ts_ns=t0)
        self.assertIsNotNone(obs_nt)
        self.assertEqual(obs_nt.e_value, 4.2)

    def test_wave3_parity_1a_to_1h_and_defenses_d1_to_d4(self) -> None:
        t0 = 10_000 * SEC

        # 1A/1B: Finding 3 4-event 0.0301 residual dropped identically & tombstone ordering parity.
        cl_res = hearth_mesh._SessionCluster(session_key=0x3101, last_seen_ns=t0)
        for i, (pl, tac, le) in enumerate((
            (rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 0.70),
            (rules.PLANE_NETWORK, rules.TAC_EXFIL_C2, 0.65),
            (rules.PLANE_STATIC, rules.TAC_PERSISTENCE, 0.6199),
            (rules.PLANE_MEMORY, rules.TAC_DEFENSE_EVASION, 0.50),
        )):
            cl_res.records.append(hearth_mesh._ClusterRecord(9100 + i, 5001, pl, tac, le, t0 + i * SEC))
        _, pc, tc, _, _ = cl_res.summary(t0 + 4 * SEC)
        self.assertEqual((pc, tc), (3, 3))

        r0 = hearth_mesh._ClusterRecord(11, 5002, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 1.1, t0 + SEC)
        r1 = hearth_mesh._ClusterRecord(12, 5002, rules.PLANE_NETWORK, rules.TAC_EXFIL_C2, 1.3, t0 + 2 * SEC)
        r2 = hearth_mesh._ClusterRecord(13, 5003, rules.PLANE_STATIC, rules.TAC_PERSISTENCE, 1.2, t0 + 3 * SEC)
        sa = hearth_mesh._SessionCluster(session_key=0x3102, records=[r0, r1, r2]).summary(t0 + 4 * SEC)
        sb = hearth_mesh._SessionCluster(session_key=0x3102, records=[r2, r0, r1]).summary(t0 + 4 * SEC)
        self.assertEqual(sa[1:], sb[1:])
        self.assertAlmostEqual(sa[0], sb[0], places=12)

        # 1A/1C: cross-PID cause_key protection, RT2_06 TTL non-refresh, and <= 0.05 floor.
        cl_cap = hearth_mesh._SessionCluster(session_key=0x3103, last_seen_ns=t0)
        cl_cap.record(777, 5010, 10, 10, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, math.exp(1.0), t0)
        cl_cap.record(778, 5011, 11, 11, rules.PLANE_NETWORK, rules.TAC_EXFIL_C2, math.exp(1.8), t0 + SEC)
        cl_cap.record(777, 5011, 11, 11, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, math.exp(1.8), t0 + 2 * SEC)
        self.assertEqual(cl_cap.records[0].pid, 5010)
        self.assertEqual(cl_cap.last_seen_ns, t0 + SEC)
        cl_cap.record(777, 5010, 10, 10, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, math.exp(1.0), t0 + 50 * SEC)
        self.assertEqual(cl_cap.last_seen_ns, t0 + SEC)
        self.assertEqual(cl_cap._eff_log_e(hearth_mesh._ClusterRecord(1, 5, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 1.5, 0), t0), 0.0)
        self.assertEqual(cl_cap._eff_log_e(hearth_mesh._ClusterRecord(1, 5, rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 0.04, t0), t0), 0.0)

        # 1E: 1.05 < e < 1.75 empty-tactic spacer between Credential & ExfilC2 preserves BETA_FWD & R3.
        eng_sp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        eng_sp.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=4.0, pid=5100, start_ns=1, lineage_id=5100, cause_key=51001))
        eng_sp.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_RECON, e_value=1.5, pid=5100, start_ns=1, lineage_id=5100, cause_key=51002))
        eng_sp.ingest(rules.MeshObservation(ts_ns=t0 + 2 * SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXFIL_C2, e_value=4.0, pid=5100, start_ns=1, lineage_id=5100, cause_key=51003))
        ent_sp = eng_sp._latch.get(5100) or eng_sp._cold.get(5100)
        self.assertGreater(ent_sp.plane_effective_e(rules.PLANE_KERNEL, t0 + 2 * SEC)[0], 7.5)
        v_sp = eng_sp.ingest(rules.MeshObservation(ts_ns=t0 + 3 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=4.0, pid=5100, start_ns=1, lineage_id=5100, cause_key=51004))
        self.assertEqual(v_sp.response_level, 3)

        # 1F: AcPower -> Battery soc_frac=0.80 & sensor.credential_local_dns out_of_envelope parity.
        eng_p = hearth_mesh.HearthMeshEngine(mode="adaptive", power="ac")
        self.assertAlmostEqual(eng_p.power_telemetry().soc_frac, 1.0)
        eng_p.set_power("battery")
        self.assertAlmostEqual(eng_p.power_telemetry().soc_frac, 0.80)
        obs_dns = bridge.observation_from_alert("sensor.credential_local_dns", "dns", pid=8301, start_ns=1, exe="/usr/bin/code", ts_ns=t0)
        obs_egr = bridge.observation_from_alert("sensor.credential_egress", "egr", pid=8302, start_ns=2, exe="/usr/bin/python3", ts_ns=t0)
        obs_per = bridge.observation_from_alert("sensor.persistence_write", "per", pid=8303, start_ns=3, exe="/usr/bin/python3", ts_ns=t0)
        self.assertFalse(obs_dns.out_of_envelope)
        self.assertTrue(obs_egr.out_of_envelope)
        self.assertTrue(obs_per.out_of_envelope)

        # 1G: Deception 72h slow decay in unkeyed merge & 1H: pid == 0 desktop isolation.
        ent_d = hearth_mesh._EntityState(entity_key=3106, last_seen_ns=t0)
        eng_p._merge_plane(ent_d, rules.PLANE_DECEPTION, 10.0, t0, 0, rules.TAC_CREDENTIAL)
        eng_p._merge_plane(ent_d, rules.PLANE_DECEPTION, 1.1, t0 + 86_400 * SEC, 0, rules.TAC_CREDENTIAL)
        exp_72h = 1.0 + 9.0 * math.exp(-86_400.0 / rules.TAU_DECEPTION_SLOW_SECS)
        self.assertAlmostEqual(ent_d.plane_effective_e(rules.PLANE_DECEPTION, t0 + 86_400 * SEC)[0], exp_72h, places=9)
        eng_iso = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v_iso = eng_iso.ingest_raw({"ts_ns": t0, "plane": rules.PLANE_STATIC, "tactic": rules.TAC_EXECUTION, "e_value": 4.0, "pid": 0, "artifact_ino": 999, "cause_key": 999})
        self.assertEqual(v_iso.cues, ())
        self.assertIn(0x6000_0000_0000_0000 | 999, eng_iso._desktop)

        # D1: 3-PID Sybil fork-split (Credential -> Persistence -> ExfilC2) -> R3.
        syb = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        syb.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=4.0, pid=4101, start_ns=1, lineage_id=41001, session_key=0x57B1, cause_key=41001))
        syb.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_PERSISTENCE, e_value=4.0, pid=4102, start_ns=2, lineage_id=41002, session_key=0x57B1, cause_key=41002))
        v_syb = syb.ingest(rules.MeshObservation(ts_ns=t0 + 2 * SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=4.0, pid=4103, start_ns=3, lineage_id=41003, session_key=0x57B1, cause_key=41003))
        self.assertEqual(v_syb.response_level, 3)
        self.assertGreaterEqual(v_syb.log_e_total, 2.65)

        # D2: 2-child hijacked Build role split (Credential + fw.uncategorized) -> R3.
        d2_s = hearth_mesh.HearthMeshEngine(mode="strict", power="battery")
        d2_s.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_KERNEL, tactic=rules.TAC_CREDENTIAL, e_value=5.0, pid=4201, start_ns=1, lineage_id=42001, benign_role="build", out_of_envelope=True, session_key=0xD201, cause_key=42001))
        v_d2s = d2_s.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_NETWORK, tactic=rules.TAC_EXFIL_C2, e_value=3.2, pid=4202, start_ns=2, lineage_id=42002, benign_role="build", session_key=0xD201, cause_key=42002))
        self.assertEqual(v_d2s.response_level, 3)
        self.assertTrue(d2_s._latch[42002].discount_revoked)

        # D3: Graph::serial parent -> (ppid, pstart) Spawn bridge + /proc cgroup session_key helper.
        sp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        ppid, pstart = 4300, 999_123
        sp.ingest(rules.MeshObservation(ts_ns=t0, plane=rules.PLANE_STATIC, tactic=rules.TAC_EXECUTION, e_value=5.5, pid=ppid, start_ns=pstart, lineage_id=42, cause_key=430001))
        sp.ingest(rules.MeshObservation(ts_ns=t0 + SEC, plane=rules.PLANE_KERNEL, tactic=rules.TAC_EXECUTION, e_value=1.5, pid=4301, start_ns=999_456, lineage_id=43, edge_kind="spawn", target_lineage=pstart ^ (ppid << 32), cause_key=430101))
        child = sp._latch.get(43) or sp._cold.get(43)
        self.assertGreater(child.plane_effective_e(rules.PLANE_STATIC, t0 + SEC)[0], 4.0)

        fake_proc = {
            "/proc/991/cgroup": "0::/user.slice/user-1000.slice/session-2.scope\n",
            "/proc/991/stat": "991 (bash) S 500 991 991 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345 0\n",
            "/proc/992/cgroup": "0::/init.scope\n",
            "/proc/992/stat": "992 (sh) S 500 992 777 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12346 0\n",
        }
        with patch.object(bridge, "_read_proc_text", side_effect=lambda p, limit=1024: fake_proc.get(p, "")), \
                patch.object(bridge, "read_proc_start_ticks", return_value=888):
            sk1, ek1, tl1 = bridge._derive_proc_session_and_spawn(991)
            sk2, ek2, tl2 = bridge._derive_proc_session_and_spawn(992)
        self.assertTrue(sk1 > 0 and sk2 > 0 and sk1 != sk2)
        self.assertEqual((ek1, tl1), ("spawn", 888 ^ (500 << 32)))
        self.assertEqual((ek2, tl2), ("spawn", 888 ^ (500 << 32)))

        # D4: fusion.ai_cadence helper boosts high-salience only.
        e_b, tf_b = rules.apply_ai_cadence_boost(rules.PLANE_KERNEL, rules.TAC_CREDENTIAL, 4.0, 0, [("fusion.ai_cadence", 1.0)])
        self.assertAlmostEqual(e_b, 5.0)
        self.assertEqual(tf_b, rules.TAINT_AGENT)
        e_ex, tf_ex = rules.apply_ai_cadence_boost(rules.PLANE_KERNEL, rules.TAC_EXECUTION, 4.0, 0, [("fusion.ai_cadence", 1.0)])
        self.assertEqual((e_ex, tf_ex), (4.0, 0))

        # 64-child make -j16 Execution/Recon benign swarm -> <= R1 (0 false escalations).
        mk = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        for i in range(64):
            vm = mk.ingest(rules.MeshObservation(
                ts_ns=t0 + i * 10 * MS,
                plane=rules.PLANE_KERNEL if i % 2 == 0 else rules.PLANE_STATIC,
                tactic=rules.TAC_RECON if i % 3 == 0 else rules.TAC_EXECUTION,
                e_value=2.5, pid=14000 + i, start_ns=1400 + i,
                lineage_id=140_000 + i, session_key=0x1616,
                cause_key=140_000 + i, benign_role="build",
            ))
            self.assertLessEqual(vm.response_level, 1)

    def test_critical_cues_and_global_freeze_isolated_from_normal_token_pool(self) -> None:
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        ent = hearth_mesh._EntityState(entity_key=101, last_seen_ns=10 * SEC)
        obs = rules.MeshObservation(
            ts_ns=10 * SEC, plane=rules.PLANE_IMMUNE, tactic=rules.TAC_IMPACT,
            e_value=6.0, pid=4200, start_ns=1, lineage_id=101, cause_key=501,
        )
        eng._tokens = 0.0
        hold = eng._try_emit_cue(rules.CUE_WALL_EGRESS_HOLD, 4.0, ent, obs, 10 * SEC, critical=True)
        self.assertIsNotNone(hold)
        self.assertEqual(eng._tokens, 0.0)
        self.assertAlmostEqual(eng._emergency_tokens, rules.EMERGENCY_BUCKET_CAP_BATTERY - 1.0)

        freeze = eng._try_emit_global_freeze(obs, 11 * SEC)
        self.assertIsNotNone(freeze)
        # Advance 1s: normal tokens only refill (+0.35), never debited by critical cues.
        self.assertAlmostEqual(eng._tokens, rules.BATTERY_REFILL_PER_SEC)
        self.assertAlmostEqual(
            eng._emergency_tokens,
            rules.EMERGENCY_BUCKET_CAP_BATTERY - 2.0 + rules.EMERGENCY_REFILL_BATTERY,
        )

        eng._emergency_tokens = 0.0
        clamped = eng._try_emit_cue(rules.CUE_MEM_INSPECT, 4.0, ent, obs, 12 * SEC, critical=True)
        self.assertIsNone(clamped)

    def test_ai_cadence_boost_wired_into_bridge_and_ingest_raw(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch

        t0 = 1_000_000_000_000
        with patch.object(bridge, "_derive_proc_session_and_spawn", return_value=(0xD202, "", 0)):
            o1 = bridge.observation_from_alert(
                "sensor.credential_egress", "cred", pid=4201, start_ns=1, lineage_id=42001,
                exe="/usr/bin/cargo", ts_ns=t0, factors=[("fusion.ai_cadence", 1.0)],
            )
            o2 = bridge.observation_from_alert(
                "fw.uncategorized", "fw", pid=4202, start_ns=2, lineage_id=42002,
                exe="/usr/bin/cargo", ts_ns=t0 + SEC,
            )
            o_exec = bridge.observation_from_alert(
                "fusion.sigma", "sig", pid=4401, start_ns=1, lineage_id=44001,
                ts_ns=t0, factors=[("fusion.ai_cadence", 1.0)],
            )
        self.assertAlmostEqual(o1.e_value, 6.25)
        self.assertTrue(o1.taint_flags & rules.TAINT_AGENT)
        self.assertAlmostEqual(o_exec.e_value, 4.4)
        self.assertEqual(o_exec.taint_flags & rules.TAINT_AGENT, 0)
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        eng.ingest(o1)
        self.assertEqual(eng.ingest(o2).response_level, 3)

        mon = SimpleNamespace(
            mesh=hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery"),
            unified=SimpleNamespace(status={"factors": ["transition", "cadence", "fusion.ai_cadence"]}),
        )
        with patch.object(bridge, "_derive_proc_session_and_spawn", return_value=(0xD203, "", 0)), \
                patch.object(bridge, "read_proc_start_ticks", return_value=1), \
                patch.object(bridge, "_alert_actor", side_effect=lambda _m, _r, _s, rsn, _c, _op: (4301, 1, "/usr/bin/cargo", rsn)):
            bridge.dispatch_monitor_signal(mon, "review", "", "cred", "sensor.credential_egress", allow_response=False)
        ents = list(mon.mesh._latch.values()) + list(mon.mesh._cold.values())
        self.assertEqual(len(ents), 1)
        self.assertAlmostEqual(ents[0].plane_effective_e(rules.PLANE_KERNEL, ents[0].last_seen_ns)[0], 6.25, places=6)

        raw_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        raw_eng.ingest_raw({
            "ts_ns": t0, "plane": rules.PLANE_KERNEL, "tactic": rules.TAC_CREDENTIAL,
            "e_value": 5.0, "pid": 4501, "start_ns": 1, "lineage_id": 45001,
            "cause_key": 45001, "factors": [("fusion.ai_cadence", 1.0)],
        })
        ent_r = raw_eng._latch.get(45001) or raw_eng._cold.get(45001)
        self.assertAlmostEqual(ent_r.plane_effective_e(rules.PLANE_KERNEL, t0)[0], 6.25, places=6)


if __name__ == "__main__":
    unittest.main()
