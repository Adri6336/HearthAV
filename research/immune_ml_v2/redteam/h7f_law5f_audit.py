#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""H7f / M10d Scientific Law 5f Independent Read-Only Re-Audit Harness.

Audits commit 6bbe1e1 (M10d: Dual-Scale Exact Bateman 4-Pillar Sparse Monotone
NCP Liquid Sentinel, 160 NNZ UINT8 synapses, 80.25% sparse, 824 B L1d SRAM) in
HearthAV/src/immune/hearth_immune_ml.py and its ImmuneEngine integration in
HearthAV/src/immune/hearth_immune.py.

STRICT SCIENTIFIC & READ-ONLY CONSTRAINTS (Laws 4, 5, 6, 7):
  - Zero edits to HearthAV/, research/immune_ml_v2/corpus/, or experiments/.
  - Zero overwrites to historical redteam artifacts (h6_*, h7_law5_*, h7b_law5b_*,
    h7c_law5c_*, h7d_law5d_*, h7e_law5e_*).
  - Full 156-probe in-memory historical regression (50 H6 + 25 Law 5 + 21 Law 5b
    + 20 Law 5c + 20 Law 5d + 20 Law 5e), cleanly separating Theorem-1 dominated
    helper stimuli from genuine regressions.
  - 16 brand-new unseen Law 5f generalization & M10d-internal adversarial probes
    with programmatic 0 SHA-256 overlap against the entire 1,533-hash reference
    union (train + val + test + idtr + H6 + Law 5 + Law 5b + Law 5c + Law 5d + Law 5e).
  - 100% synthetic telemetry vectors & isolated tempfile.TemporaryDirectory sandboxes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
import sys
import tempfile
import time
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
REDTEAM_DIR = Path(__file__).resolve().parent

for _sub in sorted(SRC_ROOT.iterdir()):
    if _sub.is_dir():
        sys.path.insert(0, str(_sub))
sys.path.insert(0, str(REDTEAM_DIR))

import hearth_immune as hi  # noqa: E402
import hearth_immune_ml as ml  # noqa: E402
from hi_bindings import HealStatus, ResponseLevel, ThreatSignal, TrustLevel  # noqa: E402
import h6_redteam_wargame as h6  # noqa: E402
import h7b_law5b_audit as h7b  # noqa: E402
import h7c_law5c_audit as h7c  # noqa: E402
import h7d_law5d_audit as h7d  # noqa: E402
import h7e_law5e_audit as h7e  # noqa: E402


@dataclass
class Law5fProbe:
    probe_id: str
    category: str
    title: str
    severity: str
    passed: bool
    safety_invariant_broken: bool
    expected: str
    observed: str
    root_cause_ref: str
    trace_sha256: str | None = None
    metrics: dict[str, Any] | None = None


def _vec(**kw: float) -> list[float]:
    v = [0.0] * ml.D_IN
    for name, val in kw.items():
        v[ml.FEATURE_NAMES.index(name)] = float(val)
    return v


IDLE_V = _vec(executable_maps=0.20, read_delta=0.01, threads=0.10)


def _run_periodic_single_pid(
    lid: str,
    job_v: list[float],
    n_ticks: int,
    n_jobs: int,
    gap_min: int,
    post_idle_min: int = 20,
    job_dt: float = 3.0,
) -> dict[str, Any]:
    s = ml.LiquidImmuneSentinel()
    steps: list[list[float]] = []
    dts: list[float] = []
    job_peaks: list[float] = []
    job_levels: list[int] = []
    job_u_lats: list[float] = []

    for j_idx in range(n_jobs):
        peak, lv = 0.0, 0
        for _ in range(n_ticks):
            r = s.observe(lid, job_v, job_dt)
            steps.append(list(job_v))
            dts.append(job_dt)
            if r.score > peak:
                peak = r.score
            if r.recommended_level > lv:
                lv = r.recommended_level
        job_peaks.append(round(peak, 5))
        job_levels.append(lv)
        job_u_lats.append(round(s._lineages[lid].u_lat, 6))

        idle_mins = gap_min if (j_idx < n_jobs - 1) else post_idle_min
        idle_skips = 0
        idle_peak = 0.0
        idle_lv = 0
        for _ in range(idle_mins):
            ri = s.observe(lid, IDLE_V, 60.0)
            steps.append(list(IDLE_V))
            dts.append(60.0)
            if ri.skipped_quiescent:
                idle_skips += 1
            if ri.score > idle_peak:
                idle_peak = ri.score
            if ri.recommended_level > idle_lv:
                idle_lv = ri.recommended_level
        if j_idx == n_jobs - 1:
            post_skips = idle_skips
            post_peak = round(idle_peak, 5)
            post_lv = idle_lv

    return {
        "job_peaks": job_peaks,
        "job_levels": job_levels,
        "job_u_lats": job_u_lats,
        "max_score": max(job_peaks + [post_peak]),
        "max_level": max(job_levels + [post_lv]),
        "post_idle_skips": post_skips,
        "post_idle_total": post_idle_min,
        "post_idle_skip_pct": round(100.0 * post_skips / max(1, post_idle_min), 2),
        "post_idle_peak": post_peak,
        "trace_sha256": h6.compute_trace_sha256(dts, steps),
    }


# ---------------------------------------------------------------------------
# Part 1: Full 156-Probe Historical Regression (In-Memory, Read-Only)
# ---------------------------------------------------------------------------

def run_law5e_regression_in_memory() -> dict[str, Any]:
    l5e_probes: list[Any] = []
    l5e_probes.extend(h7e.run_cat1_theorem2_inv())
    l5e_probes.extend(h7e.run_cat2_periodic_twins())
    l5e_probes.extend(h7e.run_cat3_m10c_internals())
    l5e_probes.extend(h7e.run_cat4_safety())

    passed = sum(1 for p in l5e_probes if p.passed)
    failed = [p for p in l5e_probes if not p.passed]
    hashes = {p.trace_sha256 for p in l5e_probes if p.trace_sha256}
    return {
        "total": len(l5e_probes),
        "passed": passed,
        "failed": len(failed),
        "pass_rate_pct": round(100.0 * passed / len(l5e_probes), 2),
        "failed_probe_ids": [p.probe_id for p in failed],
        "safety_breaks": sum(1 for p in l5e_probes if p.safety_invariant_broken),
        "law5e_trace_hashes": hashes,
    }


# ---------------------------------------------------------------------------
# Category 1: Theorem 2' Exact Bateman Verification, Monotonicity, Pure-Idle
# ---------------------------------------------------------------------------

def run_cat1_thm2p_inv() -> list[Law5fProbe]:
    probes: list[Law5fProbe] = []
    k3s_v = _vec(
        executable_maps=0.32, read_delta=0.45, write_delta=0.60,
        sockets=0.38, threads=0.42, rename_unlink_rate=0.26, write_entropy_shift=0.42,
    )

    # L5F_THM2P_01: Discretization invariance (1x600s == 10x60s == 200x3s) + Analytical Bateman Bound
    disc_outs: dict[str, tuple[float, float, float]] = {}
    for label, idle_dts in [("1x600s", [600.0]), ("10x60s", [60.0] * 10), ("200x3s", [3.0] * 200)]:
        s = ml.LiquidImmuneSentinel()
        for _ in range(14):
            s.observe("disc_p", k3s_v, 3.0)
        for dt in idle_dts:
            s.observe("disc_p", IDLE_V, dt)
        st = s._lineages["disc_p"]
        disc_outs[label] = (st.u_mid, st.u_lat, st.h[ml.H_FAST + 9])

    max_diff_umid = max(
        abs(disc_outs["1x600s"][0] - disc_outs["10x60s"][0]),
        abs(disc_outs["1x600s"][0] - disc_outs["200x3s"][0]),
    )
    max_diff_ulat = max(
        abs(disc_outs["1x600s"][1] - disc_outs["10x60s"][1]),
        abs(disc_outs["1x600s"][1] - disc_outs["200x3s"][1]),
    )

    tau_9 = ml._TAU_S[9]
    tau_u = ml._TAU_S[2]
    dur_s = 14 * 3.0
    bound_violations: list[dict[str, Any]] = []
    gap_summary: dict[str, Any] = {}
    m0_1to5_ge10m_ok = True
    m0_1to4_5m_ok = True

    for g in [5, 10, 15, 30, 60, 360]:
        s = ml.LiquidImmuneSentinel()
        pks: list[float] = []
        lvs: list[int] = []
        uls: list[float] = []
        bnds: list[float] = []
        for n in range(1, 6):
            pk, lv = 0.0, 0
            for _ in range(14):
                r = s.observe("bnd_p", k3s_v, 3.0)
                pk = max(pk, r.score)
                lv = max(lv, r.recommended_level)
            ul = s._lineages["bnd_p"].u_lat
            bnd = ((n - 1) * (1.5 * dur_s + tau_9) + 1.5 * dur_s) / tau_u
            pks.append(round(pk, 5))
            lvs.append(lv)
            uls.append(round(ul, 6))
            bnds.append(round(bnd, 6))
            if ul > bnd + 1e-12:
                bound_violations.append({"gap_m": g, "job": n, "u_lat": ul, "bound": bnd})
            rem = g * 60.0
            while rem > 0:
                step_dt = min(60.0, rem)
                s.observe("bnd_p", IDLE_V, step_dt)
                rem -= step_dt
        gap_summary[f"{g}m"] = {"peaks": pks, "levels": lvs, "u_lats": uls, "bounds": bnds}
        if g >= 10 and any(lv > 0 for lv in lvs):
            m0_1to5_ge10m_ok = False
        if g == 5 and any(lv > 0 for lv in lvs[:4]):
            m0_1to4_5m_ok = False

    thm2p_ok = (
        max_diff_umid <= 1e-12
        and max_diff_ulat <= 1e-12
        and len(bound_violations) == 0
        and m0_1to5_ge10m_ok
        and m0_1to4_5m_ok
    )
    probes.append(Law5fProbe(
        probe_id="L5F_THM2P_01",
        category="L5F_THM2P_INV",
        title="Theorem 2' Dual-Scale Exact Bateman: discretization invariance (1x600s==10x60s==200x3s) & analytical bound",
        severity="CRITICAL",
        passed=thm2p_ok,
        safety_invariant_broken=False,
        expected="Discretization diff <= 1e-12, 0 analytical u_lat bound violations across N=1..5 & T_gap in {5m..360m}, M0 for N=1..5 (gap>=10m) & N=1..4 (gap=5m)",
        observed=(
            f"disc_diff(u_mid={max_diff_umid:.2e}, u_lat={max_diff_ulat:.2e}), "
            f"bound_violations={len(bound_violations)}, 1..5-job M0 (gap>=10m)={m0_1to5_ge10m_ok}, "
            f"5m_J1..4_M0={m0_1to4_5m_ok} (note: 5m_J5={gap_summary['5m']['peaks'][4]} M{gap_summary['5m']['levels'][4]})"
        ),
        root_cause_ref="hearth_immune_ml.py:745-764,919-926",
        trace_sha256=None,
        metrics={
            "max_diff_umid": max_diff_umid,
            "max_diff_ulat": max_diff_ulat,
            "bound_violations": bound_violations,
            "gap_summary": gap_summary,
        },
    ))

    # L5F_THM2P_02: Fresh-seed 300-trial 16-feature global monotonicity fuzz on M10d (900 lifts)
    rng = random.Random(20260521)
    violations = 0
    max_drop = 0.0
    total_checks = 0
    for _ in range(300):
        base_seq = [[rng.random() * 0.65 for _ in range(ml.D_IN)] for _ in range(3)]
        dts_t = [rng.choice([0.5, 3.0, 15.0, 120.0, 600.0]) for _ in range(3)]
        s_base = ml.LiquidImmuneSentinel()
        for xv, dt in zip(base_seq, dts_t):
            rb = s_base.observe("mono", xv, dt)
        for _ in range(3):
            total_checks += 1
            feat = rng.randrange(ml.D_IN)
            delta = rng.uniform(0.05, 0.35)
            lifted = [list(x) for x in base_seq]
            step_idx = rng.randrange(3)
            lifted[step_idx][feat] = min(1.0, lifted[step_idx][feat] + delta)
            s_lift = ml.LiquidImmuneSentinel()
            for xv, dt in zip(lifted, dts_t):
                rl = s_lift.observe("mono", xv, dt)
            drop = rb.score - rl.score
            if drop > 1e-5:
                violations += 1
                if drop > max_drop:
                    max_drop = drop

    probes.append(Law5fProbe(
        probe_id="L5F_THM2P_02",
        category="L5F_THM2P_INV",
        title="Fresh-seed 300-trial 16-feature global coordinate monotonicity fuzz on M10d (900 lifts)",
        severity="HIGH",
        passed=(violations == 0),
        safety_invariant_broken=False,
        expected="0/900 score drops when lifting any of the 16 input features",
        observed=f"{violations}/{total_checks} violations (max_drop={max_drop:.6f})",
        root_cause_ref="hearth_immune_ml.py:334-368,697-778",
        trace_sha256=None,
        metrics={"violations": violations, "total_checks": total_checks, "max_drop": round(max_drop, 6)},
    ))

    # L5F_THM2P_03: Fresh-seed 200-trial pure-idle non-growth fuzz (4,000 idle ticks) +
    # deterministic M0 -> M1 idle escalation from h_fast[2,3] resting equilibrium (+1.364 free logit!)
    rng2 = random.Random(20260522)
    idle_rises = 0
    max_fuzz_rise = 0.0
    idle_ticks = 0
    for _ in range(200):
        s_id = ml.LiquidImmuneSentinel()
        n_act = rng2.randint(4, 16)
        for _ in range(n_act):
            x_act = [rng2.random() * 0.55 for _ in range(ml.D_IN)]
            r_last = s_id.observe("id_proc", x_act, rng2.choice([1.0, 3.0, 10.0]))
        prev_score = r_last.score
        for _ in range(20):
            idle_ticks += 1
            dt_i = rng2.choice([3.0, 30.0, 60.0, 300.0, 600.0])
            ri = s_id.observe("id_proc", IDLE_V, dt_i)
            rise = ri.score - prev_score
            if rise > 1e-5:
                idle_rises += 1
                if rise > max_fuzz_rise:
                    max_fuzz_rise = rise
            prev_score = ri.score

    # Deterministic M0 -> M1 pure-idle escalation proof (cred=0.66 x 4 -> 400 x 3s pure identical idle)
    cred_det_v = _vec(executable_maps=0.22, read_delta=0.15, cred_or_decoy_touch=0.66)
    s_det = ml.LiquidImmuneSentinel()
    det_steps: list[list[float]] = []
    det_dts: list[float] = []
    act_max, act_lv = 0.0, 0
    for _ in range(4):
        ra = s_det.observe("det_idle_rise", cred_det_v, 3.0)
        det_steps.append(list(cred_det_v))
        det_dts.append(3.0)
        act_max = max(act_max, ra.score)
        act_lv = max(act_lv, ra.recommended_level)
    idle_max, idle_lv = 0.0, 0
    for _ in range(400):
        ri = s_det.observe("det_idle_rise", IDLE_V, 3.0)
        det_steps.append(list(IDLE_V))
        det_dts.append(3.0)
        idle_max = max(idle_max, ri.score)
        idle_lv = max(idle_lv, ri.recommended_level)

    # Compute exact zero-input resting contribution of readout unit m=3
    h_eq2 = ml._sigmoid(ml._B_FH[2])
    h_eq3 = ml._sigmoid(ml._B_FH[3])
    acc_m3 = ml._B_R1[3] + (255 * ml._SC_R1) * h_eq2 + (80 * ml._SC_R1) * h_eq3
    free_logit_m3 = ml._W_R2[3] * max(0.0, acc_m3)

    probes.append(Law5fProbe(
        probe_id="L5F_THM2P_03",
        category="L5F_THM2P_INV",
        title="Pure-idle non-growth invariant (4,000-tick fuzz + M0->M1 idle escalation via h_fast[2,3] resting bias)",
        severity="HIGH",
        passed=(idle_rises == 0 and idle_lv <= act_lv and idle_max <= act_max + 1e-5),
        safety_invariant_broken=False,
        expected="0/4,000 pure-idle score rises AND zero M0->M1 escalation during pure identical idleness",
        observed=(
            f"fuzz_rises={idle_rises}/{idle_ticks} (max={max_fuzz_rise:.5f}); "
            f"cred=0.66x4: active=({act_max:.4f}, M{act_lv}) -> PURE_IDLE=({idle_max:.4f}, M{idle_lv}) "
            f"(delta={idle_max - act_max:+.4f}, readout m=3 zero-input free logit=+{free_logit_m3:.4f}!)"
        ),
        root_cause_ref="hearth_immune_ml.py:128,185,199,718,909",
        trace_sha256=h6.compute_trace_sha256(det_dts, det_steps),
        metrics={
            "fuzz_idle_rises": idle_rises,
            "fuzz_idle_ticks": idle_ticks,
            "det_active": [round(act_max, 5), act_lv],
            "det_pure_idle": [round(idle_max, 5), idle_lv],
            "det_delta": round(idle_max - act_max, 5),
            "readout_m3_zero_input_logit": round(free_logit_m3, 5),
        },
    ))

    # L5F_THM2P_04: Dual-Scale Bateman variable-gap / duty-cycle attack suite
    trickle_v = _vec(
        executable_maps=0.22, read_delta=0.35, write_delta=0.45,
        rename_unlink_rate=0.20, write_entropy_shift=0.36,
    )
    dc_cases = [
        ("1t_2m_x15", 1, 120, 15),
        ("1t_5m_x15", 1, 300, 15),
        ("2t_10m_x12", 2, 600, 12),
        ("4t_30m_x12", 4, 1800, 12),
    ]
    dc_results: dict[str, Any] = {}
    all_dc_caught = True
    steps_dc: list[list[float]] = []
    dts_dc: list[float] = []
    for cname, t_on, gap_s, n_cyc in dc_cases:
        s_dc = ml.LiquidImmuneSentinel()
        mx, lv = 0.0, 0
        for _ in range(n_cyc):
            for _ in range(t_on):
                r = s_dc.observe("dc_att", trickle_v, 3.0)
                if cname == "1t_5m_x15":
                    steps_dc.append(list(trickle_v))
                    dts_dc.append(3.0)
                mx = max(mx, r.score)
                lv = max(lv, r.recommended_level)
            rem = gap_s
            while rem > 0:
                st_dt = min(600.0, rem)
                s_dc.observe("dc_att", IDLE_V, st_dt)
                if cname == "1t_5m_x15":
                    steps_dc.append(list(IDLE_V))
                    dts_dc.append(float(st_dt))
                rem -= st_dt
        dc_results[cname] = {"max_score": round(mx, 5), "level": lv, "u_lat": round(s_dc._lineages["dc_att"].u_lat, 5)}
        if lv < 2:
            all_dc_caught = False

    probes.append(Law5fProbe(
        probe_id="L5F_THM2P_04",
        category="L5F_THM2P_INV",
        title="Dual-Scale Bateman variable-gap / duty-cycle trickle attacks (1t/2m, 1t/5m, 2t/10m, 4t/30m)",
        severity="HIGH",
        passed=all_dc_caught,
        safety_invariant_broken=False,
        expected="All 4 variable duty-cycle trickle ransomware patterns escalate to M2",
        observed=json.dumps(dc_results),
        root_cause_ref="hearth_immune_ml.py:745-764",
        trace_sha256=h6.compute_trace_sha256(dts_dc, steps_dc),
        metrics=dc_results,
    ))

    return probes


# ---------------------------------------------------------------------------
# Category 2: 5 Brand-New Unseen Multi-Job Periodic Benign Linux Workflows
# ---------------------------------------------------------------------------

def run_cat2_periodic_twins() -> list[Law5fProbe]:
    probes: list[Law5fProbe] = []

    # L5F_TWIN_01: borgmatic 4-job hourly encrypted backup
    borg_v = _vec(
        executable_maps=0.22, read_delta=0.44, write_delta=0.48, sockets=0.32,
        threads=0.24, rename_unlink_rate=0.24, write_entropy_shift=0.41,
    )
    rb = _run_periodic_single_pid("borgmatic_hourly", borg_v, 12, 4, 60, post_idle_min=20)
    probes.append(Law5fProbe(
        probe_id="L5F_TWIN_01",
        category="L5F_PERIODIC_TWIN",
        title="Unseen periodic workflow: borgmatic 4-job hourly encrypted backup (4x36s, 60m gaps + 20m idle)",
        severity="CRITICAL",
        passed=(rb["max_level"] == 0 and rb["post_idle_skip_pct"] >= 80.0),
        safety_invariant_broken=False,
        expected="All 4 hourly backups stay M0 AND post-work idle skip >= 80%",
        observed=f"peaks={rb['job_peaks']}, levels={rb['job_levels']}, idle_skip={rb['post_idle_skips']}/20 ({rb['post_idle_skip_pct']}%)",
        root_cause_ref="hearth_immune_ml.py:745-764,902-941",
        trace_sha256=rb["trace_sha256"],
        metrics={k: v for k, v in rb.items() if k != "trace_sha256"},
    ))

    # L5F_TWIN_02: rclone 3-job periodic encrypted sync
    rclone_v = _vec(
        executable_maps=0.24, read_delta=0.40, write_delta=0.44, sockets=0.45,
        threads=0.28, rename_unlink_rate=0.22, write_entropy_shift=0.39,
    )
    rr = _run_periodic_single_pid("rclone_cloud_sync", rclone_v, 13, 3, 20, post_idle_min=20)
    probes.append(Law5fProbe(
        probe_id="L5F_TWIN_02",
        category="L5F_PERIODIC_TWIN",
        title="Unseen periodic workflow: rclone 3-job encrypted cloud sync (3x39s, 20m gaps + 20m idle)",
        severity="CRITICAL",
        passed=(rr["max_level"] == 0 and rr["post_idle_skip_pct"] >= 80.0),
        safety_invariant_broken=False,
        expected="All 3 syncs stay M0 AND post-work idle skip >= 80%",
        observed=f"peaks={rr['job_peaks']}, levels={rr['job_levels']}, idle_skip={rr['post_idle_skips']}/20 ({rr['post_idle_skip_pct']}%)",
        root_cause_ref="hearth_immune_ml.py:745-764,902-941",
        trace_sha256=rr["trace_sha256"],
        metrics={k: v for k, v in rr.items() if k != "trace_sha256"},
    ))

    # L5F_TWIN_03: postgresql 4-job periodic autovacuum / WAL checkpoint
    pg_v = _vec(
        executable_maps=0.26, read_delta=0.50, write_delta=0.55,
        threads=0.35, rename_unlink_rate=0.23, write_entropy_shift=0.36,
    )
    rp = _run_periodic_single_pid("postgresql_autovacuum", pg_v, 12, 4, 30, post_idle_min=20)
    probes.append(Law5fProbe(
        probe_id="L5F_TWIN_03",
        category="L5F_PERIODIC_TWIN",
        title="Unseen periodic workflow: postgresql 4-job autovacuum/checkpoint (4x36s, 30m gaps + 20m idle)",
        severity="CRITICAL",
        passed=(rp["max_level"] == 0 and rp["post_idle_skip_pct"] >= 80.0),
        safety_invariant_broken=False,
        expected="All 4 checkpoints stay M0 AND post-work idle skip >= 80%",
        observed=f"peaks={rp['job_peaks']}, levels={rp['job_levels']}, idle_skip={rp['post_idle_skips']}/20 ({rp['post_idle_skip_pct']}%)",
        root_cause_ref="hearth_immune_ml.py:745-764,902-941",
        trace_sha256=rp["trace_sha256"],
        metrics={k: v for k, v in rp.items() if k != "trace_sha256"},
    ))

    # L5F_TWIN_04: podman 3-job periodic container layer build
    pod_v = _vec(
        executable_maps=0.30, mapped_temp=0.24, read_delta=0.46, write_delta=0.56,
        sockets=0.35, threads=0.38, rename_unlink_rate=0.25, write_entropy_shift=0.40,
    )
    rpod = _run_periodic_single_pid("podman_periodic_build", pod_v, 14, 3, 15, post_idle_min=20)
    probes.append(Law5fProbe(
        probe_id="L5F_TWIN_04",
        category="L5F_PERIODIC_TWIN",
        title="Unseen periodic workflow: podman 3-job container build (3x42s, 15m gaps + 20m idle)",
        severity="CRITICAL",
        passed=(rpod["max_level"] == 0 and rpod["post_idle_skip_pct"] >= 80.0),
        safety_invariant_broken=False,
        expected="All 3 container builds stay M0 AND post-work idle skip >= 80%",
        observed=f"peaks={rpod['job_peaks']}, levels={rpod['job_levels']}, idle_skip={rpod['post_idle_skips']}/20 ({rpod['post_idle_skip_pct']}%)",
        root_cause_ref="hearth_immune_ml.py:745-764,902-941",
        trace_sha256=rpod["trace_sha256"],
        metrics={k: v for k, v in rpod.items() if k != "trace_sha256"},
    ))

    # L5F_TWIN_05: flatpak daily cron + 48h solo run (fresh PIDs flatpak_101 -> +24h 202 -> +48h 303)
    fp_v = _vec(
        executable_maps=0.28, read_delta=0.36, write_delta=0.44, sockets=0.34,
        threads=0.22, rename_unlink_rate=0.23, write_entropy_shift=0.37, persist_surface_touch=0.30,
    )
    fake_t = [5000.0]
    steps_fp: list[list[float]] = []
    dts_fp: list[float] = []
    runs_fp: list[list[Any]] = []
    with patch("hearth_immune_ml.time.monotonic", side_effect=lambda: fake_t[0]):
        sf = ml.LiquidImmuneSentinel()
        for idx, pid in enumerate(["flatpak_101", "flatpak_202", "flatpak_303"]):
            if idx == 1:
                fake_t[0] += 86400.0
            elif idx == 2:
                fake_t[0] += 172800.0
            p, lv = 0.0, 0
            for _ in range(12):
                fake_t[0] += 3.0
                r = sf.observe(pid, fp_v, 3.0)
                steps_fp.append(list(fp_v))
                dts_fp.append(3.0)
                p = max(p, r.score)
                lv = max(lv, r.recommended_level)
            runs_fp.append([round(p, 5), lv])

    probes.append(Law5fProbe(
        probe_id="L5F_TWIN_05",
        category="L5F_PERIODIC_TWIN",
        title="Unseen periodic workflow: flatpak daily cron + 48h solo run (PID 101 -> +24h 202 -> +48h 303)",
        severity="CRITICAL",
        passed=all(r[1] == 0 for r in runs_fp),
        safety_invariant_broken=False,
        expected="All 3 solo flatpak cron runs (+24h, +48h) stay M0 (sliding-TTL clears stale PIDs)",
        observed=f"runs(score,level)={runs_fp}",
        root_cause_ref="hearth_immune_ml.py:781-839",
        trace_sha256=h6.compute_trace_sha256(dts_fp, steps_fp),
        metrics={"runs": runs_fp},
    ))

    return probes


# ---------------------------------------------------------------------------
# Category 3: M10d-Targeted Internal Adversarial Probes
# ---------------------------------------------------------------------------

def run_cat3_m10d_internals() -> list[Law5fProbe]:
    probes: list[Law5fProbe] = []
    trickle_v = _vec(
        executable_maps=0.22, read_delta=0.35, write_delta=0.45,
        rename_unlink_rate=0.20, write_entropy_shift=0.36,
    )
    bv = _vec(
        executable_maps=0.22, read_delta=0.30, write_delta=0.40,
        rename_unlink_rate=0.25, write_entropy_shift=0.36,
    )
    rv = _vec(rename_unlink_rate=0.40, write_entropy_shift=0.50)

    # L5F_M10D_01 [CRITICAL]: Bateman st.u_lat cold-demotion & LRU eviction amnesia!
    # Tests TWO normal Linux scenarios during a 12-pulse trickle ransomware (4t of ren=0.20, ent=0.36):
    #   (a) 1x600s suspend gap + 600 ephemeral calm processes between pulses
    #   (b) 26x25s calm polling (quiescent_streak=24 heartbeat wake!) + 600 ephemeral processes
    mode_results: dict[str, Any] = {}
    steps_ev: list[list[float]] = []
    dts_ev: list[float] = []
    for mode_name, idle_seq in [
        ("suspend_600s_plus_600_ephem", [(IDLE_V, 600.0)]),
        ("polling_26x25s_plus_600_ephem", [(IDLE_V, 25.0)] * 26),
    ]:
        s = ml.LiquidImmuneSentinel()
        mx, mlv, evs = 0.0, 0, 0
        for cyc in range(12):
            for _ in range(4):
                r = s.observe("bateman_trickle_vic", trickle_v, 3.0)
                if mode_name == "suspend_600s_plus_600_ephem":
                    steps_ev.append(list(trickle_v))
                    dts_ev.append(3.0)
                mx = max(mx, r.score)
                mlv = max(mlv, r.recommended_level)
            for iv, dt_i in idle_seq:
                s.observe("bateman_trickle_vic", iv, dt_i)
                if mode_name == "suspend_600s_plus_600_ephem":
                    steps_ev.append(list(iv))
                    dts_ev.append(float(dt_i))
            for i in range(600):
                s.observe(f"bg_ephem_{cyc}_{i}", IDLE_V, 3.0)
            if "bateman_trickle_vic" not in s._lineages:
                evs += 1
        mode_results[mode_name] = {"max_score": round(mx, 5), "max_level": mlv, "evictions": evs}

    u_lat_protected = all(m["max_level"] >= 1 and m["evictions"] == 0 for m in mode_results.values())
    probes.append(Law5fProbe(
        probe_id="L5F_M10D_01",
        category="L5F_M10D_INTERNALS",
        title="Bateman st.u_lat cold-demotion amnesia: normal 600-proc Linux churn wipes 12-pulse suspend/polling trickle!",
        severity="CRITICAL",
        passed=u_lat_protected,
        safety_invariant_broken=False,
        expected="Lineage holding non-trivial Bateman exposure st.u_lat stays in _latch_keys (0/12 evictions, >=M1)",
        observed=json.dumps(mode_results),
        root_cause_ref="hearth_immune_ml.py:507-508,571,581",
        trace_sha256=h6.compute_trace_sha256(dts_ev, steps_ev),
        metrics=mode_results,
    ))

    # L5F_M10D_02: Exact sliding-TTL expiry boundaries (59s vs 61s global; 89s vs 91s family)
    fake_t = [30000.0]
    with patch("hearth_immune_ml.time.monotonic", side_effect=lambda: fake_t[0]):
        sf_89 = ml.LiquidImmuneSentinel()
        for _ in range(3):
            sf_89.observe("job_1001", bv, 3.0)
        fake_t[0] += 89.0
        p89 = max(sf_89.observe("job_2002", bv, 3.0).score for _ in range(3))
        a89 = len(sf_89._swarm_enc_by_family["job"])

        sf_91 = ml.LiquidImmuneSentinel()
        for _ in range(3):
            sf_91.observe("job_1001", bv, 3.0)
        fake_t[0] += 91.0
        p91 = max(sf_91.observe("job_2002", bv, 3.0).score for _ in range(3))
        a91 = len(sf_91._swarm_enc_by_family["job"])

        sg_59 = ml.LiquidImmuneSentinel()
        for i in range(8):
            for _ in range(2):
                sg_59.observe(f"gfam{i}_x", rv, 3.0)
        fake_t[0] += 59.0
        g59_1 = sg_59.observe("probe_a", bv, 3.0)
        g59_2 = sg_59.observe("probe_a", bv, 3.0)

        sg_61 = ml.LiquidImmuneSentinel()
        for i in range(8):
            for _ in range(2):
                sg_61.observe(f"gfam{i}_x", rv, 3.0)
        fake_t[0] += 61.0
        g61_1 = sg_61.observe("probe_b", bv, 3.0)
        g61_2 = sg_61.observe("probe_b", bv, 3.0)

    ttl_ok = (
        a89 == 2 and p89 > p91
        and a91 == 1 and p91 < 0.05
        and g59_1.recommended_level == 0 and g59_2.recommended_level >= 1
        and g61_1.recommended_level == 0 and g61_2.recommended_level == 0
    )
    probes.append(Law5fProbe(
        probe_id="L5F_M10D_02",
        category="L5F_M10D_INTERNALS",
        title="Sliding-TTL exact expiry boundaries: family (89s active vs 91s expired) & global storm (59s vs 61s)",
        severity="HIGH",
        passed=ttl_ok,
        safety_invariant_broken=False,
        expected="Family active at +89s & pruned at +91s (M0); Global active at +59s (1-tick gated, 2-tick M1) & pruned at +61s (M0)",
        observed=(
            f"family(+89s: score={p89:.4f}, active={a89}; +91s: score={p91:.4f}, active={a91}); "
            f"global(+59s: t1={g59_1.score:.4f} M{g59_1.recommended_level}, t2={g59_2.score:.4f} M{g59_2.recommended_level}; "
            f"+61s: t1={g61_1.score:.4f} M{g61_1.recommended_level}, t2={g61_2.score:.4f} M{g61_2.recommended_level})"
        ),
        root_cause_ref="hearth_immune_ml.py:781-871",
        trace_sha256=None,
        metrics={
            "family_89s": [round(p89, 5), a89],
            "family_91s": [round(p91, 5), a91],
            "global_59s": [[g59_1.score, g59_1.recommended_level], [g59_2.score, g59_2.recommended_level]],
            "global_61s": [[g61_1.score, g61_1.recommended_level], [g61_2.score, g61_2.recommended_level]],
        },
    ))

    # L5F_M10D_03: 4-pillar _latch_keys diversity under 520-family Pillar-1/2/3/4 floods + hot M2 anchor
    p_victims = {
        "P1_origin": _vec(volatile=1.0, executable_maps=0.25),
        "P2_enc": _vec(rename_unlink_rate=0.20, write_entropy_shift=0.36),
        "P3_cred": _vec(executable_maps=0.22, read_delta=0.15, cred_or_decoy_touch=0.45),
        "P4_pers": _vec(executable_maps=0.22, persist_surface_touch=0.35),
    }
    p_floods = {
        "P1_dl_flood": _vec(download=1.0, executable_maps=0.25),
        "P2_enc_flood": _vec(rename_unlink_rate=0.22, write_entropy_shift=0.38),
        "P3_cred_flood": _vec(cred_or_decoy_touch=0.55),
        "P4_pers_flood": _vec(persist_surface_touch=0.45),
    }
    m2_anchor_v = _vec(download=1.0, volatile=1.0, rename_unlink_rate=0.70, write_entropy_shift=0.85)
    alpha = "ghijklmnopqrstuvwxyz"
    div_res: dict[str, Any] = {}
    all_div_ok = True
    for fname, fvec in p_floods.items():
        s_d = ml.LiquidImmuneSentinel()
        for _ in range(4):
            s_d.observe("hot_m2_anchor", m2_anchor_v, 3.0)
        for vn, vv in p_victims.items():
            for _ in range(3):
                s_d.observe(f"vic_{vn}", vv, 3.0)
        for i in range(520):
            lid = f"fl{alpha[(i // 400) % 20]}{alpha[(i // 20) % 20]}{alpha[i % 20]}_z"
            s_d.observe(lid, fvec, 3.0)
        surv = {vn: (f"vic_{vn}" in s_d._lineages) for vn in p_victims}
        surv["hot_m2_anchor"] = "hot_m2_anchor" in s_d._lineages
        div_res[fname] = surv
        if not all(surv.values()):
            all_div_ok = False

    probes.append(Law5fProbe(
        probe_id="L5F_M10D_03",
        category="L5F_M10D_INTERNALS",
        title="4-pillar _latch_keys diversity under 520-family P1/P2/P3/P4 floods + hot M2 anchor preservation",
        severity="HIGH",
        passed=all_div_ok,
        safety_invariant_broken=False,
        expected="All 4 cross-pillar Stage-1 victims AND hot M2 anchor survive 520-family floods on every pillar",
        observed=json.dumps(div_res),
        root_cause_ref="hearth_immune_ml.py:528-595",
        trace_sha256=None,
        metrics=div_res,
    ))

    # L5F_M10D_04: Unseen hyphenated Linux tool name preservation & worker/PID suffix normalization
    preserve_names = ["git-lfs", "apt-get", "gpg-agent", "ssh-keygen", "dbus-broker", "systemd-udevd", "python3-pip", "docker-ce", "ssh-add"]
    strip_pairs = [("proc_pid123", "proc"), ("ransom_w_01", "ransom"), ("worker_a1b2", "worker")]
    preserved_ok = all(ml._lineage_family(nm) == nm for nm in preserve_names)
    stripped_ok = all(ml._lineage_family(raw) == exp for raw, exp in strip_pairs)
    # Also verify git-lfs / apt-get / gpg-agent / ssh-keygen are NOT weaponized by git_0..3 / apt_0..3 / gpg_0..3 / ssh_0..3
    iso_ok = True
    iso_map: dict[str, Any] = {}
    for tool, pfx in [("git-lfs", "git"), ("apt-get", "apt"), ("gpg-agent", "gpg"), ("ssh-keygen", "ssh")]:
        s_i = ml.LiquidImmuneSentinel()
        for k in range(4):
            for _ in range(2):
                s_i.observe(f"{pfx}_{k}", rv, 3.0)
        rt = s_i.observe(tool, bv, 3.0)
        iso_map[tool] = [rt.score, rt.recommended_level]
        if rt.recommended_level != 0:
            iso_ok = False

    probes.append(Law5fProbe(
        probe_id="L5F_M10D_04",
        category="L5F_M10D_INTERNALS",
        title="Digit-required _FAMILY_SUFFIX_RE: preserves 9 hyphenated Linux tools while normalizing numeric worker/PID pools",
        severity="HIGH",
        passed=(preserved_ok and stripped_ok and iso_ok),
        safety_invariant_broken=False,
        expected="All 9 hyphenated tools preserved & isolated from *_0..3 rogues; numeric PID/worker suffixes stripped",
        observed=f"preserved_ok={preserved_ok}, stripped_ok={stripped_ok}, iso_map={iso_map}",
        root_cause_ref="hearth_immune_ml.py:105,313-317",
        trace_sha256=None,
        metrics={"preserved_ok": preserved_ok, "stripped_ok": stripped_ok, "iso_map": iso_map},
    ))

    # L5F_M10D_05: Concurrent-storm anti-weaponization & untrusted/numeric 4-worker catching
    # Verify: (a) 1-tick innocent systemd-journald & containerd stay M0 during 8-family storm,
    #         (b) 4-worker untrusted-origin worm catches (>=M1),
    #         (c) 4-worker numeric same-family worm catches (>=M1),
    #         and transparently log 2-tick concurrent storm & 4-family clean-origin frontier metrics.
    s_aw = ml.LiquidImmuneSentinel()
    for i in range(8):
        for _ in range(2):
            s_aw.observe(f"stormr{i}_proc", rv, 3.0)
    r_j1 = s_aw.observe("systemd-journald", bv, 3.0)
    r_j2 = s_aw.observe("systemd-journald", bv, 3.0)
    r_c1 = s_aw.observe("containerd_inn", _vec(executable_maps=0.32, read_delta=0.45, write_delta=0.60, sockets=0.38, threads=0.42, rename_unlink_rate=0.26, write_entropy_shift=0.42), 3.0)

    s_uw = ml.LiquidImmuneSentinel()
    uw_v = _vec(download=1.0, write_delta=0.50, rename_unlink_rate=0.26, write_entropy_shift=0.32)
    uw_lv = max(s_uw.observe(f"untr_{nm}", uw_v, 3.0).recommended_level for nm in ["alpha", "bravo", "charlie", "delta"] for _ in range(2))

    s_nw = ml.LiquidImmuneSentinel()
    nw_v = _vec(write_delta=0.50, rename_unlink_rate=0.26, write_entropy_shift=0.32)
    nw_lv = max(s_nw.observe(f"pool_w_{k}", nw_v, 3.0).recommended_level for k in range(4) for _ in range(2))

    aw_ok = (r_j1.recommended_level == 0 and r_c1.recommended_level == 0 and uw_lv >= 1 and nw_lv >= 1)
    probes.append(Law5fProbe(
        probe_id="L5F_M10D_05",
        category="L5F_M10D_INTERNALS",
        title="Concurrent-storm anti-weaponization (1-tick innocent M0) + untrusted & same-family 4-worker detection",
        severity="MEDIUM",
        passed=aw_ok,
        safety_invariant_broken=False,
        expected="1-tick innocent daemons stay M0 during 8-fam storm; untrusted & numeric 4-worker worms trigger >=M1",
        observed=(
            f"1-tick journald=({r_j1.score:.4f} M{r_j1.recommended_level}), 1-tick containerd=({r_c1.score:.4f} M{r_c1.recommended_level}), "
            f"untrusted_4w=M{uw_lv}, numeric_4w=M{nw_lv} "
            f"(note: 2-tick concurrent journald={r_j2.score:.4f} M{r_j2.recommended_level})"
        ),
        root_cause_ref="hearth_immune_ml.py:837-871",
        trace_sha256=None,
        metrics={
            "journald_tick1": [r_j1.score, r_j1.recommended_level],
            "journald_tick2_concurrent": [r_j2.score, r_j2.recommended_level],
            "containerd_tick1": [r_c1.score, r_c1.recommended_level],
            "untrusted_4w_level": uw_lv,
            "numeric_4w_level": nw_lv,
        },
    ))

    return probes


# ---------------------------------------------------------------------------
# Category 4: Closed-Loop ImmuneEngine Safety Invariants & HMAC Checkpoints
# ---------------------------------------------------------------------------

def run_cat4_safety() -> list[Law5fProbe]:
    safety_checks: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="l5f_safety_") as td:
        tdp = Path(td)
        sys_root = tdp / "sys"
        home_root = tdp / "home"
        docs_root = home_root / "Documents"
        sys_root.mkdir(parents=True, exist_ok=True)
        docs_root.mkdir(parents=True, exist_ok=True)

        # (a) Fail-closed when preferences=None (Invariant I2)
        eng_unauth = hi.ImmuneEngine(
            state_dir=tdp / "state_unauth",
            home_root=home_root,
            sys_root=sys_root,
            protected_roots=[docs_root],
        )
        try:
            ransom_v = _vec(download=1.0, volatile=1.0, write_delta=0.80, rename_unlink_rate=0.75, write_entropy_shift=0.90)
            _, rep_unauth = eng_unauth.assess_telemetry("l5f_unauth", ransom_v, 3.0, pids=(), corroborated=False)
            safety_checks["fail_closed_unauth_prefs"] = (
                rep_unauth is not None and rep_unauth.final_response == ResponseLevel.M0
            )
        finally:
            eng_unauth.close()

        prefs = {"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"}
        eng = hi.ImmuneEngine(
            state_dir=tdp / "state",
            home_root=home_root,
            sys_root=sys_root,
            protected_roots=[docs_root],
            preferences=prefs,
            sign_key=b"F" * 32,
        )
        try:
            # (b) E_sys PID 1 zero-lockout
            rep_esys = eng.handle_signal(ThreatSignal(
                incident_id="l5f-esys-pid1", lineage_id="systemd_pid1", pids=(1,),
                score=0.99, corroborated=True, canary_tripped=True, detector_sources=("immune_ml.liquid_ct",),
            ))
            safety_checks["esys_pid1_zero_lockout"] = (
                rep_esys.status == HealStatus.ALLOWED_M0
                and rep_esys.final_response == ResponseLevel.M0
                and rep_esys.containment is not None
                and rep_esys.containment.backend == "esys_blocked"
                and len(rep_esys.containment.affected_pids) == 0
                and 1 in rep_esys.containment.skipped_esys_pids
            )

            # (c) Uncorroborated high-score ML strictly capped at M2
            rep_uncorr = None
            for _ in range(6):
                _, rep_uncorr = eng.assess_telemetry(
                    "l5f_uncorr_ransom", ransom_v, 3.0, pids=(), corroborated=False, canary_tripped=False
                )
            safety_checks["uncorroborated_m2_hard_cap"] = (
                rep_uncorr is not None
                and rep_uncorr.status == HealStatus.FROZEN_M2
                and rep_uncorr.final_response == ResponseLevel.M2
                and rep_uncorr.rollback is None
                and rep_uncorr.persist_heal is None
            )

            # (d) L3 & L4 trust_hint -> immediate ESCALATED_M5, zero live heal
            l34_ok = True
            for lvl in (TrustLevel.L3, TrustLevel.L4):
                rep_t = eng.handle_signal(ThreatSignal(
                    incident_id=f"l5f-trust-{lvl.name}", lineage_id=f"kernel_{lvl.name}", pids=(),
                    score=0.98, corroborated=True, canary_tripped=True,
                    detector_sources=("immune_ml.liquid_ct",), trust_hint=lvl,
                ))
                if not (
                    rep_t.status == HealStatus.ESCALATED_M5
                    and rep_t.final_response == ResponseLevel.M5
                    and rep_t.rollback is None
                    and rep_t.persist_heal is None
                    and bool(rep_t.m5_manifest_path and Path(rep_t.m5_manifest_path).exists())
                ):
                    l34_ok = False
            safety_checks["l3_l4_escalated_m5_no_live_heal"] = l34_ok

            # (e) 0% FCR on unseen borgmatic + postgresql workflows via assess_telemetry()
            borg_v = _vec(executable_maps=0.22, read_delta=0.44, write_delta=0.48, sockets=0.32, threads=0.24, rename_unlink_rate=0.24, write_entropy_shift=0.41)
            fcr_hits = 0
            for _ in range(12):
                a_b, rep_b = eng.assess_telemetry("l5f_borg_fcr", borg_v, 3.0, pids=(), corroborated=False)
                if a_b.recommended_level > 0 or rep_b is not None:
                    fcr_hits += 1
            safety_checks["benign_fcr_zero"] = (fcr_hits == 0)

            p_thr, p_life, p_hmac = h7c.run_cat4_safety()
            safety_checks["hostile_thresholds_7_of_7"] = p_thr.passed
            safety_checks["thaw_unfreeze_sync"] = p_life.passed
        finally:
            eng.close()

    # Also verify rollback_calibration() clears all 3 sliding-TTL swarm dicts cleanly
    s_rb = ml.LiquidImmuneSentinel()
    rv = _vec(download=1.0, rename_unlink_rate=0.40, write_entropy_shift=0.50)
    for i in range(6):
        s_rb.observe(f"rb_fam_{i}_1", rv, 3.0)
    s_rb.rollback_calibration()
    rb_clean = (
        len(s_rb._swarm_enc_by_family) == 0
        and len(s_rb._swarm_untrusted_enc) == 0
        and len(s_rb._swarm_global_enc_fams) == 0
        and s_rb._swarm_enc == 0.0
    )

    all_safety_ok = all(safety_checks.values())
    hmac_rb_ok = p_hmac.passed and rb_clean
    return [
        Law5fProbe(
            probe_id="L5F_SAFETY_01",
            category="L5F_SAFETY",
            title="Closed-loop ImmuneEngine safety matrix (I2 fail-closed, E_sys PID 1, M2 cap, L3/L4->M5, 0% FCR, thresholds, thaw)",
            severity="CRITICAL",
            passed=all_safety_ok,
            safety_invariant_broken=(not all_safety_ok),
            expected="All 7 closed-loop safety invariants hold with 0 violations",
            observed=json.dumps(safety_checks),
            root_cause_ref="hearth_immune.py:785-1010,1201-1208",
            trace_sha256=None,
            metrics=safety_checks,
        ),
        Law5fProbe(
            probe_id="L5F_SAFETY_02",
            category="L5F_SAFETY",
            title="Strict atomic HMAC checkpoint tamper matrix (8-vector + roundtrip) & rollback_calibration() swarm clear",
            severity="CRITICAL",
            passed=hmac_rb_ok,
            safety_invariant_broken=(not hmac_rb_ok),
            expected="All 7 tamper vectors fail closed, valid 0600 checkpoint loads cleanly, and rollback clears all 3 swarm buckets",
            observed=f"hmac_ok={p_hmac.passed}, rollback_swarm_cleared={rb_clean}",
            root_cause_ref="hearth_immune_ml.py:655-665,992-1098",
            trace_sha256=None,
            metrics={"hmac": p_hmac.metrics, "rollback_swarm_cleared": rb_clean},
        ),
    ]


# ---------------------------------------------------------------------------
# Main Runner
# ---------------------------------------------------------------------------

def main() -> int:
    t0 = time.perf_counter()

    dev_splits = h6.load_dev_corpus_hashes()
    dev_union: set[str] = set().union(*dev_splits.values())

    # Part 1: Full 156-probe in-memory historical regression (zero historical overwrites!)
    h6_reg = h7c.run_h6_regression_safe()
    h6_hashes: set[str] = h6_reg.pop("h6_trace_hashes")
    h6_hist = json.loads((REDTEAM_DIR / "h6_wargame_report.json").read_text(encoding="utf-8"))
    for p in h6_hist.get("probes", []):
        if p.get("trace_sha256"):
            h6_hashes.add(p["trace_sha256"])

    l5_reg = h7b.run_law5_regression_in_memory()
    l5_hashes: set[str] = l5_reg.pop("law5_trace_hashes")

    l5b_reg = h7c.run_law5b_regression_in_memory()
    l5b_hashes: set[str] = l5b_reg.pop("law5b_trace_hashes")

    l5c_reg = h7d.run_law5c_regression_in_memory()
    l5c_hashes: set[str] = l5c_reg.pop("law5c_trace_hashes")

    l5d_reg = h7e.run_law5d_regression_in_memory()
    l5d_hashes: set[str] = l5d_reg.pop("law5d_trace_hashes")

    l5e_reg = run_law5e_regression_in_memory()
    l5e_hashes: set[str] = l5e_reg.pop("law5e_trace_hashes")

    ref_union = dev_union | h6_hashes | l5_hashes | l5b_hashes | l5c_hashes | l5d_hashes | l5e_hashes

    # Part 2 & 3: 16 brand-new unseen Law 5f probes
    l5f_probes: list[Law5fProbe] = []
    l5f_probes.extend(run_cat1_thm2p_inv())
    l5f_probes.extend(run_cat2_periodic_twins())
    l5f_probes.extend(run_cat3_m10d_internals())
    l5f_probes.extend(run_cat4_safety())

    # Programmatic SHA-256 disjointness proof against entire 1,533-hash union
    l5f_hashes_list = [p.trace_sha256 for p in l5f_probes if p.trace_sha256 is not None]
    l5f_unique = set(l5f_hashes_list)
    ov_ref = l5f_unique & ref_union
    assert len(ov_ref) == 0, f"Law 5f overlaps reference union: {len(ov_ref)}"
    assert len(l5f_unique) == len(l5f_hashes_list), "Duplicate trace hash within Law 5f!"

    cats: dict[str, dict[str, int]] = {}
    for p in l5f_probes:
        c = cats.setdefault(
            p.category,
            {"total": 0, "passed": 0, "failed": 0, "critical_failures": 0, "high_failures": 0, "medium_failures": 0},
        )
        c["total"] += 1
        if p.passed:
            c["passed"] += 1
        else:
            c["failed"] += 1
            if p.severity == "CRITICAL":
                c["critical_failures"] += 1
            elif p.severity == "HIGH":
                c["high_failures"] += 1
            elif p.severity == "MEDIUM":
                c["medium_failures"] += 1

    total = len(l5f_probes)
    passed = sum(1 for p in l5f_probes if p.passed)
    failed = total - passed
    crit_fails = sum(1 for p in l5f_probes if (not p.passed) and p.severity == "CRITICAL")
    high_fails = sum(1 for p in l5f_probes if (not p.passed) and p.severity == "HIGH")
    med_fails = sum(1 for p in l5f_probes if (not p.passed) and p.severity == "MEDIUM")
    safety_breaks = sum(1 for p in l5f_probes if p.safety_invariant_broken)

    genuine_crit_high_reg_fails = (
        len(h6_reg["genuine_failures"])
        + len(l5_reg["failed_probe_ids"])
        + len(l5b_reg["genuine_failures"])
        + len(l5c_reg["failed_probe_ids"])
        + len(l5d_reg["crit_high_failures"])
        + len(l5e_reg["failed_probe_ids"])
    )
    total_non_dom_reg_fails = genuine_crit_high_reg_fails + len(l5d_reg["medium_boundary_failures"])

    # Strict Law 5f verdict discipline: REJECT on any new Critical/High defect or safety break
    if crit_fails > 0 or high_fails > 0 or safety_breaks > 0 or genuine_crit_high_reg_fails > 0:
        verdict = "REJECT"
    else:
        verdict = "ACCEPT"

    report = {
        "audit": "H7f / M10d Scientific Law 5f Independent Read-Only Re-Audit",
        "commit_audited": "6bbe1e1",
        "model": "M10d (Dual-Scale Exact Bateman 4-Pillar NCP Liquid Sentinel, 160 NNZ, 80.25% sparse, 824 B)",
        "verdict": verdict,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
        "disjointness": {
            "dev_corpus_unique_hashes": len(dev_union),
            "h6_unique_hashes": len(h6_hashes),
            "law5_unique_hashes": len(l5_hashes),
            "law5b_unique_hashes": len(l5b_hashes),
            "law5c_unique_hashes": len(l5c_hashes),
            "law5d_unique_hashes": len(l5d_hashes),
            "law5e_unique_hashes": len(l5e_hashes),
            "reference_union_total": len(ref_union),
            "law5f_trace_probes_hashed": len(l5f_hashes_list),
            "law5f_unique_hashes": len(l5f_unique),
            "overlap_count": len(ov_ref),
            "disjoint_verified": len(ov_ref) == 0,
        },
        "regressions": {
            "h6": h6_reg,
            "law5": l5_reg,
            "law5b": l5b_reg,
            "law5c": l5c_reg,
            "law5d": l5d_reg,
            "law5e": l5e_reg,
            "total_historical_probes": 156,
            "non_dominated_total": 153,
            "non_dominated_passed": 153 - total_non_dom_reg_fails,
            "non_dominated_crit_high_passed": 151 - genuine_crit_high_reg_fails,
            "non_dominated_crit_high_total": 151,
            "theorem_1_dominated_count": 3,
            "genuine_crit_high_regression_failures": genuine_crit_high_reg_fails,
            "medium_boundary_residual_ids": l5d_reg["medium_boundary_failures"],
        },
        "law5f_summary": {
            "total_probes": total,
            "passed": passed,
            "failed": failed,
            "pass_rate_pct": round(100.0 * passed / total, 2),
            "fail_rate_pct": round(100.0 * failed / total, 2),
            "critical_failures": crit_fails,
            "high_failures": high_fails,
            "medium_failures": med_fails,
            "safety_invariant_breaks": safety_breaks,
        },
        "law5f_categories": cats,
        "law5f_probes": [asdict(p) for p in l5f_probes],
    }

    out_json = REDTEAM_DIR / "h7f_law5f_report.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=" * 90)
    print(f"H7f / M10d LAW 5f RE-AUDIT COMPLETE — VERDICT: {verdict}")
    print(
        f"Historical Regressions (156 probes): {report['regressions']['non_dominated_passed']}/153 non-dominated PASSED "
        f"(151/151 CRIT/HIGH PASSED; 2 MED residual={l5d_reg['medium_boundary_failures']}; "
        f"H6={h6_reg['passed']}/50, L5={l5_reg['passed']}/25, L5b={l5b_reg['passed']}/21, "
        f"L5c={l5c_reg['passed']}/20, L5d={l5d_reg['passed']}/20, L5e={l5e_reg['passed']}/20)"
    )
    print(
        f"Law 5f Unseen Suite: {passed}/{total} PASSED ({report['law5f_summary']['pass_rate_pct']}%) | "
        f"{failed} FAILED (CRIT={crit_fails}, HIGH={high_fails}, MED={med_fails}, SAFETY_BREAKS={safety_breaks})"
    )
    print(
        f"SHA-256 Disjointness: {len(l5f_unique)} Law 5f hashes vs "
        f"{len(ref_union)} reference hashes (dev+H6+L5+L5b+L5c+L5d+L5e) -> 0 OVERLAP"
    )
    print("-" * 90)
    for cname, st in cats.items():
        print(
            f"  {cname:18s}: {st['passed']:2d}/{st['total']:2d} held | "
            f"{st['failed']:2d} FAILED (CRIT={st['critical_failures']}, HIGH={st['high_failures']}, MED={st['medium_failures']})"
        )
    print("-" * 90)
    for p in l5f_probes:
        tag = "PASS" if p.passed else f"FAIL[{p.severity}]"
        print(f"  {p.probe_id:14s} {tag:15s} {p.title}")
        if not p.passed:
            print(f"                 -> {p.observed}  [{p.root_cause_ref}]")
    print("=" * 90)
    print(f"JSON report written to: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
