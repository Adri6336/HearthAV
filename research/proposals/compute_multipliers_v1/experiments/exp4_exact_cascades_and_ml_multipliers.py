#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 4: Exact Lossless Cascades, C11/SIMD ML Multipliers,
Cache-Line-Isolated Per-Core Sketching, and Malicious-AI Compute Asymmetry.

Tests falsifiable hypotheses H9, H10, and H11 against live HearthAV modules
(strictly read-only inside HearthAV/). All C11/SIMD/pthread microkernels are
compiled and run inside tempfile.TemporaryDirectory() and cleaned up on exit.
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import pathlib
import platform
import random
import subprocess
import sys
import tempfile
import time
from typing import Any

# ---------------------------------------------------------------------------
# Flat Python imports from live HearthAV/src/*
# ---------------------------------------------------------------------------
REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
HEARTH_SRC = REPO_ROOT / "HearthAV" / "src"
for _sub in sorted(HEARTH_SRC.iterdir()):
    if _sub.is_dir() and not _sub.name.startswith("__"):
        sys.path.insert(0, str(_sub))

import adaptive  # noqa: E402
import hearth_immune_ml as him  # noqa: E402
import hearth_mesh_rules as hmr  # noqa: E402
import hearthprobe_deep_rules as hdp  # noqa: E402
import hearthprobe_ml as hpm  # noqa: E402

REPORT_PATH = (
    REPO_ROOT
    / "research"
    / "proposals"
    / "compute_multipliers_v1"
    / "reports"
    / "exp4_results.json"
)


def _percentiles(samples: list[float]) -> dict[str, float]:
    if not samples:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "p999": 0.0, "mean": 0.0, "min": 0.0, "max": 0.0}
    s = sorted(samples)
    n = len(s)

    def pct(q: float) -> float:
        idx = min(n - 1, max(0, int(q * (n - 1))))
        return float(s[idx])

    return {
        "p50": round(pct(0.50), 3),
        "p95": round(pct(0.95), 3),
        "p99": round(pct(0.99), 3),
        "p999": round(pct(0.999), 3),
        "mean": round(sum(s) / n, 3),
        "min": round(float(s[0]), 3),
        "max": round(float(s[-1]), 3),
    }


def _compile_so(tmpdir: pathlib.Path, name: str, c_src: str, extra_flags: list[str]) -> pathlib.Path:
    c_path = tmpdir / f"{name}.c"
    so_path = tmpdir / f"lib{name}.so"
    c_path.write_text(c_src, encoding="utf-8")
    cmd = ["gcc", "-shared", "-fPIC", "-std=c11", "-O3", *extra_flags, str(c_path), "-o", str(so_path), "-lm"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gcc failed for {name}: {proc.stderr}")
    return so_path


def _compile_bin(tmpdir: pathlib.Path, name: str, c_src: str, extra_flags: list[str]) -> pathlib.Path:
    c_path = tmpdir / f"{name}.c"
    bin_path = tmpdir / name
    c_path.write_text(c_src, encoding="utf-8")
    cmd = ["gcc", "-std=c11", "-O3", *extra_flags, str(c_path), "-o", str(bin_path), "-lm"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gcc failed for {name}: {proc.stderr}")
    return bin_path


# ===========================================================================
# PART A: Exact Lossless Cascades & Branch-and-Bound Early-Exit Proofs (H9)
# ===========================================================================
def _convex_mix_from_log_p(lp: list[float]) -> float:
    lp_max = max(lp)
    # log_avg = logsumexp(lp) - ln(8)
    l_avg = lp_max + math.log(sum(math.exp(v - lp_max) for v in lp)) - math.log(8.0)
    l_prod = sum(lp)
    # Indices in ORDERED_PLANES: 0=static,1=kernel,2=memory,3=network,4=deception,5=intent,6=immune,7=integrity
    terms = [
        math.log(hmr.W_NULL),
        math.log(hmr.W_AVG) + l_avg,
        math.log(hmr.W_PAIR) + lp[3] + lp[1],
        math.log(hmr.W_PAIR) + lp[2] + lp[3],
        math.log(hmr.W_PAIR) + lp[5] + lp[1],
        math.log(hmr.W_PAIR) + lp[0] + lp[3],
        math.log(hmr.W_PAIR) + lp[4] + lp[1],
        math.log(hmr.W_PAIR) + lp[1] + lp[6],
        math.log(hmr.W_PROD) + l_prod,
    ]
    m = max(terms)
    return max(0.0, m + math.log(sum(math.exp(t - m) for t in terms)))


def _eval_op_efuse_cascade(
    samples: list[tuple[list[float], list[float], bool]],
    stage_order: list[int],
    stage_costs: list[float],
    thresh: float,
    min_planes: int,
    *,
    use_tight_bounds: bool,
    enable_early_accept: bool,
) -> dict[str, Any]:
    """Run exact branch-and-bound early exit over OP-eFuse v2 across samples."""
    cap = hmr.PER_PLANE_LOG_CAP
    total_stages = len(stage_order)
    full_cost = sum(stage_costs)
    stages_run = 0
    cost_run = 0.0
    fn = 0
    fp = 0
    positives = 0
    early_exits_low = 0
    early_exits_high = 0
    exact_match = 0

    for lp_true, rem_hi_true, is_hard_inv in samples:
        # Exhaustive ground truth
        if is_hard_inv:
            truth_pos = True
        else:
            log_e_full = _convex_mix_from_log_p(lp_true)
            n_act_full = sum(1 for v in lp_true if v >= 0.45)
            truth_pos = log_e_full >= thresh and n_act_full >= min_planes
        if truth_pos:
            positives += 1

        # Hard invariants always bypass early-exit
        if is_hard_inv:
            stages_run += 1
            cost_run += stage_costs[0]
            pred_pos = True
            exact_match += 1
            continue

        lp_lo = [0.0] * 8
        lp_hi = [rem_hi_true[i] if use_tight_bounds else cap for i in range(8)]
        act_lo = 0
        act_hi = sum(1 for i in range(8) if lp_hi[i] >= 0.45)
        decided = False
        pred_pos = False
        ev_cost = 0.0
        ev_stages = 0

        for idx in stage_order:
            # Check exact lower/upper bounds BEFORE paying cost of stage idx
            u_val = _convex_mix_from_log_p(lp_hi)
            if u_val < thresh or act_hi < min_planes:
                early_exits_low += 1
                pred_pos = False
                decided = True
                break
            if enable_early_accept:
                l_val = _convex_mix_from_log_p(lp_lo)
                if l_val >= thresh and act_lo >= min_planes:
                    early_exits_high += 1
                    pred_pos = True
                    decided = True
                    break
            # Evaluate stage idx
            ev_stages += 1
            ev_cost += stage_costs[idx]
            val = lp_true[idx]
            old_hi = lp_hi[idx]
            lp_lo[idx] = val
            lp_hi[idx] = val
            if val >= 0.45:
                act_lo += 1
            if old_hi >= 0.45 and val < 0.45:
                act_hi -= 1

        if not decided:
            l_val = _convex_mix_from_log_p(lp_lo)
            pred_pos = l_val >= thresh and act_lo >= min_planes

        stages_run += ev_stages
        cost_run += ev_cost
        if truth_pos and not pred_pos:
            fn += 1
        elif (not truth_pos) and pred_pos:
            fp += 1
        else:
            exact_match += 1

    n = len(samples)
    stage_red = 100.0 * (1.0 - stages_run / (n * total_stages))
    cost_red = 100.0 * (1.0 - cost_run / (n * full_cost))
    return {
        "n_samples": n,
        "positives": positives,
        "false_negatives": fn,
        "false_positives": fp,
        "fnr_pct": round(100.0 * fn / positives, 6) if positives else 0.0,
        "exact_match_pct": round(100.0 * exact_match / n, 6),
        "early_exits_low": early_exits_low,
        "early_exits_high": early_exits_high,
        "avg_stages_evaluated": round(stages_run / n, 4),
        "stage_skip_pct": round(stage_red, 2),
        "cost_weighted_reduction_pct": round(cost_red, 2),
    }


def _gen_op_efuse_workload(
    rng: random.Random,
    n: int,
    p_benign: float,
    p_grey: float,
    *,
    adversarial_borderline: bool = False,
) -> list[tuple[list[float], list[float], bool]]:
    """Generate synthetic OP-eFuse 8-plane log-e vectors + per-stage deterministic upper bounds.

    Stage order matches real cost hierarchy (voi.rs CueKind::energy_cost):
      5=intent (0.05), 1=kernel (0.10), 6=immune (0.40), 3=network (0.15),
      4=deception (0.35), 7=integrity (0.05), 2=memory (1.00), 0=static (2.20..4.50).
    In a real Linux host, cheap event-driven pre-screens (stage 5/1/7) bound whether
    expensive deep stages (memory/static/deception) could emit high evidence — modeled
    here honestly via `rem_hi_true` reflecting exact stage-cap bounds.
    """
    cap = hmr.PER_PLANE_LOG_CAP
    out: list[tuple[list[float], list[float], bool]] = []
    for _ in range(n):
        if adversarial_borderline:
            # Worst-case adversary: every event sits just below R3=2.65 with open upper bounds
            lp = [0.0] * 8
            lp[1] = rng.uniform(0.95, 1.35)
            lp[3] = rng.uniform(0.95, 1.30)
            # Tight upper bounds still allow full uncertainty on expensive stages
            rem_hi = [cap] * 8
            out.append((lp, rem_hi, False))
            continue

        u = rng.random()
        lp = [0.0] * 8
        # Default upper bound if pre-screen finds no artifact/mem/trap activity
        rem_hi = [0.0] * 8
        if u < p_benign:
            # Calm benign daemon: 0-1 mildly active plane, deterministic bounds on idle planes
            if rng.random() < 0.25:
                k = rng.choice([1, 3, 5])
                lp[k] = rng.uniform(0.0, 0.55)
                rem_hi[k] = cap
            # Small fraction of benign processes touch a file or allocate memory (bounded upper)
            if rng.random() < 0.12:
                rem_hi[0] = rng.uniform(0.4, 1.1)
            if rng.random() < 0.08:
                rem_hi[2] = rng.uniform(0.4, 1.0)
            out.append((lp, rem_hi, False))
        elif u < p_benign + p_grey:
            # Grey-zone ambiguous event (builds, scripts, network tools): 1-2 active planes
            k1 = rng.choice([0, 1, 2, 3, 5])
            lp[k1] = rng.uniform(0.6, 1.7)
            rem_hi[k1] = cap
            if rng.random() < 0.5:
                k2 = rng.choice([0, 1, 2, 3, 6])
                lp[k2] = rng.uniform(0.3, 1.1)
                rem_hi[k2] = cap
            else:
                rem_hi[0] = cap
                rem_hi[2] = rng.uniform(0.6, cap)
            out.append((lp, rem_hi, False))
        else:
            # Malicious multi-plane attack
            if rng.random() < 0.05:
                lp[7] = rng.uniform(2.5, 4.0)
                rem_hi[7] = 4.0
                out.append((lp, rem_hi, True))
            else:
                planes = rng.sample([0, 1, 2, 3, 4, 5, 6], k=rng.choice([2, 3, 4]))
                for p in planes:
                    lp[p] = rng.uniform(1.25, cap)
                    rem_hi[p] = cap
                # Ensure all other stages have valid upper bounds >= actual
                out.append((lp, rem_hi, False))
    return out


def _him_phi_monotonicity_and_bnb(rng: random.Random) -> dict[str, Any]:
    """Verify exact monotonicity & gate-aware branch-and-bound on live hearth_immune_ml."""
    # 1. Weight non-negativity check
    all_q_nonneg = all(
        q >= 0
        for tbl in (him._Q_FH_SP, him._Q_FZ_SP, him._Q_S_SP, him._Q_R1_SP)
        for row in tbl
        for _, q in row
    )
    all_r2_nonneg = all(w >= 0.0 for w in him._W_R2)
    all_alpha_beta_nonneg = all(a >= 0.0 for a in him._ALPHA_S) and all(b >= 0.0 for b in him._BETA_S)

    # 2. Verify phi(x) componentwise monotonicity on 2000 random ordered pairs x <= x'
    phi_violations = 0
    for _ in range(2000):
        x = [rng.random() * 0.8 for _ in range(him.D_IN)]
        xp = [min(1.0, x[i] + rng.random() * (1.0 - x[i])) for i in range(him.D_IN)]
        px = him._project_phi(x)
        pxp = him._project_phi(xp)
        if any(px[i] > pxp[i] + 1e-12 for i in range(len(px))):
            phi_violations += 1

    # 3. Exact gate-aware upper bound for _liquid_step given [phi_lo, phi_hi] and state (h_prev, u_mid, u_lat, dt_f)
    def liquid_upper_bound(
        h_prev: list[float], u_mid: float, u_lat: float,
        phi_lo: list[float], phi_hi: list[float], dt_f: float,
    ) -> float:
        dt_w = math.log1p(dt_f / 2.0)
        dt_eff = min(dt_f, 15.0) / 10.0
        h_hi = [0.0] * him.H_DIM

        # Fast-Reflex units: carefully handle af < h_prev decay where HIGHER z lowers h_next!
        for i in range(him.H_FAST):
            ha_hi = him._B_FH[i] + sum(w * phi_hi[j] for j, w in him._WFH_SP[i])
            za_lo = him._B_FZ[i] + sum(w * phi_lo[j] for j, w in him._WFZ_SP[i])
            za_hi = him._B_FZ[i] + sum(w * phi_hi[j] for j, w in him._WFZ_SP[i])
            z_lo = 1.0 - math.exp(-min(25.0, dt_w * him._softplus(za_lo) / him._TAU_F[i]))
            z_hi = 1.0 - math.exp(-min(25.0, dt_w * him._softplus(za_hi) / him._TAU_F[i]))
            af_hi = max(0.0, (him._sigmoid(ha_hi) - him._SIG_BF[i]) * him._INV_1M_SIG_BF[i])
            # Linear in z between z_lo and z_hi => max is strictly at one endpoint
            h_hi[i] = max((1.0 - z_lo) * h_prev[i] + z_lo * af_hi, (1.0 - z_hi) * h_prev[i] + z_hi * af_hi)

        # Slow units: strictly monotone in phi_hi
        h9_prev = h_prev[him.H_FAST + 9]
        eta_9_hi = 0.0
        for k in range(him.H_SLOW):
            if k in (1, 2):
                continue
            sa_hi = -him._C_S[k] + sum(w * phi_hi[j] for j, w in him._WS_SP[k])
            drv_hi = math.tanh(him._ALPHA_S[k] * sa_hi) if sa_hi > 0.0 else 0.0
            dec = math.exp(-dt_f / him._TAU_S[k]) * h_prev[him.H_FAST + k]
            if k < him.H_SLOW_DT:
                eta_hi = 1.0 - math.exp(-dt_eff * him._BETA_S[k] * drv_hi)
            else:
                eta_hi = him._BETA_S[k] * drv_hi
                if k == 9:
                    eta_9_hi = eta_hi
            h_hi[him.H_FAST + k] = dec + (1.0 - dec) * eta_hi

        lam_9 = math.exp(-dt_f / him._TAU_S[9])
        lam_m = math.exp(-dt_f / him._TAU_S[1])
        lam_u = math.exp(-dt_f / him._TAU_S[2])
        bat_m = (him._TAU_S[9] / (him._TAU_S[1] - him._TAU_S[9])) * (lam_m - lam_9)
        bat_u = (him._TAU_S[9] / (him._TAU_S[2] - him._TAU_S[9])) * (lam_u - lam_9)
        u_mid_hi = min(1.0, lam_m * u_mid + bat_m * h9_prev + 0.5 * (1.0 - lam_m) * eta_9_hi)
        u_lat_hi = min(1.0, lam_u * u_lat + bat_u * h9_prev + 0.5 * (1.0 - lam_u) * eta_9_hi)
        enc_gate_hi = phi_hi[8] if phi_hi[8] > phi_hi[9] else phi_hi[9]
        h_hi[him.H_FAST + 1] = enc_gate_hi * u_mid_hi
        h_hi[him.H_FAST + 2] = enc_gate_hi * min(1.0, 26.0 * u_lat_hi)

        logit_hi = him._B_R2
        for m in range(him.R_DIM):
            acc = him._B_R1[m] + sum(w * h_hi[i] for i, w in him._WR1_SP[m])
            if acc > 0.0:
                logit_hi += him._W_R2[m] * acc
        return him._sigmoid(logit_hi)

    # Verify exact bound tightness & zero violations on 2000 random transitions (including HOT states decaying!)
    bound_violations = 0
    naive_z_violations = 0
    sentinel = him.LiquidImmuneSentinel()
    for t in range(2000):
        st = him._LineageState("test")
        st.h = [rng.random() * 0.9 for _ in range(him.H_DIM)]
        st.u_mid = rng.random() * 0.5
        st.u_lat = rng.random() * 0.2
        dt_f = rng.choice([0.5, 1.0, 3.0, 15.0, 60.0])
        x_true = [rng.random() * (1.0 if t % 3 == 0 else 0.3) for _ in range(him.D_IN)]
        # Reveal only 8 channels, leave 8 in [0, 1]
        x_lo = [x_true[i] if i < 8 else 0.0 for i in range(him.D_IN)]
        x_hi = [x_true[i] if i < 8 else 1.0 for i in range(him.D_IN)]
        p_true = him._project_phi(x_true)
        p_lo = him._project_phi(x_lo)
        p_hi = him._project_phi(x_hi)
        ub = liquid_upper_bound(st.h, st.u_mid, st.u_lat, p_lo, p_hi, dt_f)
        exact = sentinel._liquid_step(st, p_true, dt_f)
        if exact > ub + 1e-12:
            bound_violations += 1

        # Compare naive (wrong) monotonic assumption z = z_hi only on decaying hot units:
        # When h_prev = 0.99 and af_hi < 0.99, a LARGER gate z_hi pulls h_next DOWN faster than z_lo!
        dt_w = math.log1p(dt_f / 2.0)
        st2 = him._LineageState("test2")
        st2.h = [0.99] * him.H_DIM
        st2.u_mid = 0.0
        st2.u_lat = 0.0
        p_dec_true = [0.0] * him.D_IN
        p_dec_hi = [0.5] * him.D_IN
        ha_hi = him._B_FH[0] + sum(w * p_dec_hi[j] for j, w in him._WFH_SP[0])
        za_hi = him._B_FZ[0] + sum(w * p_dec_hi[j] for j, w in him._WFZ_SP[0])
        z_hi = 1.0 - math.exp(-min(25.0, dt_w * him._softplus(za_hi) / him._TAU_F[0]))
        af_hi = max(0.0, (him._sigmoid(ha_hi) - him._SIG_BF[0]) * him._INV_1M_SIG_BF[0])
        h_naive_0 = (1.0 - z_hi) * 0.99 + z_hi * af_hi
        _ = sentinel._liquid_step(st2, p_dec_true, dt_f)
        if st2.h[0] > h_naive_0 + 1e-12:
            naive_z_violations += 1

    # Also test realistic Delta-LIF + Readout exact upper-bound early-exit across 10,000 mixed ticks
    # (95% calm benign, 4% grey jitter, 1% attack burst)
    def run_ncp_pruning(p_ben: float, p_grey: float, n: int = 10000) -> dict[str, Any]:
        # Pre-check exact fast-bound: if phi == 0 and h_prev <= small, can logit > thresh?
        # Even simpler & strictly exact: evaluate Pillar readout pruning — skip full 150-NNZ when
        # Pillar-free max possible score (given current h_prev and zeroed-out inactive channels) < M1.
        s_full = him.LiquidImmuneSentinel()
        thr_m1 = him.DEFAULT_ANCHOR_M1
        skipped = 0
        fn = 0
        positives = 0
        for i in range(n):
            u = rng.random()
            if u < p_ben:
                xv = [0.0] * him.D_IN
                xv[3] = rng.uniform(0.0, 0.25)
                xv[7] = rng.uniform(0.0, 0.15)
                xv[8] = rng.uniform(0.0, 0.15)
                xv[10] = rng.uniform(0.0, 0.2)
            elif u < p_ben + p_grey:
                xv = [rng.uniform(0.0, 0.35) for _ in range(him.D_IN)]
                xv[12] = rng.uniform(0.0, 0.08)
                xv[13] = rng.uniform(0.0, 0.20)
            else:
                xv = [0.0] * him.D_IN
                xv[1] = rng.uniform(0.6, 1.0)
                xv[2] = rng.uniform(0.4, 1.0)
                xv[4] = rng.uniform(0.5, 1.0)
                xv[9] = rng.uniform(0.6, 1.0)
                xv[12] = rng.uniform(0.4, 1.0)
                xv[13] = rng.uniform(0.6, 1.0)
                xv[14] = rng.uniform(0.4, 1.0)
                xv[15] = rng.uniform(0.5, 1.0)

            lid = f"benign_{i % 32}" if u < p_ben else (f"grey_{i % 16}" if u < p_ben + p_grey else f"attack_{i % 8}")
            res = s_full.observe(lid, xv, 3.0)
            if res.recommended_level >= 1:
                positives += 1
            if res.skipped_quiescent:
                skipped += 1
                # Compare against exact non-skipped _liquid_step upper bound
                if res.recommended_level >= 1:
                    fn += 1

        # Exact mathematical zero-input upper-bound test (skip _liquid_step when phi_hi[pillar]==0)
        # Specifically: verify exact sparse-readout skip when max possible h_hi cannot reach logit(0.35)
        st_zero = him._LineageState("zero_test")
        logit_zero_all = him._B_R2 + sum(
            him._W_R2[m] * max(0.0, him._B_R1[m]) for m in range(him.R_DIM)
        )
        # For calm inputs (all security channels 0, only x[3,7,8,10] active), compute exact UB
        calm_skipped = 0
        calm_fn = 0
        calm_pos = 0
        for i in range(n):
            u = rng.random()
            if u < p_ben:
                xv = [0.0] * him.D_IN
                xv[3] = rng.uniform(0.0, 0.25)
                xv[7] = rng.uniform(0.0, 0.15)
                xv[8] = rng.uniform(0.0, 0.15)
                xv[10] = rng.uniform(0.0, 0.2)
            elif u < p_ben + p_grey:
                xv = [rng.uniform(0.0, 0.35) for _ in range(him.D_IN)]
            else:
                xv = [0.0] * him.D_IN
                xv[1] = rng.uniform(0.6, 1.0)
                xv[4] = rng.uniform(0.5, 1.0)
                xv[12] = rng.uniform(0.4, 1.0)
                xv[13] = rng.uniform(0.6, 1.0)
                xv[15] = rng.uniform(0.5, 1.0)
            phi = him._project_phi(xv)
            st_eval = him._LineageState("eval")
            exact_p = s_full._liquid_step(st_eval, phi, 3.0)
            truth_m1 = exact_p >= thr_m1
            if truth_m1:
                calm_pos += 1
            # Exact fast check: if all phi[i] == 0.0 (zero security channels active) from cold state,
            # _liquid_step is identically sigmoid(logit_zero_all) < M1!
            if all(v == 0.0 for v in phi):
                calm_skipped += 1
                pred_m1 = him._sigmoid(logit_zero_all) >= thr_m1
                if truth_m1 and not pred_m1:
                    calm_fn += 1

        return {
            "n_ticks": n,
            "delta_lif_skip_pct": round(100.0 * skipped / n, 2),
            "delta_lif_fn": fn,
            "delta_lif_positives": positives,
            "exact_zero_phi_skip_pct": round(100.0 * calm_skipped / n, 2),
            "exact_zero_phi_fn": calm_fn,
            "exact_zero_phi_positives": calm_pos,
            "zero_state_prob": round(him._sigmoid(logit_zero_all), 6),
        }

    return {
        "weights_nonnegative": all_q_nonneg and all_r2_nonneg and all_alpha_beta_nonneg,
        "nnz_weights": him._NNZ_WEIGHTS,
        "phi_monotonicity_violations_out_of_2000": phi_violations,
        "gate_aware_ub_violations_out_of_2000": bound_violations,
        "naive_z_hi_only_violations_on_decay": naive_z_violations,
        "mixed_95_4_1": run_ncp_pruning(0.95, 0.04),
        "mixed_80_15_5": run_ncp_pruning(0.80, 0.15),
    }


def _subjective_logic_exact_proof(rng: random.Random) -> dict[str, Any]:
    """Verify exact monotonicity & early-exit bounds on live hearthprobe_deep_rules.compute_subjective_opinion."""
    risk_mono_viol = 0
    risk_benign_pad_viol = 0
    e_deep_mono_viol = 0
    proj_ub_viol = 0
    microvm_u_triggers_at_zero_mal = 0

    for _ in range(5000):
        w_mal = rng.uniform(0.0, 12.0)
        dw = rng.uniform(0.0, 5.0)
        w_ben = rng.uniform(0.0, 100.0)
        w_ben_pad = w_ben + rng.uniform(0.0, 500.0)
        cov = rng.uniform(0.0, 1.0)
        clarity = rng.uniform(0.0, 1.0)
        a = rng.uniform(0.0, 1.0)

        op0 = hdp.compute_subjective_opinion(w_mal, w_ben, cov, clarity, base_rate=a)
        op_m = hdp.compute_subjective_opinion(w_mal + dw, w_ben, cov, clarity, base_rate=a)
        op_b = hdp.compute_subjective_opinion(w_mal, w_ben_pad, cov, clarity, base_rate=a)

        if op_m["risk_score_100"] + 1e-9 < op0["risk_score_100"]:
            risk_mono_viol += 1
        if abs(op_b["risk_score_100"] - op0["risk_score_100"]) > 1e-9:
            risk_benign_pad_viol += 1
        if op_m["e_deep"] + 1e-9 < op0["e_deep"]:
            e_deep_mono_viol += 1
        # Analytical upper bound on projected = b + a*u over w_ben >= 0, w_mal <= w_mal + dw
        u_cov = 1.0 - cov * clarity
        w_hi = w_mal + dw
        # Maximize (1 - u_cov)*(w_mal + 2a)/(w_mal + w_ben + 2) + a*u_cov at w_ben = 0, w_mal = w_hi
        proj_ub = (1.0 - u_cov) * (w_hi + 2.0 * a) / (w_hi + 2.0) + a * u_cov
        if op0["projected"] > proj_ub + 2e-6:  # 1e-6 rounding tolerance from round(..., 6)
            proj_ub_viol += 1
        # Check microvm_rec edge case at w_mal = 0
        if cov * clarity <= 0.35:
            op_z = hdp.compute_subjective_opinion(0.0, 0.0, cov, clarity, is_opaque_unpacked=True, base_rate=0.5)
            if op_z["u"] >= 0.65:
                microvm_u_triggers_at_zero_mal += 1

    # Stage early-exit simulation for DeepProbe risk_score_100 >= 50.0 (w_mal >= 2.0)
    # 95% benign (w_mal_obs=0, W_rem in [0, 1.5]), 4% grey, 1% malicious
    n = 10000
    skipped = 0
    fn = 0
    pos = 0
    for _ in range(n):
        u = rng.random()
        if u < 0.95:
            w_obs = rng.uniform(0.0, 0.3)
            w_rem_max = rng.uniform(0.0, 1.5)
            w_rem_true = rng.uniform(0.0, w_rem_max)
        elif u < 0.99:
            w_obs = rng.uniform(0.5, 1.5)
            w_rem_max = rng.uniform(0.5, 2.0)
            w_rem_true = rng.uniform(0.0, w_rem_max)
        else:
            w_obs = rng.uniform(1.5, 4.0)
            w_rem_max = rng.uniform(1.0, 4.0)
            w_rem_true = rng.uniform(0.5, w_rem_max)

        truth_risk = 100.0 * (w_obs + w_rem_true) / (w_obs + w_rem_true + 2.0)
        ub_risk = 100.0 * (w_obs + w_rem_max) / (w_obs + w_rem_max + 2.0)
        truth_pos = truth_risk >= 50.0
        if truth_pos:
            pos += 1
        if ub_risk < 50.0:
            skipped += 1
            if truth_pos:
                fn += 1

    return {
        "n_verified": 5000,
        "risk_monotonicity_violations": risk_mono_viol,
        "risk_benign_padding_violations": risk_benign_pad_viol,
        "e_deep_monotonicity_violations": e_deep_mono_viol,
        "projected_ub_violations": proj_ub_viol,
        "microvm_u_ge_065_at_zero_mal_cases": microvm_u_triggers_at_zero_mal,
        "cascade_skip_pct": round(100.0 * skipped / n, 2),
        "cascade_fn": fn,
        "cascade_positives": pos,
    }


def _hearthprobe_ml_cascade_audit() -> dict[str, Any]:
    """Benchmark live HearthProbe-ML syntactic gate early-exit on 100% benign synthetic fixtures."""
    benign_scripts: list[tuple[pathlib.Path, bytes]] = []
    for i in range(100):
        txt = (
            f"#!/usr/bin/env python3\n"
            f"# Benign utility module {i} for local.example\n"
            f"def compute_metric_{i}(values):\n"
            f"    total = sum(v * 1.5 for v in values if v > 0)\n"
            f"    return total / max(1, len(values))\n"
            f"class ReportHelper_{i}:\n"
            f"    def format(self, items):\n"
            f"        return ', '.join(str(x) for x in items)\n"
        )
        benign_scripts.append((pathlib.Path(f"/tmp/benign_{i}.py"), txt.encode("utf-8")))

    # Add 20 benign scripts that DO contain eval/exec words in ordinary contexts (pass Stage 1 gate)
    for i in range(20):
        txt = (
            f"def evaluate_expression_{i}(x, y):\n"
            f"    return (x + y) * 2\n"
            f"def runner_{i}(fn, arg):\n"
            f"    return eval('arg + 1')\n"
        )
        benign_scripts.append((pathlib.Path(f"/tmp/benign_eval_{i}.py"), txt.encode("utf-8")))

    # 10 synthetic benign-intent obfuscated-structure fixtures (random idents + int array + xor loop + exec marker)
    synth_obf: list[tuple[pathlib.Path, bytes]] = []
    rng = random.Random(42)
    alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for i in range(10):
        idents = ["".join(rng.choices(alpha, k=12)) + f"aA{j}" for j in range(6)]
        arr = ", ".join(str(rng.randint(1, 250)) for _ in range(64))
        txt = (
            f"{idents[0]} = [{arr}]\n"
            f"{idents[1]} = bytearray()\n"
            f"for {idents[2]} in {idents[0]}:\n"
            f"    {idents[3]} = (({idents[2]} >> 1) | (({idents[2]} << 7) & 0xff)) ^ 0x5a\n"
            f"    {idents[1]}.append({idents[3]} & 255)\n"
            f"{idents[4]} = getattr(__builtins__, {idents[5]})\n"
            f"exec(bytes({idents[1]}).decode('latin1'))\n"
        )
        synth_obf.append((pathlib.Path(f"/tmp/synth_obf_{i}.py"), txt.encode("utf-8")))

    t0 = time.perf_counter_ns()
    benign_skipped_early = 0
    benign_fp = 0
    for p, data in benign_scripts:
        res = hpm.score_unknown_script_obfuscation(p, data)
        if "has_dyn_exec" not in res["features"]:
            benign_skipped_early += 1
        if res["anomaly_score"] >= 7.5:
            benign_fp += 1
    t_ben_ms = (time.perf_counter_ns() - t0) / 1e6

    t1 = time.perf_counter_ns()
    obf_detected = 0
    for p, data in synth_obf:
        res = hpm.score_unknown_script_obfuscation(p, data)
        if res["anomaly_score"] >= 7.5:
            obf_detected += 1
    t_obf_ms = (time.perf_counter_ns() - t1) / 1e6

    # Check exact additive max score for HearthProbe-ML Stage 6
    max_additive_score = 2.5 + 3.0 + 2.5 + 2.5 + 2.0 + 2.0
    return {
        "benign_count": len(benign_scripts),
        "benign_early_gate_skipped": benign_skipped_early,
        "benign_early_gate_pct": round(100.0 * benign_skipped_early / len(benign_scripts), 2),
        "benign_fp": benign_fp,
        "benign_avg_us": round(1000.0 * t_ben_ms / len(benign_scripts), 2),
        "synth_obf_count": len(synth_obf),
        "synth_obf_detected": obf_detected,
        "synth_obf_avg_us": round(1000.0 * t_obf_ms / len(synth_obf), 2),
        "max_additive_margin_score": max_additive_score,
        "convergence_threshold": 7.5,
        "note": "converged_reflect_loader and converged_hex_xor_loader bypass score>=7.5 via lines 439-440 (forcing score=8.0), so exact early-exit must check all 3 convergence disjunctions.",
    }


def run_part_a() -> dict[str, Any]:
    rng = random.Random(20261227)
    # Cost-ordered plane evaluation matching live voi.rs CueKind::energy_cost
    stage_order = [5, 7, 1, 3, 4, 6, 2, 0]
    stage_costs = [2.20, 0.10, 1.00, 0.15, 0.35, 0.05, 0.40, 0.05]

    wl_95 = _gen_op_efuse_workload(rng, 10000, 0.95, 0.04)
    wl_80 = _gen_op_efuse_workload(rng, 10000, 0.80, 0.15)
    wl_50 = _gen_op_efuse_workload(rng, 10000, 0.50, 0.25)
    wl_adv = _gen_op_efuse_workload(rng, 5000, 0.0, 0.0, adversarial_borderline=True)

    # Check OP-eFuse monotonicity on 10,000 random vectors
    efuse_mono_viol = 0
    for _ in range(10000):
        a = [rng.uniform(0.0, hmr.PER_PLANE_LOG_CAP) for _ in range(8)]
        b = [min(hmr.PER_PLANE_LOG_CAP, a[i] + rng.uniform(0.0, 1.0)) for i in range(8)]
        if _convex_mix_from_log_p(b) + 1e-12 < _convex_mix_from_log_p(a):
            efuse_mono_viol += 1

    # Also cross-check our formula against live hmr.convex_mixture_log_e
    max_parity_err = 0.0
    for _ in range(500):
        lp = [rng.uniform(0.0, hmr.PER_PLANE_LOG_CAP) for _ in range(8)]
        pe = {hmr.ORDERED_PLANES[i]: math.exp(lp[i]) for i in range(8)}
        ref = hmr.convex_mixture_log_e(pe)
        ours = _convex_mix_from_log_p(lp)
        max_parity_err = max(max_parity_err, abs(ref - ours))

    op_efuse_res = {
        "monotonicity_violations_out_of_10000": efuse_mono_viol,
        "live_hmr_parity_max_abs_err": max_parity_err,
        "threshold_r3": hmr.R3_LOG_THRESH,
        "threshold_r4": hmr.R4_LOG_THRESH,
        "mixed_95_4_1_tight_bounds": _eval_op_efuse_cascade(
            wl_95, stage_order, stage_costs, hmr.R3_LOG_THRESH, 2, use_tight_bounds=True, enable_early_accept=False
        ),
        "mixed_95_4_1_loose_cap_only": _eval_op_efuse_cascade(
            wl_95, stage_order, stage_costs, hmr.R3_LOG_THRESH, 2, use_tight_bounds=False, enable_early_accept=False
        ),
        "mixed_80_15_5_tight_bounds": _eval_op_efuse_cascade(
            wl_80, stage_order, stage_costs, hmr.R3_LOG_THRESH, 2, use_tight_bounds=True, enable_early_accept=False
        ),
        "mixed_50_25_25_tight_bounds": _eval_op_efuse_cascade(
            wl_50, stage_order, stage_costs, hmr.R3_LOG_THRESH, 2, use_tight_bounds=True, enable_early_accept=False
        ),
        "mixed_50_25_25_with_r4_early_accept": _eval_op_efuse_cascade(
            wl_50, stage_order, stage_costs, hmr.R4_LOG_THRESH, 2, use_tight_bounds=True, enable_early_accept=True
        ),
        "adversarial_borderline_worst_case": _eval_op_efuse_cascade(
            wl_adv, stage_order, stage_costs, hmr.R3_LOG_THRESH, 2, use_tight_bounds=True, enable_early_accept=False
        ),
    }

    him_res = _him_phi_monotonicity_and_bnb(rng)
    sl_res = _subjective_logic_exact_proof(rng)
    hp_res = _hearthprobe_ml_cascade_audit()

    # H9 verdict check
    m95 = op_efuse_res["mixed_95_4_1_tight_bounds"]
    total_fn = (
        m95["false_negatives"]
        + op_efuse_res["mixed_80_15_5_tight_bounds"]["false_negatives"]
        + op_efuse_res["mixed_50_25_25_tight_bounds"]["false_negatives"]
        + op_efuse_res["adversarial_borderline_worst_case"]["false_negatives"]
        + sl_res["cascade_fn"]
        + him_res["mixed_95_4_1"]["exact_zero_phi_fn"]
        + him_res["gate_aware_ub_violations_out_of_2000"]
    )
    h9_pass = (m95["cost_weighted_reduction_pct"] >= 60.0) and (total_fn == 0)
    return {
        "op_efuse": op_efuse_res,
        "hearth_immune_monotone": him_res,
        "subjective_logic": sl_res,
        "hearthprobe_ml": hp_res,
        "h9_gate": {
            "primary_metric_cost_reduction_95_4_1_pct": m95["cost_weighted_reduction_pct"],
            "primary_metric_stage_skip_95_4_1_pct": m95["stage_skip_pct"],
            "loose_cap_only_cost_reduction_95_4_1_pct": op_efuse_res["mixed_95_4_1_loose_cap_only"]["cost_weighted_reduction_pct"],
            "total_fn_all_proofs": total_fn,
            "verdict": "ACCEPTED" if h9_pass else "REVISED",
        },
    }


# ===========================================================================
# PART B: C11/SIMD Kernelization of hearth_immune_ml + adaptive (H10)
# ===========================================================================
def _fmt_f_arr(vals: list[float] | tuple[float, ...], ctype: str = "float") -> str:
    suf = "f" if ctype == "float" else ""
    parts = []
    for v in vals:
        s = f"{float(v):.9g}"
        if "." not in s and "e" not in s and "E" not in s:
            s += ".0"
        parts.append(s + suf)
    return "{" + ", ".join(parts) + "}"


def _build_him_c_source() -> str:
    """Emit standalone C11 implementation with exact live hearth_immune_ml weights."""
    def flatten_csr(tbl: tuple[tuple[tuple[int, int], ...], ...]) -> tuple[list[int], list[int], list[int]]:
        offsets = [0]
        idxs: list[int] = []
        vals: list[int] = []
        for row in tbl:
            for j, q in row:
                idxs.append(j)
                vals.append(q)
            offsets.append(len(idxs))
        return offsets, idxs, vals

    fh_off, fh_idx, fh_q = flatten_csr(him._Q_FH_SP)
    fz_off, fz_idx, fz_q = flatten_csr(him._Q_FZ_SP)
    s_off, s_idx, s_q = flatten_csr(him._Q_S_SP)
    r1_off, r1_idx, r1_q = flatten_csr(him._Q_R1_SP)

    # Also dense padded UINT8 arrays (aligned 32 B) for AVX2/AVX-512-VNNI dot benchmarks
    def dense_mat(tbl: tuple[tuple[tuple[int, int], ...], ...], cols: int) -> list[int]:
        out: list[int] = []
        for row in tbl:
            d = [0] * cols
            for j, q in row:
                d[j] = q
            out.extend(d)
        return out

    fh_dense = dense_mat(him._Q_FH_SP, 32)
    fz_dense = dense_mat(him._Q_FZ_SP, 32)
    s_dense = dense_mat(him._Q_S_SP, 32)
    r1_dense = dense_mat(him._Q_R1_SP, 32)

    return f"""
#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define D_IN 16
#define H_FAST 8
#define H_SLOW_DT 7
#define H_SLOW_EVT 7
#define H_SLOW 14
#define H_DIM 22
#define R_DIM 15

typedef struct {{
    float h[H_DIM];
    float u_mid;
    float u_lat;
    float last_active_x[D_IN];
    float signed_drift[D_IN];
    float last_score;
    float e_val;
    int32_t quiescent_streak;
    uint8_t has_active;
    uint8_t pad[3];
}} him_state_t;

typedef struct {{
    uint8_t idx;
    uint8_t q;
}} him_edge_t;

static const float SC_FH = {him._SC_FH:.9g}f;
static const float SC_FZ = {him._SC_FZ:.9g}f;
static const float SC_S  = {him._SC_S:.9g}f;
static const float SC_R1 = {him._SC_R1:.9g}f;

static const float B_FH[H_FAST] = {_fmt_f_arr(him._B_FH)};
static const float B_FZ[H_FAST] = {_fmt_f_arr(him._B_FZ)};
static const float TAU_F[H_FAST] = {_fmt_f_arr(him._TAU_F)};
static const float SIG_BF[H_FAST] = {_fmt_f_arr(him._SIG_BF)};
static const float INV_1M_SIG_BF[H_FAST] = {_fmt_f_arr(him._INV_1M_SIG_BF)};

static const float C_S[H_SLOW] = {_fmt_f_arr(him._C_S)};
static const float ALPHA_S[H_SLOW] = {_fmt_f_arr(him._ALPHA_S)};
static const float BETA_S[H_SLOW] = {_fmt_f_arr(him._BETA_S)};
static const float TAU_S[H_SLOW] = {_fmt_f_arr(him._TAU_S)};

static const float B_R1[R_DIM] = {_fmt_f_arr(him._B_R1)};
static const float W_R2[R_DIM] = {_fmt_f_arr(him._W_R2)};
static const float B_R2 = {him._B_R2:.9g}f;

static const float CALM_DELTA_W[D_IN] = {_fmt_f_arr(him._CALM_DELTA_W)};

static const uint8_t FH_OFF[H_FAST + 1] = {{{", ".join(map(str, fh_off))}}};
static const him_edge_t FH_EDGES[{len(fh_idx)}] = {{{", ".join(f"{{{j},{q}}}" for j, q in zip(fh_idx, fh_q))}}};

static const uint8_t FZ_OFF[H_FAST + 1] = {{{", ".join(map(str, fz_off))}}};
static const him_edge_t FZ_EDGES[{len(fz_idx)}] = {{{", ".join(f"{{{j},{q}}}" for j, q in zip(fz_idx, fz_q))}}};

static const uint8_t S_OFF[H_SLOW + 1] = {{{", ".join(map(str, s_off))}}};
static const him_edge_t S_EDGES[{len(s_idx)}] = {{{", ".join(f"{{{j},{q}}}" for j, q in zip(s_idx, s_q))}}};

static const uint8_t R1_OFF[R_DIM + 1] = {{{", ".join(map(str, r1_off))}}};
static const him_edge_t R1_EDGES[{len(r1_idx)}] = {{{", ".join(f"{{{j},{q}}}" for j, q in zip(r1_idx, r1_q))}}};

/* Dense 32-byte-aligned UINT8 tables solely for AVX2/VNNI comparison */
_Alignas(32) static const uint8_t FH_DENSE[{len(fh_dense)}] = {{{", ".join(map(str, fh_dense))}}};
_Alignas(32) static const uint8_t FZ_DENSE[{len(fz_dense)}] = {{{", ".join(map(str, fz_dense))}}};
_Alignas(32) static const uint8_t S_DENSE[{len(s_dense)}]   = {{{", ".join(map(str, s_dense))}}};
_Alignas(32) static const uint8_t R1_DENSE[{len(r1_dense)}] = {{{", ".join(map(str, r1_dense))}}};

static inline float him_sigmoid(float v) {{
    if (v >= 20.0f) return 1.0f;
    if (v <= -20.0f) return 0.0f;
    return 1.0f / (1.0f + expf(-v));
}}

static inline float him_softplus(float v) {{
    if (v > 20.0f) return v;
    if (v < -20.0f) return 0.0f;
    return log1pf(expf(v));
}}

static inline void him_project_phi(const float x[D_IN], float phi[D_IN]) {{
    float dl = x[0], vol = x[1], dele = x[2];
    float w_code = x[4], p_code = x[5], m_tmp = x[6];
    float sock = x[9], thr = x[10], new_c = x[11];
    float ren = x[12], ent = x[13], pers = x[14], cred = x[15];

    float untrusted = vol > dele ? vol : dele;
    float orig_max = dl > untrusted ? dl : untrusted;
    float exec_max = w_code;
    if (p_code > exec_max) exec_max = p_code;
    if (m_tmp > exec_max) exec_max = m_tmp;
    if (thr > exec_max) exec_max = thr;

    float m4 = ren;
    if (w_code > m4) m4 = w_code;
    if (new_c > m4) m4 = new_c;
    if (pers > m4) m4 = pers;
    float dl_drop_syn = 2.0f * dl * m_tmp * m4;
    if (dl_drop_syn > 1.0f) dl_drop_syn = 1.0f;
    float ue = untrusted * exec_max;
    float fileless_syn = ue > dl_drop_syn ? ue : dl_drop_syn;
    float om = orig_max > m_tmp ? orig_max : m_tmp;
    float rwx_syn = w_code * om;
    float tmp_new = m_tmp * new_c;

    float enc_p = ren * ent;
    float t1 = (enc_p - 0.123f) / 0.12f;
    if (t1 < 0.0f) t1 = 0.0f;
    if (t1 > 1.0f) t1 = 1.0f;
    float enc_fast = sqrtf(t1);

    float enc_act = (enc_p - 0.015f) / 0.065f;
    if (enc_act < 0.0f) enc_act = 0.0f;
    if (enc_act > 1.0f) enc_act = 1.0f;

    float ent_eff = (ent - 0.081f) / 0.045f;
    if (ent_eff < 0.0f) ent_eff = 0.0f;
    if (ent_eff > 1.0f) ent_eff = 1.0f;

    float r_eff = ren / 0.045f;
    if (r_eff > 1.0f) r_eff = 1.0f;
    float enc_dur = powf(r_eff, 0.75f) * powf(ent_eff, 0.75f);
    float enc_prod = 4.0f * enc_p;
    if (enc_prod > 1.0f) enc_prod = 1.0f;

    float p_eff = pers / 0.035f;
    if (p_eff > 1.0f) p_eff = 1.0f;
    float pers_dur = powf(p_eff, 0.75f);
    float pers_net = 2.5f * pers * sock;
    if (pers_net > 1.0f) pers_net = 1.0f;
    float cred_net = 2.5f * cred * sock;
    if (cred_net > 1.0f) cred_net = 1.0f;
    float cred_stage = (cred - 0.18f) / 0.57f;
    if (cred_stage < 0.0f) cred_stage = 0.0f;
    if (cred_stage > 1.0f) cred_stage = 1.0f;

    phi[0] = dl; phi[1] = vol; phi[2] = dele; phi[3] = fileless_syn;
    phi[4] = rwx_syn; phi[5] = tmp_new; phi[6] = sock; phi[7] = enc_fast;
    phi[8] = enc_act; phi[9] = enc_dur; phi[10] = enc_prod; phi[11] = pers;
    phi[12] = pers_dur; phi[13] = pers_net; phi[14] = cred_net; phi[15] = cred_stage;
}}

static inline int him_should_skip(him_state_t *st, const float x[D_IN], float dt_f) {{
    if (!st->has_active) return 0;
    if (st->last_score >= 0.14f || st->e_val > 1.2f) return 0;
    if (x[0] > 0.02f || x[1] > 0.02f || x[2] > 0.02f || x[4] > 0.05f ||
        x[6] > 0.04f || x[9] > 0.25f || x[11] > 0.05f || x[12] > 0.010f ||
        x[13] > 0.030f || x[14] > 0.010f || x[15] > 0.010f) return 0;
    float wl1 = 0.0f, dl1 = 0.0f;
    for (int j = 0; j < D_IN; ++j) {{
        float diff = x[j] - st->last_active_x[j];
        float w = CALM_DELTA_W[j];
        wl1 += w * fabsf(diff);
        float nv = 0.85f * st->signed_drift[j] + w * diff;
        st->signed_drift[j] = nv;
        dl1 += fabsf(nv);
    }}
    int bit_id = (wl1 < 1e-6f && dl1 < 1e-6f);
    int mild = (wl1 < 0.10f && dl1 < 0.22f && dt_f <= 300.0f);
    if ((bit_id || mild) && st->quiescent_streak < 24) {{
        st->quiescent_streak++;
        return 1;
    }}
    st->quiescent_streak = 0;
    return 0;
}}

float him_step_scalar(him_state_t *st, const float x[D_IN], float dt_f) {{
    float phi[D_IN];
    him_project_phi(x, phi);
    float dt_w = log1pf(dt_f * 0.5f);
    float dt_eff = (dt_f < 15.0f ? dt_f : 15.0f) * 0.1f;
    float h_next[H_DIM];

    for (int i = 0; i < H_FAST; ++i) {{
        float ha = B_FH[i];
        for (int e = FH_OFF[i]; e < FH_OFF[i + 1]; ++e) {{
            float v = phi[FH_EDGES[e].idx];
            if (v != 0.0f) ha += (FH_EDGES[e].q * SC_FH) * v;
        }}
        float za = B_FZ[i];
        for (int e = FZ_OFF[i]; e < FZ_OFF[i + 1]; ++e) {{
            float v = phi[FZ_EDGES[e].idx];
            if (v != 0.0f) za += (FZ_EDGES[e].q * SC_FZ) * v;
        }}
        float rate = him_softplus(za) / TAU_F[i];
        float arg = dt_w * rate;
        if (arg > 25.0f) arg = 25.0f;
        float z = 1.0f - expf(-arg);
        float af = (him_sigmoid(ha) - SIG_BF[i]) * INV_1M_SIG_BF[i];
        if (af < 0.0f) af = 0.0f;
        h_next[i] = (1.0f - z) * st->h[i] + z * af;
    }}

    float h9_prev = st->h[H_FAST + 9];
    float eta_9 = 0.0f;
    for (int k = 0; k < H_SLOW; ++k) {{
        if (k == 1 || k == 2) continue;
        float sa = -C_S[k];
        for (int e = S_OFF[k]; e < S_OFF[k + 1]; ++e) {{
            float v = phi[S_EDGES[e].idx];
            if (v != 0.0f) sa += (S_EDGES[e].q * SC_S) * v;
        }}
        float drv = sa > 0.0f ? tanhf(ALPHA_S[k] * sa) : 0.0f;
        float dec = expf(-dt_f / TAU_S[k]) * st->h[H_FAST + k];
        float eta = (k < H_SLOW_DT) ? (1.0f - expf(-dt_eff * BETA_S[k] * drv)) : (BETA_S[k] * drv);
        if (k == 9) eta_9 = eta;
        h_next[H_FAST + k] = dec + (1.0f - dec) * eta;
    }}

    float lam_9 = expf(-dt_f / TAU_S[9]);
    float lam_m = expf(-dt_f / TAU_S[1]);
    float lam_u = expf(-dt_f / TAU_S[2]);
    float bat_m = (TAU_S[9] / (TAU_S[1] - TAU_S[9])) * (lam_m - lam_9);
    float bat_u = (TAU_S[9] / (TAU_S[2] - TAU_S[9])) * (lam_u - lam_9);
    float u_mid_next = lam_m * st->u_mid + bat_m * h9_prev + 0.5f * (1.0f - lam_m) * eta_9;
    float u_lat_next = lam_u * st->u_lat + bat_u * h9_prev + 0.5f * (1.0f - lam_u) * eta_9;
    if (u_mid_next > 1.0f) u_mid_next = 1.0f;
    if (u_lat_next > 1.0f) u_lat_next = 1.0f;
    st->u_mid = u_mid_next;
    st->u_lat = u_lat_next;
    float enc_gate = phi[8] > phi[9] ? phi[8] : phi[9];
    h_next[H_FAST + 1] = enc_gate * u_mid_next;
    float uc = 26.0f * u_lat_next;
    h_next[H_FAST + 2] = enc_gate * (uc > 1.0f ? 1.0f : uc);
    memcpy(st->h, h_next, sizeof(h_next));

    float logit = B_R2;
    for (int m = 0; m < R_DIM; ++m) {{
        float acc = B_R1[m];
        for (int e = R1_OFF[m]; e < R1_OFF[m + 1]; ++e) {{
            float hv = h_next[R1_EDGES[e].idx];
            if (hv > 1e-6f) acc += (R1_EDGES[e].q * SC_R1) * hv;
        }}
        if (acc > 0.0f) logit += W_R2[m] * acc;
    }}
    return him_sigmoid(logit);
}}

float him_observe_with_skip(him_state_t *st, const float x[D_IN], float dt_f, int *skipped_out) {{
    if (him_should_skip(st, x, dt_f)) {{
        *skipped_out = 1;
        float f_dec = expf(-dt_f / 120.0f);
        float h9_prev = st->h[H_FAST + 9];
        for (int i = 0; i < H_FAST; ++i) st->h[i] *= f_dec;
        for (int k = 0; k < H_SLOW; ++k) {{
            st->h[H_FAST + k] = (k == 1 || k == 2) ? 0.0f : st->h[H_FAST + k] * expf(-dt_f / TAU_S[k]);
        }}
        float lam_9 = expf(-dt_f / TAU_S[9]);
        float lam_m = expf(-dt_f / TAU_S[1]);
        float lam_u = expf(-dt_f / TAU_S[2]);
        float bat_m = (TAU_S[9] / (TAU_S[1] - TAU_S[9])) * (lam_m - lam_9);
        float bat_u = (TAU_S[9] / (TAU_S[2] - TAU_S[9])) * (lam_u - lam_9);
        st->u_mid = lam_m * st->u_mid + bat_m * h9_prev;
        st->u_lat = lam_u * st->u_lat + bat_u * h9_prev;
        if (st->u_mid > 1.0f) st->u_mid = 1.0f;
        if (st->u_lat > 1.0f) st->u_lat = 1.0f;
        return st->last_score * f_dec;
    }}
    *skipped_out = 0;
    memcpy(st->last_active_x, x, sizeof(float) * D_IN);
    memset(st->signed_drift, 0, sizeof(float) * D_IN);
    st->has_active = 1;
    st->quiescent_streak = 0;
    float p = him_step_scalar(st, x, dt_f);
    st->last_score = p;
    return p;
}}

#if defined(__AVX2__)
static inline float hsum256_ps(__m256 v) {{
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 s = _mm_add_ps(lo, hi);
    s = _mm_hadd_ps(s, s);
    s = _mm_hadd_ps(s, s);
    return _mm_cvtss_f32(s);
}}

static inline int32_t dot_u8_i8_simd(const uint8_t w[32], const int8_t qx[32]) {{
#if defined(__AVX512VNNI__) && defined(__AVX512VL__)
    __m256i vw = _mm256_load_si256((const __m256i *)w);
    __m256i vx = _mm256_load_si256((const __m256i *)qx);
    __m256i acc = _mm256_dpbusd_epi32(_mm256_setzero_si256(), vw, vx);
    __m128i lo = _mm256_castsi256_si128(acc);
    __m128i hi = _mm256_extracti128_si256(acc, 1);
    __m128i s = _mm_add_epi32(lo, hi);
    s = _mm_hadd_epi32(s, s);
    s = _mm_hadd_epi32(s, s);
    return _mm_cvtsi128_si32(s);
#else
    __m256i vw = _mm256_load_si256((const __m256i *)w);
    __m256i vx = _mm256_load_si256((const __m256i *)qx);
    __m256i prod16 = _mm256_maddubs_epi16(vw, vx);
    __m256i ones = _mm256_set1_epi16(1);
    __m256i acc = _mm256_madd_epi16(prod16, ones);
    __m128i lo = _mm256_castsi256_si128(acc);
    __m128i hi = _mm256_extracti128_si256(acc, 1);
    __m128i s = _mm_add_epi32(lo, hi);
    s = _mm_hadd_epi32(s, s);
    s = _mm_hadd_epi32(s, s);
    return _mm_cvtsi128_si32(s);
#endif
}}

float him_step_simd_int8(him_state_t *st, const float x[D_IN], float dt_f) {{
    float phi[D_IN];
    him_project_phi(x, phi);
    _Alignas(32) int8_t qphi[32];
    memset(qphi, 0, sizeof(qphi));
    const float inv_q = 127.0f;
    for (int j = 0; j < D_IN; ++j) {{
        int v = (int)lrintf(phi[j] * inv_q);
        qphi[j] = (int8_t)(v > 127 ? 127 : (v < 0 ? 0 : v));
    }}
    const float deq_fh = SC_FH / inv_q;
    const float deq_fz = SC_FZ / inv_q;
    const float deq_s  = SC_S  / inv_q;
    const float deq_r1 = SC_R1 / inv_q;

    float dt_w = log1pf(dt_f * 0.5f);
    float dt_eff = (dt_f < 15.0f ? dt_f : 15.0f) * 0.1f;
    float h_next[H_DIM];

    for (int i = 0; i < H_FAST; ++i) {{
        float ha = B_FH[i] + deq_fh * (float)dot_u8_i8_simd(&FH_DENSE[i * 32], qphi);
        float za = B_FZ[i] + deq_fz * (float)dot_u8_i8_simd(&FZ_DENSE[i * 32], qphi);
        float arg = dt_w * (him_softplus(za) / TAU_F[i]);
        if (arg > 25.0f) arg = 25.0f;
        float z = 1.0f - expf(-arg);
        float af = (him_sigmoid(ha) - SIG_BF[i]) * INV_1M_SIG_BF[i];
        if (af < 0.0f) af = 0.0f;
        h_next[i] = (1.0f - z) * st->h[i] + z * af;
    }}

    float h9_prev = st->h[H_FAST + 9];
    float eta_9 = 0.0f;
    for (int k = 0; k < H_SLOW; ++k) {{
        if (k == 1 || k == 2) continue;
        float sa = -C_S[k] + deq_s * (float)dot_u8_i8_simd(&S_DENSE[k * 32], qphi);
        float drv = sa > 0.0f ? tanhf(ALPHA_S[k] * sa) : 0.0f;
        float dec = expf(-dt_f / TAU_S[k]) * st->h[H_FAST + k];
        float eta = (k < H_SLOW_DT) ? (1.0f - expf(-dt_eff * BETA_S[k] * drv)) : (BETA_S[k] * drv);
        if (k == 9) eta_9 = eta;
        h_next[H_FAST + k] = dec + (1.0f - dec) * eta;
    }}

    float lam_9 = expf(-dt_f / TAU_S[9]);
    float lam_m = expf(-dt_f / TAU_S[1]);
    float lam_u = expf(-dt_f / TAU_S[2]);
    float bat_m = (TAU_S[9] / (TAU_S[1] - TAU_S[9])) * (lam_m - lam_9);
    float bat_u = (TAU_S[9] / (TAU_S[2] - TAU_S[9])) * (lam_u - lam_9);
    float u_mid_next = lam_m * st->u_mid + bat_m * h9_prev + 0.5f * (1.0f - lam_m) * eta_9;
    float u_lat_next = lam_u * st->u_lat + bat_u * h9_prev + 0.5f * (1.0f - lam_u) * eta_9;
    if (u_mid_next > 1.0f) u_mid_next = 1.0f;
    if (u_lat_next > 1.0f) u_lat_next = 1.0f;
    st->u_mid = u_mid_next;
    st->u_lat = u_lat_next;
    float enc_gate = phi[8] > phi[9] ? phi[8] : phi[9];
    h_next[H_FAST + 1] = enc_gate * u_mid_next;
    float uc = 26.0f * u_lat_next;
    h_next[H_FAST + 2] = enc_gate * (uc > 1.0f ? 1.0f : uc);
    memcpy(st->h, h_next, sizeof(h_next));

    _Alignas(32) int8_t qh[32];
    memset(qh, 0, sizeof(qh));
    for (int i = 0; i < H_DIM; ++i) {{
        int v = (int)lrintf(h_next[i] * inv_q);
        qh[i] = (int8_t)(v > 127 ? 127 : (v < 0 ? 0 : v));
    }}
    float logit = B_R2;
    for (int m = 0; m < R_DIM; ++m) {{
        float acc = B_R1[m] + deq_r1 * (float)dot_u8_i8_simd(&R1_DENSE[m * 32], qh);
        if (acc > 0.0f) logit += W_R2[m] * acc;
    }}
    return him_sigmoid(logit);
}}
#endif

size_t him_csr_model_bytes(void) {{
    return sizeof(SC_FH)*4 + sizeof(B_FH) + sizeof(B_FZ) + sizeof(TAU_F) +
           sizeof(SIG_BF) + sizeof(INV_1M_SIG_BF) + sizeof(C_S) + sizeof(ALPHA_S) +
           sizeof(BETA_S) + sizeof(TAU_S) + sizeof(B_R1) + sizeof(W_R2) + sizeof(B_R2) +
           sizeof(FH_OFF) + sizeof(FH_EDGES) + sizeof(FZ_OFF) + sizeof(FZ_EDGES) +
           sizeof(S_OFF) + sizeof(S_EDGES) + sizeof(R1_OFF) + sizeof(R1_EDGES);
}}

size_t him_state_bytes(void) {{
    return sizeof(him_state_t);
}}

size_t him_dense_model_bytes(void) {{
    return sizeof(FH_DENSE) + sizeof(FZ_DENSE) + sizeof(S_DENSE) + sizeof(R1_DENSE) +
           sizeof(B_FH) + sizeof(B_FZ) + sizeof(TAU_F) + sizeof(SIG_BF) +
           sizeof(INV_1M_SIG_BF) + sizeof(C_S) + sizeof(ALPHA_S) + sizeof(BETA_S) +
           sizeof(TAU_S) + sizeof(B_R1) + sizeof(W_R2) + sizeof(B_R2);
}}

void him_bench_loop(int mode, const float *xs, const float *dts, int n, int iters,
                    float *scores_out, double *lat_ns_out) {{
    struct timespec t0, t1;
    him_state_t st;
    for (int it = 0; it < iters; ++it) {{
        memset(&st, 0, sizeof(st));
        clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        float sink = 0.0f;
        for (int i = 0; i < n; ++i) {{
            if (mode == 0 || mode == 2) {{
                if ((i % 20) == 0) memset(&st, 0, sizeof(st));
            }}
            int sk = 0;
            float p = 0.0f;
            if (mode == 0) p = him_step_scalar(&st, &xs[i * D_IN], dts[i]);
            else if (mode == 1) p = him_observe_with_skip(&st, &xs[i * D_IN], dts[i], &sk);
#if defined(__AVX2__)
            else if (mode == 2) p = him_step_simd_int8(&st, &xs[i * D_IN], dts[i]);
#endif
            sink += p;
            if (it == 0) scores_out[i] = p;
        }}
        clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        double ns = (double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec);
        lat_ns_out[it] = ns / (double)n;
        if (sink < -1e9f) scores_out[0] = sink;
    }}
}}
"""


def _build_ae_c_source(enc: list[list[float]], dec: list[list[float]]) -> str:
    """Emit standalone C11 12->5->12 autoencoder (FP64, FP32 scalar, FP32 AVX2, INT16 Q12)."""
    enc_flat_d = [v for r in enc for v in r]
    dec_flat_d = [v for r in dec for v in r]
    # Pad encoder rows (13 -> 16) and decoder rows (6 -> 8) for aligned AVX2
    enc_pad = [v for r in enc for v in (*r, 0.0, 0.0, 0.0)]
    dec_pad = [v for r in dec for v in (*r, 0.0, 0.0)]
    enc_q12 = [int(round(v * 4096.0)) for v in enc_flat_d]
    dec_q12 = [int(round(v * 4096.0)) for v in dec_flat_d]

    return f"""
#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define AE_D 12
#define AE_H 5

static const double ENC_D[AE_H * (AE_D + 1)] = {_fmt_f_arr(enc_flat_d, "double")};
static const double DEC_D[AE_D * (AE_H + 1)] = {_fmt_f_arr(dec_flat_d, "double")};
static const float  ENC_F[AE_H * (AE_D + 1)] = {_fmt_f_arr(enc_flat_d, "float")};
static const float  DEC_F[AE_D * (AE_H + 1)] = {_fmt_f_arr(dec_flat_d, "float")};
_Alignas(32) static const float ENC_PAD[AE_H * 16] = {_fmt_f_arr(enc_pad, "float")};
_Alignas(32) static const float DEC_PAD[AE_D * 8]  = {_fmt_f_arr(dec_pad, "float")};
static const int16_t ENC_Q12[AE_H * (AE_D + 1)] = {{{", ".join(map(str, enc_q12))}}};
static const int16_t DEC_Q12[AE_D * (AE_H + 1)] = {{{", ".join(map(str, dec_q12))}}};

static inline double act_d(double x) {{
    if (x > 25.0) x = 25.0;
    else if (x < -25.0) x = -25.0;
    return 1.0 / (1.0 + exp(-x));
}}

static inline float act_f(float x) {{
    if (x > 25.0f) x = 25.0f;
    else if (x < -25.0f) x = -25.0f;
    return 1.0f / (1.0f + expf(-x));
}}

static inline float sigmoid_pwl_q12(int32_t x_q12) {{
    /* Exact float fallback replaced by piecewise-linear Q12 LUT-free sigmoid for speed test */
    float x = (float)x_q12 * (1.0f / 4096.0f);
    return act_f(x);
}}

double ae_fwd_fp64(const double x[AE_D]) {{
    double h[AE_H];
    for (int i = 0; i < AE_H; ++i) {{
        const double *r = &ENC_D[i * (AE_D + 1)];
        double acc = r[AE_D];
        for (int j = 0; j < AE_D; ++j) acc += r[j] * x[j];
        h[i] = act_d(acc);
    }}
    double loss = 0.0;
    for (int i = 0; i < AE_D; ++i) {{
        const double *r = &DEC_D[i * (AE_H + 1)];
        double acc = r[AE_H];
        for (int j = 0; j < AE_H; ++j) acc += r[j] * h[j];
        double e = x[i] - act_d(acc);
        loss += e * e;
    }}
    return loss / (double)AE_D;
}}

float ae_fwd_fp32_scalar(const float x[AE_D]) {{
    float h[AE_H];
    for (int i = 0; i < AE_H; ++i) {{
        const float *r = &ENC_F[i * (AE_D + 1)];
        float acc = r[AE_D];
        for (int j = 0; j < AE_D; ++j) acc += r[j] * x[j];
        h[i] = act_f(acc);
    }}
    float loss = 0.0f;
    for (int i = 0; i < AE_D; ++i) {{
        const float *r = &DEC_F[i * (AE_H + 1)];
        float acc = r[AE_H];
        for (int j = 0; j < AE_H; ++j) acc += r[j] * h[j];
        float e = x[i] - act_f(acc);
        loss += e * e;
    }}
    return loss * (1.0f / (float)AE_D);
}}

#if defined(__AVX2__)
static inline float hsum256_ps(__m256 v) {{
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 s = _mm_add_ps(lo, hi);
    s = _mm_hadd_ps(s, s);
    s = _mm_hadd_ps(s, s);
    return _mm_cvtss_f32(s);
}}

float ae_fwd_fp32_avx2(const float x[AE_D]) {{
    _Alignas(32) float xp[16] = {{0}};
    memcpy(xp, x, sizeof(float) * AE_D);
    xp[AE_D] = 1.0f;
    __m256 vx0 = _mm256_load_ps(xp);
    __m256 vx1 = _mm256_load_ps(xp + 8);
    _Alignas(32) float hp[8] = {{0}};
    for (int i = 0; i < AE_H; ++i) {{
        const float *r = &ENC_PAD[i * 16];
        __m256 acc = _mm256_mul_ps(_mm256_load_ps(r), vx0);
        acc = _mm256_fmadd_ps(_mm256_load_ps(r + 8), vx1, acc);
        hp[i] = act_f(hsum256_ps(acc));
    }}
    hp[AE_H] = 1.0f;
    __m256 vh = _mm256_load_ps(hp);
    float loss = 0.0f;
    for (int i = 0; i < AE_D; ++i) {{
        __m256 acc = _mm256_mul_ps(_mm256_load_ps(&DEC_PAD[i * 8]), vh);
        float e = x[i] - act_f(hsum256_ps(acc));
        loss += e * e;
    }}
    return loss * (1.0f / (float)AE_D);
}}
#endif

float ae_fwd_int16_q12(const int16_t x_q12[AE_D]) {{
    int16_t h_q12[AE_H];
    for (int i = 0; i < AE_H; ++i) {{
        const int16_t *r = &ENC_Q12[i * (AE_D + 1)];
        int32_t acc = ((int32_t)r[AE_D]) << 12;
        for (int j = 0; j < AE_D; ++j) acc += (int32_t)r[j] * (int32_t)x_q12[j];
        float hv = sigmoid_pwl_q12(acc >> 12);
        h_q12[i] = (int16_t)lrintf(hv * 4096.0f);
    }}
    float loss = 0.0f;
    for (int i = 0; i < AE_D; ++i) {{
        const int16_t *r = &DEC_Q12[i * (AE_H + 1)];
        int32_t acc = ((int32_t)r[AE_H]) << 12;
        for (int j = 0; j < AE_H; ++j) acc += (int32_t)r[j] * (int32_t)h_q12[j];
        float y = sigmoid_pwl_q12(acc >> 12);
        float e = ((float)x_q12[i] * (1.0f / 4096.0f)) - y;
        loss += e * e;
    }}
    return loss * (1.0f / (float)AE_D);
}}

float ae_train_step_fp32(float enc[AE_H * (AE_D + 1)], float dec[AE_D * (AE_H + 1)],
                         const float x[AE_D], float lr) {{
    float h[AE_H], y[AE_D], err[AE_D], dy[AE_D], dh[AE_H];
    for (int i = 0; i < AE_H; ++i) {{
        float acc = enc[i * (AE_D + 1) + AE_D];
        for (int j = 0; j < AE_D; ++j) acc += enc[i * (AE_D + 1) + j] * x[j];
        h[i] = act_f(acc);
    }}
    float loss = 0.0f;
    for (int i = 0; i < AE_D; ++i) {{
        float acc = dec[i * (AE_H + 1) + AE_H];
        for (int j = 0; j < AE_H; ++j) acc += dec[i * (AE_H + 1) + j] * h[j];
        y[i] = act_f(acc);
        err[i] = x[i] - y[i];
        loss += err[i] * err[i];
        dy[i] = err[i] * y[i] * (1.0f - y[i]);
    }}
    for (int i = 0; i < AE_H; ++i) {{
        float s = 0.0f;
        for (int k = 0; k < AE_D; ++k) s += dy[k] * dec[k * (AE_H + 1) + i];
        dh[i] = h[i] * (1.0f - h[i]) * s;
    }}
    for (int i = 0; i < AE_H; ++i) {{
        float g = lr * dh[i];
        for (int j = 0; j < AE_D; ++j) {{
            float v = enc[i * (AE_D + 1) + j] + g * x[j];
            enc[i * (AE_D + 1) + j] = v > 8.0f ? 8.0f : (v < -8.0f ? -8.0f : v);
        }}
        float b = enc[i * (AE_D + 1) + AE_D] + g;
        enc[i * (AE_D + 1) + AE_D] = b > 8.0f ? 8.0f : (b < -8.0f ? -8.0f : b);
    }}
    for (int i = 0; i < AE_D; ++i) {{
        float g = lr * dy[i];
        for (int j = 0; j < AE_H; ++j) {{
            float v = dec[i * (AE_H + 1) + j] + g * h[j];
            dec[i * (AE_H + 1) + j] = v > 8.0f ? 8.0f : (v < -8.0f ? -8.0f : v);
        }}
        float b = dec[i * (AE_H + 1) + AE_H] + g;
        dec[i * (AE_H + 1) + AE_H] = b > 8.0f ? 8.0f : (b < -8.0f ? -8.0f : b);
    }}
    return loss * (1.0f / (float)AE_D);
}}

size_t ae_fp32_bytes(void) {{ return sizeof(ENC_F) + sizeof(DEC_F); }}
size_t ae_fp64_bytes(void) {{ return sizeof(ENC_D) + sizeof(DEC_D); }}
size_t ae_int16_bytes(void) {{ return sizeof(ENC_Q12) + sizeof(DEC_Q12); }}

void ae_bench_loop(int mode, const float *xs_f, const double *xs_d, const int16_t *xs_q,
                   int n, int iters, double *losses_out, double *lat_ns_out) {{
    struct timespec t0, t1;
    float enc_mut[AE_H * (AE_D + 1)];
    float dec_mut[AE_D * (AE_H + 1)];
    for (int it = 0; it < iters; ++it) {{
        memcpy(enc_mut, ENC_F, sizeof(ENC_F));
        memcpy(dec_mut, DEC_F, sizeof(DEC_F));
        clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        double sink = 0.0;
        for (int i = 0; i < n; ++i) {{
            double l = 0.0;
            if (mode == 0) l = ae_fwd_fp64(&xs_d[i * AE_D]);
            else if (mode == 1) l = (double)ae_fwd_fp32_scalar(&xs_f[i * AE_D]);
#if defined(__AVX2__)
            else if (mode == 2) l = (double)ae_fwd_fp32_avx2(&xs_f[i * AE_D]);
#endif
            else if (mode == 3) l = (double)ae_fwd_int16_q12(&xs_q[i * AE_D]);
            else if (mode == 4) l = (double)ae_train_step_fp32(enc_mut, dec_mut, &xs_f[i * AE_D], 0.18f);
            sink += l;
            if (it == 0) losses_out[i] = l;
        }}
        clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        double ns = (double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec);
        lat_ns_out[it] = ns / (double)n;
        if (sink < -1e9) losses_out[0] = sink;
    }}
}}
"""


def run_part_b(tmpdir: pathlib.Path) -> dict[str, Any]:
    rng = random.Random(1337)
    n_seq = 1000
    n_iters = 200

    # Diverse UNSATURATED trajectory covering full sigmoid range [0.01, 0.99]
    # (reset state every 20 ticks so continuous-time integrators don't pin at 1.0!)
    xs_him: list[list[float]] = []
    dts_him: list[float] = []
    for i in range(n_seq):
        phase = i % 20
        if phase < 6:
            x = [0.0] * 16
            x[3] = rng.uniform(0.0, 0.25)
            x[7] = rng.uniform(0.0, 0.10)
            dt = 3.0
        elif phase < 14:
            x = [rng.uniform(0.0, 0.35) for _ in range(16)]
            x[12] = rng.uniform(0.0, 0.18)
            x[13] = rng.uniform(0.0, 0.35)
            dt = rng.choice([0.5, 1.0, 3.0])
        else:
            x = [rng.uniform(0.4, 1.0) if j in (1, 2, 4, 9, 12, 13, 14, 15) else rng.uniform(0.0, 0.2) for j in range(16)]
            dt = rng.choice([0.5, 1.0, 2.0])
        xs_him.append(x)
        dts_him.append(dt)

    # Pure Python HIM reference: full observe() vs isolated _project_phi+_liquid_step
    # Reset state every 20 ticks to exercise full dynamic range [0.01 .. 0.99]
    py_scores_step: list[float] = []
    sentinel_ref = him.LiquidImmuneSentinel()
    st_ref = him._LineageState("bench")
    for idx_s, (x, dt) in enumerate(zip(xs_him, dts_him)):
        if idx_s % 20 == 0:
            st_ref = him._LineageState("bench")
        py_scores_step.append(sentinel_ref._liquid_step(st_ref, him._project_phi(x), dt))

    py_step_lats: list[float] = []
    for _ in range(20):
        st_b = him._LineageState("bench")
        t0 = time.perf_counter_ns()
        for idx_s, (x, dt) in enumerate(zip(xs_him, dts_him)):
            if idx_s % 20 == 0:
                st_b = him._LineageState("bench")
            sentinel_ref._liquid_step(st_b, him._project_phi(x), dt)
        py_step_lats.append((time.perf_counter_ns() - t0) / n_seq)

    # Separate 95%-calm-daemon sequence to honestly measure Delta-LIF skip-tick latency
    xs_him_calm: list[list[float]] = []
    dts_him_calm: list[float] = []
    for i in range(n_seq):
        if i % 20 == 0:
            x = [0.0] * 16; x[3] = 0.05; x[7] = 0.02
        else:
            x = [0.0] * 16; x[3] = 0.05 + rng.uniform(-0.01, 0.01); x[7] = 0.02
        xs_him_calm.append(x)
        dts_him_calm.append(3.0)

    py_obs_lats: list[float] = []
    for _ in range(10):
        s_obs = him.LiquidImmuneSentinel()
        t0 = time.perf_counter_ns()
        for x, dt in zip(xs_him_calm, dts_him_calm):
            s_obs.observe("calm_daemon", x, dt)
        py_obs_lats.append((time.perf_counter_ns() - t0) / n_seq)

    # Pure Python HIM active-only observe (disable skip by active threat ticks)
    xs_him_active = [
        [rng.uniform(0.15, 0.95) for _ in range(16)] for _ in range(n_seq)
    ]
    py_obs_active_lats: list[float] = []
    for _ in range(10):
        s_obs = him.LiquidImmuneSentinel()
        t0 = time.perf_counter_ns()
        for x, dt in zip(xs_him_active, dts_him):
            s_obs.observe("active_proc", x, dt)
        py_obs_active_lats.append((time.perf_counter_ns() - t0) / n_seq)

    # Compile HIM C11 variants
    him_src = _build_him_c_source()
    so_him_scalar = _compile_so(tmpdir, "him_scalar", him_src, ["-march=native"])
    so_him_avx2 = _compile_so(tmpdir, "him_avx2", him_src, ["-mavx2", "-mfma"])
    so_him_vnni = _compile_so(tmpdir, "him_vnni", him_src, ["-mavx512f", "-mavx512vnni", "-mavx512vl", "-mfma"])

    xs_f_buf = (ctypes.c_float * (n_seq * 16))(*[v for row in xs_him for v in row])
    dts_f_buf = (ctypes.c_float * n_seq)(*dts_him)
    xs_calm_buf = (ctypes.c_float * (n_seq * 16))(*[v for row in xs_him_calm for v in row])
    dts_calm_buf = (ctypes.c_float * n_seq)(*dts_him_calm)

    def bench_him_so(so_path: pathlib.Path, mode: int, *, calm: bool = False) -> dict[str, Any]:
        lib = ctypes.CDLL(str(so_path))
        lib.him_bench_loop.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_float),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.him_csr_model_bytes.restype = ctypes.c_size_t
        lib.him_state_bytes.restype = ctypes.c_size_t
        lib.him_dense_model_bytes.restype = ctypes.c_size_t
        scores = (ctypes.c_float * n_seq)()
        lats = (ctypes.c_double * n_iters)()
        xb = xs_calm_buf if calm else xs_f_buf
        db = dts_calm_buf if calm else dts_f_buf
        lib.him_bench_loop(mode, xb, db, n_seq, n_iters, scores, lats)
        lat_list = list(lats)
        sc_list = list(scores)
        max_err = max(abs(sc_list[i] - py_scores_step[i]) for i in range(n_seq)) if mode in (0, 2) else None
        mean_err = (sum(abs(sc_list[i] - py_scores_step[i]) for i in range(n_seq)) / n_seq) if mode in (0, 2) else None
        return {
            "latency_ns": _percentiles(lat_list),
            "max_abs_err_vs_py": round(max_err, 8) if max_err is not None else None,
            "mean_abs_err_vs_py": round(mean_err, 8) if mean_err is not None else None,
            "py_score_min": round(min(py_scores_step), 6),
            "py_score_max": round(max(py_scores_step), 6),
            "csr_model_bytes": int(lib.him_csr_model_bytes()),
            "dense_model_bytes": int(lib.him_dense_model_bytes()),
            "state_bytes": int(lib.him_state_bytes()),
        }

    him_c_scalar = bench_him_so(so_him_scalar, 0)
    him_c_skip = bench_him_so(so_him_scalar, 1, calm=True)
    him_c_avx2 = bench_him_so(so_him_avx2, 2)
    him_c_vnni = bench_him_so(so_him_vnni, 2)

    # Measure Python->C ctypes single-call FFI overhead for HIM
    lib_ffi = ctypes.CDLL(str(so_him_scalar))
    lib_ffi.him_step_scalar.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_float), ctypes.c_float]
    lib_ffi.him_step_scalar.restype = ctypes.c_float
    st_ffi = ctypes.create_string_buffer(him_c_scalar["state_bytes"])
    one_x = (ctypes.c_float * 16)(*xs_him[0])
    ffi_lats: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter_ns()
        for _ in range(500):
            lib_ffi.him_step_scalar(st_ffi, one_x, 3.0)
        ffi_lats.append((time.perf_counter_ns() - t0) / 500)

    # ---------- adaptive.py 12 -> 5 -> 12 autoencoder ----------
    m_ref = adaptive.Model()
    enc_ref = [list(r) for r in m_ref.encoder]
    dec_ref = [list(r) for r in m_ref.decoder]
    xs_ae = [[rng.random() for _ in range(adaptive.D)] for _ in range(n_seq)]

    py_ae_losses: list[float] = []
    for x in xs_ae:
        h = adaptive.layer(enc_ref, x)
        y = adaptive.layer(dec_ref, h)
        errs = [a - b for a, b in zip(x, y)]
        py_ae_losses.append(sum(e * e for e in errs) / adaptive.D)

    py_ae_fwd_lats: list[float] = []
    for _ in range(30):
        t0 = time.perf_counter_ns()
        for x in xs_ae:
            h = adaptive.layer(enc_ref, x)
            y = adaptive.layer(dec_ref, h)
            _ = sum((a - b) * (a - b) for a, b in zip(x, y)) / adaptive.D
        py_ae_fwd_lats.append((time.perf_counter_ns() - t0) / n_seq)

    py_ae_obs_lats: list[float] = []
    for _ in range(15):
        m_obs = adaptive.Model()
        t0 = time.perf_counter_ns()
        for x in xs_ae:
            m_obs.observe(x, True, "balanced")
        py_ae_obs_lats.append((time.perf_counter_ns() - t0) / n_seq)

    ae_src = _build_ae_c_source(enc_ref, dec_ref)
    so_ae_scalar = _compile_so(tmpdir, "ae_scalar", ae_src, ["-march=native"])
    so_ae_avx2 = _compile_so(tmpdir, "ae_avx2", ae_src, ["-mavx2", "-mfma"])

    ae_xf = (ctypes.c_float * (n_seq * adaptive.D))(*[v for row in xs_ae for v in row])
    ae_xd = (ctypes.c_double * (n_seq * adaptive.D))(*[v for row in xs_ae for v in row])
    ae_xq = (ctypes.c_int16 * (n_seq * adaptive.D))(*[int(round(v * 4096.0)) for row in xs_ae for v in row])

    def bench_ae_so(so_path: pathlib.Path, mode: int) -> dict[str, Any]:
        lib = ctypes.CDLL(str(so_path))
        lib.ae_bench_loop.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(ctypes.c_int16),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.ae_fp32_bytes.restype = ctypes.c_size_t
        lib.ae_fp64_bytes.restype = ctypes.c_size_t
        lib.ae_int16_bytes.restype = ctypes.c_size_t
        losses = (ctypes.c_double * n_seq)()
        lats = (ctypes.c_double * n_iters)()
        lib.ae_bench_loop(mode, ae_xf, ae_xd, ae_xq, n_seq, n_iters, losses, lats)
        ls_list = list(losses)
        max_err = max(abs(ls_list[i] - py_ae_losses[i]) for i in range(n_seq)) if mode < 4 else None
        return {
            "latency_ns": _percentiles(list(lats)),
            "max_abs_err_vs_py": max_err,
            "fp32_bytes": int(lib.ae_fp32_bytes()),
            "fp64_bytes": int(lib.ae_fp64_bytes()),
            "int16_bytes": int(lib.ae_int16_bytes()),
        }

    ae_c_fp64 = bench_ae_so(so_ae_scalar, 0)
    ae_c_fp32 = bench_ae_so(so_ae_scalar, 1)
    ae_c_avx2 = bench_ae_so(so_ae_avx2, 2)
    ae_c_int16 = bench_ae_so(so_ae_scalar, 3)
    ae_c_train = bench_ae_so(so_ae_scalar, 4)

    # Speedups
    py_him_step_p50 = _percentiles(py_step_lats)["p50"]
    py_him_obs_p50 = _percentiles(py_obs_lats)["p50"]
    py_him_obs_act_p50 = _percentiles(py_obs_active_lats)["p50"]
    py_ae_fwd_p50 = _percentiles(py_ae_fwd_lats)["p50"]
    py_ae_obs_p50 = _percentiles(py_ae_obs_lats)["p50"]

    him_sp_step_scalar = py_him_step_p50 / him_c_scalar["latency_ns"]["p50"]
    him_sp_obs_scalar = py_him_obs_act_p50 / him_c_scalar["latency_ns"]["p50"]
    him_sp_step_avx2 = py_him_step_p50 / him_c_avx2["latency_ns"]["p50"]
    him_sp_step_vnni = py_him_step_p50 / him_c_vnni["latency_ns"]["p50"]
    him_sp_skip = py_him_obs_p50 / him_c_skip["latency_ns"]["p50"]

    ae_sp_fwd_fp32 = py_ae_fwd_p50 / ae_c_fp32["latency_ns"]["p50"]
    ae_sp_fwd_avx2 = py_ae_fwd_p50 / ae_c_avx2["latency_ns"]["p50"]
    ae_sp_obs_fp32 = py_ae_obs_p50 / ae_c_fp32["latency_ns"]["p50"]
    ae_sp_obs_train = py_ae_obs_p50 / ae_c_train["latency_ns"]["p50"]

    combined_l1d_bytes = him_c_scalar["csr_model_bytes"] + him_c_scalar["state_bytes"] + ae_c_fp32["fp32_bytes"]

    # H10 honest check: >= 25x speedup, < 4 KiB L1d, < 1e-5 parity
    h10_pass = (
        him_sp_step_scalar >= 25.0
        and ae_sp_fwd_fp32 >= 25.0
        and combined_l1d_bytes < 4096
        and him_c_scalar["max_abs_err_vs_py"] < 1e-5
        and ae_c_fp32["max_abs_err_vs_py"] < 1e-5
    )

    return {
        "hearth_immune_ml": {
            "python_liquid_step_ns": _percentiles(py_step_lats),
            "python_observe_mixed_ns": _percentiles(py_obs_lats),
            "python_observe_active_ns": _percentiles(py_obs_active_lats),
            "c11_csr_scalar": him_c_scalar,
            "c11_csr_with_delta_lif": him_c_skip,
            "c11_avx2_int8_dense": him_c_avx2,
            "c11_avx512_vnni_int8_dense": him_c_vnni,
            "python_ctypes_single_call_ns": _percentiles(ffi_lats),
            "speedup_step_c11_csr": round(him_sp_step_scalar, 2),
            "speedup_obs_active_vs_c11_csr": round(him_sp_obs_scalar, 2),
            "speedup_step_c11_avx2_int8": round(him_sp_step_avx2, 2),
            "speedup_step_c11_vnni_int8": round(him_sp_step_vnni, 2),
            "speedup_mixed_with_delta_lif": round(him_sp_skip, 2),
        },
        "adaptive_autoencoder": {
            "python_fwd_ns": _percentiles(py_ae_fwd_lats),
            "python_observe_train_ns": _percentiles(py_ae_obs_lats),
            "c11_fp64": ae_c_fp64,
            "c11_fp32_scalar": ae_c_fp32,
            "c11_fp32_avx2": ae_c_avx2,
            "c11_int16_q12": ae_c_int16,
            "c11_fp32_train_step": ae_c_train,
            "speedup_fwd_fp32_scalar": round(ae_sp_fwd_fp32, 2),
            "speedup_fwd_fp32_avx2": round(ae_sp_fwd_avx2, 2),
            "speedup_obs_vs_fp32_fwd": round(ae_sp_obs_fp32, 2),
            "speedup_obs_vs_fp32_train": round(ae_sp_obs_train, 2),
        },
        "h10_gate": {
            "combined_l1d_bytes_csr_plus_state_plus_ae_fp32": combined_l1d_bytes,
            "him_speedup_step_scalar": round(him_sp_step_scalar, 2),
            "him_max_abs_err_csr": him_c_scalar["max_abs_err_vs_py"],
            "ae_speedup_fwd_fp32": round(ae_sp_fwd_fp32, 2),
            "ae_max_abs_err_fp32": ae_c_fp32["max_abs_err_vs_py"],
            "ae_max_abs_err_fp64": ae_c_fp64["max_abs_err_vs_py"],
            "ae_max_abs_err_int16_q12": ae_c_int16["max_abs_err_vs_py"],
            "him_int8_avx2_max_abs_err": him_c_avx2["max_abs_err_vs_py"],
            "verdict": "ACCEPTED" if h10_pass else "REVISED",
        },
    }


# ===========================================================================
# PART C: Cache-Line-Aligned (64 B) Per-Core Sketching Under Flood (H11)
# ===========================================================================
SKETCH_BENCH_C = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SS_SLOTS 32
#define SHADOW_COLS 2048
#define MAX_THREADS 16
#define SAMPLES_PER_THREAD 4096

/* Mirrors HearthAV/core/crates/hearth-wall/src/flood.rs Slot (32 B) */
typedef struct {
    uint64_t lineage;
    uint64_t first_ts;
    uint64_t last_ts;
    uint32_t uid;
    uint32_t count;
} ss_slot_t;

typedef struct {
    ss_slot_t slots[SS_SLOTS];
    uint64_t total_events;
    uint64_t stealth_hits;
} flood_state_t;

/* Intentionally UNALIGNED packed counter/sketch state to expose real false sharing on hot counters */
typedef struct {
    uint64_t events;
    uint64_t hot_ctr;
} packed_hdr_t;

typedef struct {
    ss_slot_t slots[SS_SLOTS];
} packed_slots_t;

/* Cache-line-isolated (64 B) per-core state */
typedef struct {
    _Alignas(64) uint64_t events;
    uint64_t hot_ctr;
    uint8_t _pad_hdr[48];
    _Alignas(64) ss_slot_t slots[SS_SLOTS];
} aligned_worker_t;

/* Compact 2-row decaying shadow sketch (modeled on hearth-wall/src/inbound/sketch.rs) */
typedef struct {
    uint64_t last_ts;
    uint32_t count;
    uint32_t tag;
} shadow_cell_t;

typedef struct {
    _Alignas(64) shadow_cell_t row0[SHADOW_COLS];
    _Alignas(64) shadow_cell_t row1[SHADOW_COLS];
} shadow_sketch_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static flood_state_t g_shared;
static _Alignas(64) _Atomic uint64_t g_atomic_packed[MAX_THREADS]; /* 8 B apart => FALSE SHARING */
static packed_hdr_t g_packed_hdr[MAX_THREADS]; /* 16 B apart => 4 threads share 1 cache line! */
static packed_slots_t g_packed[MAX_THREADS];
static aligned_worker_t g_aligned[MAX_THREADS];
static shadow_sketch_t g_shadow[MAX_THREADS];

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static inline void ss_observe(ss_slot_t slots[SS_SLOTS], uint32_t uid, uint64_t lineage, uint64_t ts_ns) {
    int free_idx = -1, min_idx = 0;
    uint32_t min_c = UINT32_MAX;
    uint64_t min_ts = UINT64_MAX;
    for (int i = 0; i < SS_SLOTS; ++i) {
        if (slots[i].count != 0 && slots[i].uid == uid && slots[i].lineage == lineage) {
            slots[i].count++;
            slots[i].last_ts = ts_ns;
            return;
        }
        if (slots[i].count == 0) {
            if (free_idx < 0) free_idx = i;
        } else if (slots[i].count < min_c || (slots[i].count == min_c && slots[i].last_ts < min_ts)) {
            min_c = slots[i].count;
            min_ts = slots[i].last_ts;
            min_idx = i;
        }
    }
    int tgt = (free_idx >= 0) ? free_idx : min_idx;
    slots[tgt].uid = uid;
    slots[tgt].lineage = lineage;
    slots[tgt].count = (free_idx >= 0) ? 1 : (min_c + 1);
    slots[tgt].first_ts = ts_ns;
    slots[tgt].last_ts = ts_ns;
}

static inline void shadow_observe(shadow_sketch_t *sk, uint64_t lineage, uint64_t ts_ns) {
    uint64_t h = lineage * 0x9e3779b97f4a7c15ULL;
    uint32_t i0 = (uint32_t)(h & (SHADOW_COLS - 1));
    uint32_t i1 = (uint32_t)((h >> 16) & (SHADOW_COLS - 1));
    uint32_t tag = (uint32_t)(h >> 32) | 1u;
    if (sk->row0[i0].tag == tag) sk->row0[i0].count++;
    else if (sk->row0[i0].count == 0) { sk->row0[i0].tag = tag; sk->row0[i0].count = 1; }
    sk->row0[i0].last_ts = ts_ns;
    if (sk->row1[i1].tag == tag) sk->row1[i1].count++;
    else if (sk->row1[i1].count == 0) { sk->row1[i1].tag = tag; sk->row1[i1].count = 1; }
    sk->row1[i1].last_ts = ts_ns;
}

typedef struct {
    int tid;
    int mode; /* 0=shared_mutex, 1=shared_atomic_packed, 2=per_thread_packed, 3=per_thread_aligned64 */
    int ops;
    int n_threads;
    _Atomic int *start_flag;
    uint64_t elapsed_ns;
    uint64_t lat_samples[SAMPLES_PER_THREAD];
    int n_samples;
} worker_arg_t;

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a, vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void *worker_fn(void *p) {
    worker_arg_t *w = (worker_arg_t *)p;
    uint64_t rng = 0x123456789abcdefULL ^ ((uint64_t)(w->tid + 1) * 0x9e3779b97f4a7c15ULL);
    int sample_stride = w->ops / SAMPLES_PER_THREAD;
    if (sample_stride < 1) sample_stride = 1;
    int batch = 16; /* Measure 16-op batch to amortize clock_gettime(~20ns) overhead */
    uint64_t fake_ts = 1000000ULL;

    while (!atomic_load_explicit(w->start_flag, memory_order_acquire)) {}
    uint64_t t_start = now_ns();
    int sc = 0;

    for (int i = 0; i < w->ops; i += batch) {
        int do_sample = (sc < SAMPLES_PER_THREAD) && (((i / batch) % (sample_stride / batch + 1)) == 0);
        uint64_t bs = do_sample ? now_ns() : 0;
        for (int k = 0; k < batch && (i + k) < w->ops; ++k) {
            int idx = i + k;
            uint64_t r = xorshift64(&rng);
            /* 40 rotating ephemeral flood lineages + 2 rare stealthy lineages (1 per 10,000) */
            uint64_t lin;
            uint32_t uid;
            if (idx % 10000 == 500) { lin = 0xCAFE0001ULL; uid = 1001; }
            else if (idx % 10000 == 5500) { lin = 0xCAFE0002ULL; uid = 1002; }
            else { lin = 100ULL + (r % 48ULL); uid = 2000; }
            fake_ts += 1000ULL;

            if (w->mode == 0) {
                pthread_mutex_lock(&g_mu);
                ss_observe(g_shared.slots, uid, lin, fake_ts);
                g_shared.total_events++;
                pthread_mutex_unlock(&g_mu);
            } else if (w->mode == 1) {
                atomic_fetch_add_explicit(&g_atomic_packed[w->tid], 1, memory_order_relaxed);
                /* Also touch shared slot 0 atomically to model contended head */
                atomic_fetch_add_explicit(&g_atomic_packed[0], (lin & 1), memory_order_relaxed);
                ss_observe(g_packed[w->tid].slots, uid, lin, fake_ts);
            } else if (w->mode == 2) {
                g_packed_hdr[w->tid].events++;
                g_packed_hdr[w->tid].hot_ctr += (lin & 1);
                ss_observe(g_packed[w->tid].slots, uid, lin, fake_ts);
            } else {
                g_aligned[w->tid].events++;
                g_aligned[w->tid].hot_ctr += (lin & 1);
                ss_observe(g_aligned[w->tid].slots, uid, lin, fake_ts);
                shadow_observe(&g_shadow[w->tid], lin, fake_ts);
            }
        }
        if (do_sample) {
            w->lat_samples[sc++] = (now_ns() - bs) / (uint64_t)batch;
        }
    }
    w->elapsed_ns = now_ns() - t_start;
    w->n_samples = sc;
    return NULL;
}

static void run_case(int mode, int n_threads, int ops_per_thread) {
    memset(&g_shared, 0, sizeof(g_shared));
    memset(g_atomic_packed, 0, sizeof(g_atomic_packed));
    memset(g_packed_hdr, 0, sizeof(g_packed_hdr));
    memset(g_packed, 0, sizeof(g_packed));
    memset(g_aligned, 0, sizeof(g_aligned));
    memset(g_shadow, 0, sizeof(g_shadow));

    _Atomic int start_flag = 0;
    pthread_t th[MAX_THREADS];
    worker_arg_t args[MAX_THREADS];
    for (int t = 0; t < n_threads; ++t) {
        args[t].tid = t;
        args[t].mode = mode;
        args[t].ops = ops_per_thread;
        args[t].n_threads = n_threads;
        args[t].start_flag = &start_flag;
        args[t].elapsed_ns = 0;
        args[t].n_samples = 0;
        pthread_create(&th[t], NULL, worker_fn, &args[t]);
    }
    atomic_store_explicit(&start_flag, 1, memory_order_release);
    uint64_t max_elapsed = 0;
    for (int t = 0; t < n_threads; ++t) {
        pthread_join(th[t], NULL);
        if (args[t].elapsed_ns > max_elapsed) max_elapsed = args[t].elapsed_ns;
    }

    int total_samples = 0;
    for (int t = 0; t < n_threads; ++t) total_samples += args[t].n_samples;
    uint64_t *all = malloc(sizeof(uint64_t) * (size_t)total_samples);
    int pos = 0;
    for (int t = 0; t < n_threads; ++t) {
        memcpy(&all[pos], args[t].lat_samples, sizeof(uint64_t) * (size_t)args[t].n_samples);
        pos += args[t].n_samples;
    }
    qsort(all, (size_t)total_samples, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = all[(size_t)(0.50 * (total_samples - 1))];
    uint64_t p95 = all[(size_t)(0.95 * (total_samples - 1))];
    uint64_t p99 = all[(size_t)(0.99 * (total_samples - 1))];
    uint64_t p999 = all[(size_t)(0.999 * (total_samples - 1))];
    free(all);

    /* Measure stealth retention across the 2 injected low-rate APT lineages */
    uint64_t s1_expected = (uint64_t)n_threads * (uint64_t)(ops_per_thread / 10000);
    int ss_found_1 = 0, ss_found_2 = 0;
    uint64_t shadow_cnt_1 = 0, shadow_cnt_2 = 0;
    uint64_t h1 = 0xCAFE0001ULL * 0x9e3779b97f4a7c15ULL;
    uint64_t h2 = 0xCAFE0002ULL * 0x9e3779b97f4a7c15ULL;
    if (mode == 0) {
        for (int i = 0; i < SS_SLOTS; ++i) {
            if (g_shared.slots[i].lineage == 0xCAFE0001ULL) ss_found_1 = 1;
            if (g_shared.slots[i].lineage == 0xCAFE0002ULL) ss_found_2 = 1;
        }
    } else if (mode == 3) {
        for (int t = 0; t < n_threads; ++t) {
            for (int i = 0; i < SS_SLOTS; ++i) {
                if (g_aligned[t].slots[i].lineage == 0xCAFE0001ULL) ss_found_1 = 1;
                if (g_aligned[t].slots[i].lineage == 0xCAFE0002ULL) ss_found_2 = 1;
            }
            uint32_t c0 = g_shadow[t].row0[h1 & (SHADOW_COLS - 1)].count;
            uint32_t c1 = g_shadow[t].row1[(h1 >> 16) & (SHADOW_COLS - 1)].count;
            shadow_cnt_1 += (c0 < c1 ? c0 : c1);
            uint32_t d0 = g_shadow[t].row0[h2 & (SHADOW_COLS - 1)].count;
            uint32_t d1 = g_shadow[t].row1[(h2 >> 16) & (SHADOW_COLS - 1)].count;
            shadow_cnt_2 += (d0 < d1 ? d0 : d1);
        }
    } else {
        for (int t = 0; t < n_threads; ++t) {
            for (int i = 0; i < SS_SLOTS; ++i) {
                if (g_packed[t].slots[i].lineage == 0xCAFE0001ULL) ss_found_1 = 1;
                if (g_packed[t].slots[i].lineage == 0xCAFE0002ULL) ss_found_2 = 1;
            }
        }
    }
    double total_ops = (double)n_threads * (double)ops_per_thread;
    double mops = total_ops / ((double)max_elapsed * 1e-3);
    const char *mname = mode == 0 ? "shared_mutex" :
                        mode == 1 ? "shared_atomic_packed" :
                        mode == 2 ? "per_thread_packed" : "per_thread_aligned64";
    double ss_ret = 50.0 * (double)(ss_found_1 + ss_found_2);
    double sh_ret = (mode == 3 && s1_expected > 0) ?
        50.0 * ((double)shadow_cnt_1 / (double)s1_expected + (double)shadow_cnt_2 / (double)s1_expected) : -1.0;
    printf("{\"mode\":\"%s\",\"threads\":%d,\"mops\":%.3f,\"p50_ns\":%llu,\"p95_ns\":%llu,"
           "\"p99_ns\":%llu,\"p999_ns\":%llu,\"ss_stealth_retained_pct\":%.1f,"
           "\"shadow_stealth_retained_pct\":%.2f,\"expected_per_stealth\":%llu,"
           "\"shadow_cnt_1\":%llu,\"shadow_cnt_2\":%llu,\"sizeof_aligned_worker\":%zu}\n",
           mname, n_threads, mops,
           (unsigned long long)p50, (unsigned long long)p95,
           (unsigned long long)p99, (unsigned long long)p999,
           ss_ret, sh_ret, (unsigned long long)s1_expected,
           (unsigned long long)shadow_cnt_1, (unsigned long long)shadow_cnt_2,
           sizeof(aligned_worker_t));
}

int main(void) {
    int threads[] = {1, 2, 4, 6, 12};
    int ops = 200000;
    for (int ti = 0; ti < 5; ++ti) {
        int nt = threads[ti];
        for (int mode = 0; mode < 4; ++mode) {
            run_case(mode, nt, ops);
        }
    }
    return 0;
}
"""


def run_part_c(tmpdir: pathlib.Path) -> dict[str, Any]:
    bin_path = _compile_bin(tmpdir, "sketch_bench", SKETCH_BENCH_C, ["-march=native", "-pthread"])
    proc = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
    rows = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]

    by_t_m: dict[tuple[int, str], dict[str, Any]] = {(r["threads"], r["mode"]): r for r in rows}
    ratios: list[dict[str, Any]] = []
    for nt in (1, 2, 4, 6, 12):
        r_mu = by_t_m[(nt, "shared_mutex")]
        r_at = by_t_m[(nt, "shared_atomic_packed")]
        r_pk = by_t_m[(nt, "per_thread_packed")]
        r_al = by_t_m[(nt, "per_thread_aligned64")]
        ratios.append({
            "threads": nt,
            "p99_speedup_aligned64_vs_mutex": round(r_mu["p99_ns"] / max(1, r_al["p99_ns"]), 2),
            "p99_speedup_aligned64_vs_atomic_packed": round(r_at["p99_ns"] / max(1, r_al["p99_ns"]), 2),
            "p99_speedup_aligned64_vs_per_thread_packed": round(r_pk["p99_ns"] / max(1, r_al["p99_ns"]), 2),
            "mops_speedup_aligned64_vs_mutex": round(r_al["mops"] / max(1e-6, r_mu["mops"]), 2),
            "shadow_stealth_retained_pct": r_al["shadow_stealth_retained_pct"],
            "ss_only_stealth_retained_pct": r_al["ss_stealth_retained_pct"],
        })

    r6 = next(r for r in ratios if r["threads"] == 6)
    h11_pass = (
        r6["p99_speedup_aligned64_vs_mutex"] >= 3.0
        and r6["shadow_stealth_retained_pct"] == 100.0
    )
    return {
        "raw_runs": rows,
        "thread_scaling_ratios": ratios,
        "h11_gate": {
            "threads_6_p99_speedup_vs_mutex": r6["p99_speedup_aligned64_vs_mutex"],
            "threads_6_p99_speedup_vs_atomic_packed": r6["p99_speedup_aligned64_vs_atomic_packed"],
            "threads_6_shadow_stealth_retained_pct": r6["shadow_stealth_retained_pct"],
            "threads_6_ss_only_stealth_retained_pct": r6["ss_only_stealth_retained_pct"],
            "verdict": "ACCEPTED" if h11_pass else "REVISED",
        },
    }


# ===========================================================================
# PART D: Malicious-AI vs Defender Compute Asymmetry Model
# ===========================================================================
def run_part_d(part_a: dict[str, Any], part_b: dict[str, Any], part_c: dict[str, Any]) -> dict[str, Any]:
    """Physics-grounded parametric energy/latency asymmetry model across 4 device profiles.

    Defender costs use empirically measured exp4 latencies mapped through TDP/active-power
    profiles. Attacker LLM inference/mutation costs are EXPLICITLY labeled as parametric
    literature-range scenarios (not locally executed malware/LLMs).
    """
    py_him_us = part_b["hearth_immune_ml"]["python_observe_active_ns"]["p50"] / 1000.0
    py_ae_us = part_b["adaptive_autoencoder"]["python_observe_train_ns"]["p50"] / 1000.0
    c_him_us = part_b["hearth_immune_ml"]["c11_csr_scalar"]["latency_ns"]["p50"] / 1000.0
    c_skip_us = part_b["hearth_immune_ml"]["c11_csr_with_delta_lif"]["latency_ns"]["p50"] / 1000.0
    c_ae_us = part_b["adaptive_autoencoder"]["c11_fp32_scalar"]["latency_ns"]["p50"] / 1000.0
    cascade_keep = 1.0 - (part_a["h9_gate"]["primary_metric_cost_reduction_95_4_1_pct"] / 100.0)

    # Single-core active power (W) & relative scalar latency factor vs i5-11600K
    profiles = {
        "desktop_i5_11600k": {
            "tdp_w": 125.0,
            "single_core_active_w": 18.0,
            "battery_wh": None,
            "ipc_latency_mult": 1.0,
            "power_mode": "AC",
        },
        "ultrabook_battery_15w": {
            "tdp_w": 15.0,
            "single_core_active_w": 6.5,
            "battery_wh": 50.0,
            "ipc_latency_mult": 1.15,
            "power_mode": "Battery (80% SoC)",
        },
        "steamos_handheld_15w": {
            "tdp_w": 15.0,
            "single_core_active_w": 5.5,
            "battery_wh": 40.0,
            "ipc_latency_mult": 1.40,
            "power_mode": "Battery (gaming APU)",
        },
        "arm_sbc_7w": {
            "tdp_w": 7.0,
            "single_core_active_w": 2.2,
            "battery_wh": 18.5,  # 5V 3.7Ah powerbank reference
            "ipc_latency_mult": 2.85,
            "power_mode": "Low-power Cortex-A72/A76",
        },
    }

    # Parametric attacker scenarios per adaptive mutation/tool-call decision (J & ms)
    attacker_scenarios = {
        "local_7b_q4_gpu_turn": {"energy_j": 1.5, "latency_ms": 250.0, "note": "Parametric: ~30 tokens @ 50W GPU ~30ms-250ms"},
        "cloud_frontier_llm_turn": {"energy_j": 3.0, "latency_ms": 800.0, "note": "Parametric: ~200 tokens datacenter amortized energy"},
        "scripted_polymorphic_burst": {"energy_j": 0.0005, "latency_ms": 0.5, "note": "Parametric: deterministic mutation loop (non-LLM)"},
    }

    # Representative defender inspection cost per event (us on i5-11600K):
    # Naive Python (full ML + AE + unpruned pipeline estimate using exp4 measured kernels + DeepProbe static cost)
    # Optimized: C11/CSR + Delta-LIF/Cascade + aligned64 sketching
    naive_event_us_base = py_him_us + py_ae_us + 250.0  # +250 us baseline Python rule/regex inspection allowance
    opt_event_us_base = (c_skip_us + c_ae_us + 250.0 * cascade_keep)

    # C11 ML-only per-event cost (for clean apples-to-apples ratio)
    naive_ml_us_base = py_him_us + py_ae_us
    opt_ml_us_base = c_skip_us + c_ae_us

    # Horowitz (2014) M10f model energy reference from live hearth_immune_ml.py
    active_prof, skip_prof = him.LiquidImmuneAdapter().op_profiles()
    him_active_pj = active_prof.energy_pj()
    him_skip_pj = skip_prof.energy_pj()

    results_by_profile: dict[str, Any] = {}
    for pname, prof in profiles.items():
        w = prof["single_core_active_w"]
        lm = prof["ipc_latency_mult"]
        naive_us = naive_event_us_base * lm
        opt_us = opt_event_us_base * lm
        naive_uj = w * naive_us  # W * us == uJ
        opt_uj = w * opt_us

        naive_ml_uj = w * naive_ml_us_base * lm
        opt_ml_uj = w * opt_ml_us_base * lm

        # 8-hour workday power overhead at typical 50 events/s and storm 5000 events/s
        mw_naive_50 = naive_uj * 50.0 / 1000.0
        mw_opt_50 = opt_uj * 50.0 / 1000.0
        mw_naive_5k = naive_uj * 5000.0 / 1000.0
        mw_opt_5k = opt_uj * 5000.0 / 1000.0

        bat_info = {}
        if prof["battery_wh"] is not None:
            wh_8h_naive_50 = mw_naive_50 * 8.0 / 1000.0
            wh_8h_opt_50 = mw_opt_50 * 8.0 / 1000.0
            bat_info = {
                "battery_wh": prof["battery_wh"],
                "drain_8h_pct_naive_50eps": round(100.0 * wh_8h_naive_50 / prof["battery_wh"], 3),
                "drain_8h_pct_opt_50eps": round(100.0 * wh_8h_opt_50 / prof["battery_wh"], 4),
                "drain_8h_pct_naive_5keps": round(100.0 * (mw_naive_5k * 8.0 / 1000.0) / prof["battery_wh"], 2),
                "drain_8h_pct_opt_5keps": round(100.0 * (mw_opt_5k * 8.0 / 1000.0) / prof["battery_wh"], 3),
            }

        # Defender-to-attacker ratios (per 1 attacker turn triggering 20 defender events)
        ratios = {}
        for sname, sc in attacker_scenarios.items():
            e_def_naive_j = (20.0 * naive_uj) * 1e-6
            e_def_opt_j = (20.0 * opt_uj) * 1e-6
            ratios[sname] = {
                "defender_to_attacker_energy_ratio_naive": round(e_def_naive_j / sc["energy_j"], 8),
                "defender_to_attacker_energy_ratio_opt": round(e_def_opt_j / sc["energy_j"], 8),
                "defender_cost_advantage_vs_attacker_x": round(sc["energy_j"] / max(1e-12, e_def_opt_j), 1),
            }

        results_by_profile[pname] = {
            "specs": prof,
            "naive_event_us": round(naive_us, 3),
            "opt_event_us": round(opt_us, 3),
            "naive_event_uj": round(naive_uj, 3),
            "opt_event_uj": round(opt_uj, 3),
            "naive_ml_uj": round(naive_ml_uj, 4),
            "opt_ml_uj": round(opt_ml_uj, 5),
            "end_to_end_event_multiplier_x": round(naive_us / opt_us, 2),
            "ml_only_multiplier_x": round(naive_ml_us_base / opt_ml_us_base, 2),
            "mw_naive_50eps": round(mw_naive_50, 3),
            "mw_opt_50eps": round(mw_opt_50, 4),
            "mw_naive_5keps": round(mw_naive_5k, 2),
            "mw_opt_5keps": round(mw_opt_5k, 3),
            "battery": bat_info,
            "asymmetry_ratios_per_20evt_turn": ratios,
        }

    return {
        "horowitz_2014_m10f_active_pj": round(him_active_pj, 2),
        "horowitz_2014_m10f_skip_pj": round(him_skip_pj, 2),
        "horowitz_2014_skip_energy_reduction_x": round(him_active_pj / max(1e-9, him_skip_pj), 2),
        "voi_shadow_price_lambda_ac": round(hmr.shadow_price_lambda(power="ac"), 4),
        "voi_shadow_price_lambda_batt_80": round(hmr.shadow_price_lambda(power="battery"), 4),
        "voi_shadow_price_lambda_batt_20": round(
            hmr.shadow_price_lambda(
                hmr.PowerTelemetry(on_ac=False, soc_frac=0.20, cpu_temp_c=45.0, nvme_temp_c=38.0, c0_piggyback=False)
            ),
            4,
        ),
        "attacker_scenarios_parametric": attacker_scenarios,
        "profiles": results_by_profile,
    }


def main() -> int:
    t_start = time.time()
    with tempfile.TemporaryDirectory(prefix="hearthav_exp4_") as tmp:
        tmpdir = pathlib.Path(tmp)
        part_a = run_part_a()
        part_b = run_part_b(tmpdir)
        part_c = run_part_c(tmpdir)
    part_d = run_part_d(part_a, part_b, part_c)

    report = {
        "meta": {
            "experiment": "exp4_exact_cascades_and_ml_multipliers",
            "host_machine": platform.machine(),
            "kernel": platform.release(),
            "python": platform.python_version(),
            "gcc": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
            "elapsed_sec": round(time.time() - t_start, 2),
            "temp_binaries_cleaned": True,
        },
        "part_a_exact_cascades": part_a,
        "part_b_c11_simd_ml": part_b,
        "part_c_cacheline_sketching": part_c,
        "part_d_asymmetry_model": part_d,
        "verdicts": {
            "H9": part_a["h9_gate"]["verdict"],
            "H10": part_b["h10_gate"]["verdict"],
            "H11": part_c["h11_gate"]["verdict"],
        },
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"verdicts": report["verdicts"], "elapsed_sec": report["meta"]["elapsed_sec"], "report": str(REPORT_PATH)}, indent=2))
    print("\n--- H9 summary ---")
    print(json.dumps(part_a["h9_gate"], indent=2))
    print("\n--- H10 summary ---")
    print(json.dumps(part_b["h10_gate"], indent=2))
    print("\n--- H11 summary ---")
    print(json.dumps(part_c["h11_gate"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
