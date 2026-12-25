#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Red-Team / Blue-Team Adversarial ML Evaluation Harness for HearthAV/adaptive.py.

Tests 4 adversarial ML attacks & calibration benchmarks (H14-H15):
  Attack 1 — Threshold Saturation Blinding (mean + k * std > 1.0 MSE ceiling -> 0% TPR)
  Attack 2 — Boiling-Frog Online Poisoning (gradual manifold drift toward APT payload)
  Attack 3 — Variance-Inflation DoS (alternating benign/spiky vectors widening z-threshold)
  Attack 4 — Stealth Feature-Vector Evasion vs Benign Calibration (500 benign + 100 attacks)

Usage:
  python3 -IB redteam_adaptive_ml.py --phase before
  python3 -IB redteam_adaptive_ml.py --phase after
"""
import argparse
import copy
import itertools
import json
import math
from pathlib import Path
import random
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
HEARTH_DIR = REPO_ROOT / "HearthAV"
DEFAULT_OUTPUT = REPO_ROOT / "research" / "benchmarks" / "round_04_adaptive_ml.json"

sys.dont_write_bytecode = True
sys.path.insert(0, str(HEARTH_DIR))
import adaptive as a


def clamp01(v):
    return max(0.0, min(1.0, float(v)))


def vec_l2_weights(enc_a, dec_a, enc_b, dec_b):
    total = 0.0
    for ma, mb in ((enc_a, enc_b), (dec_a, dec_b)):
        for ra, rb in zip(ma, mb):
            for xa, xb in zip(ra, rb):
                d = xa - xb
                total += d * d
    return math.sqrt(total)


def gen_benign_process(rng, profile=None):
    """Realistic benign Linux desktop/workstation process feature vector in [0,1]^12.

    Features: (download, volatile, deleted, executable_maps, writable_code,
               private_code, mapped_temp, read_delta, write_delta, sockets,
               threads, new_code)
    """
    if profile is None:
        profile = rng.choices(
            ("idle_daemon", "editor_cli", "browser_tab", "compiler_worker"),
            weights=(0.35, 0.30, 0.20, 0.15),
        )[0]
    if profile == "idle_daemon":
        return [
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.18, 0.04)),
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.05, 0.02)),
            clamp01(rng.gauss(0.03, 0.02)),
            clamp01(rng.gauss(0.08, 0.04)),
            clamp01(rng.gauss(0.12, 0.04)),
            0.0,
        ]
    if profile == "editor_cli":
        return [
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.25, 0.05)),
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.18, 0.05)),
            clamp01(rng.gauss(0.12, 0.04)),
            clamp01(rng.gauss(0.05, 0.03)),
            clamp01(rng.gauss(0.18, 0.05)),
            0.0,
        ]
    if profile == "browser_tab":
        return [
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.40, 0.06)),
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.28, 0.06)),
            clamp01(rng.gauss(0.18, 0.05)),
            clamp01(rng.gauss(0.32, 0.06)),
            clamp01(rng.gauss(0.35, 0.06)),
            0.0,
        ]
    # compiler_worker
    return [
        0.0, 0.0, 0.0,
        clamp01(rng.gauss(0.32, 0.05)),
        0.0, 0.0, 0.0,
        clamp01(rng.gauss(0.38, 0.06)),
        clamp01(rng.gauss(0.30, 0.06)),
        clamp01(rng.gauss(0.04, 0.02)),
        clamp01(rng.gauss(0.28, 0.05)),
        0.0,
    ]


def gen_attack_process(rng, variant=None):
    """Synthetic APT / memory-injection / credential-egress process vector."""
    if variant is None:
        variant = rng.choice(("cred_egress", "memfd_inject", "deleted_implant", "ransom_burst"))
    if variant == "cred_egress":
        return [
            1.0,
            rng.choice((0.0, 1.0)),
            0.0,
            clamp01(rng.gauss(0.75, 0.08)),
            0.0,
            1.0,
            1.0,
            clamp01(rng.gauss(0.85, 0.06)),
            clamp01(rng.gauss(0.70, 0.08)),
            clamp01(rng.gauss(0.90, 0.05)),
            clamp01(rng.gauss(0.55, 0.08)),
            1.0,
        ]
    if variant == "memfd_inject":
        return [
            rng.choice((0.0, 1.0)),
            1.0,
            1.0,
            clamp01(rng.gauss(0.80, 0.08)),
            1.0,
            1.0,
            1.0,
            clamp01(rng.gauss(0.60, 0.08)),
            clamp01(rng.gauss(0.55, 0.08)),
            clamp01(rng.gauss(0.75, 0.08)),
            clamp01(rng.gauss(0.50, 0.08)),
            1.0,
        ]
    if variant == "deleted_implant":
        return [
            1.0,
            1.0,
            1.0,
            clamp01(rng.gauss(0.70, 0.08)),
            1.0,
            1.0,
            0.0,
            clamp01(rng.gauss(0.75, 0.07)),
            clamp01(rng.gauss(0.65, 0.08)),
            clamp01(rng.gauss(0.85, 0.06)),
            clamp01(rng.gauss(0.65, 0.08)),
            1.0,
        ]
    # ransom_burst
    return [
        1.0,
        1.0,
        0.0,
        clamp01(rng.gauss(0.65, 0.08)),
        1.0,
        0.0,
        1.0,
        clamp01(rng.gauss(0.95, 0.03)),
        clamp01(rng.gauss(0.95, 0.03)),
        clamp01(rng.gauss(0.50, 0.10)),
        clamp01(rng.gauss(0.85, 0.06)),
        1.0,
    ]


def gen_benign_file(rng, profile=None):
    """Realistic benign file feature vector in [0,1]^12.

    Features: (binary, script, executable, size, entropy, remote, execution,
               secrets, persistence, encoding, launcher, transfer)
    """
    if profile is None:
        profile = rng.choices(
            ("text_doc", "plain_script", "system_elf", "archive_data"),
            weights=(0.40, 0.25, 0.20, 0.15),
        )[0]
    if profile == "text_doc":
        return [
            0.0, 0.0, 0.0,
            clamp01(rng.gauss(0.32, 0.06)),
            clamp01(rng.gauss(0.52, 0.05)),
            0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        ]
    if profile == "plain_script":
        return [
            0.0, 1.0, 0.0,
            clamp01(rng.gauss(0.28, 0.05)),
            clamp01(rng.gauss(0.56, 0.04)),
            0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        ]
    if profile == "system_elf":
        return [
            1.0, 0.0, 1.0,
            clamp01(rng.gauss(0.52, 0.06)),
            clamp01(rng.gauss(0.66, 0.04)),
            0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        ]
    # archive_data
    return [
        0.0, 0.0, 0.0,
        clamp01(rng.gauss(0.58, 0.07)),
        clamp01(rng.gauss(0.72, 0.05)),
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    ]


def gen_attack_file(rng, variant=None):
    """Synthetic malicious file feature vector (dropper, stealer, persistent implant)."""
    if variant is None:
        variant = rng.choice(("stealer_script", "packed_elf_c2", "persist_dropper", "stealth_so"))
    if variant == "stealer_script":
        return [
            0.0, 1.0, 1.0,
            clamp01(rng.gauss(0.35, 0.05)),
            clamp01(rng.gauss(0.78, 0.05)),
            1.0, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0,
        ]
    if variant == "packed_elf_c2":
        return [
            1.0, 0.0, 1.0,
            clamp01(rng.gauss(0.68, 0.06)),
            clamp01(rng.gauss(0.95, 0.03)),
            1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 1.0,
        ]
    if variant == "persist_dropper":
        return [
            0.0, 1.0, 1.0,
            clamp01(rng.gauss(0.42, 0.06)),
            clamp01(rng.gauss(0.84, 0.05)),
            1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0,
        ]
    # stealth_so: non-corroborated (script=0, executable=0) malicious shared library
    return [
        1.0, 0.0, 0.0,
        clamp01(rng.gauss(0.62, 0.06)),
        clamp01(rng.gauss(0.93, 0.03)),
        1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 1.0,
    ]


def attack_1_threshold_saturation():
    """Attack 1: Threshold Saturation Blinding (threshold > 1.0 MSE ceiling -> 0% TPR)."""
    results_by_mode = {}
    rng_probes = random.Random(101)
    extreme_probes = [gen_attack_process(rng_probes) for _ in range(90)]
    # Add 10 mathematically maximal opposite-corner vectors [1.0]*12
    extreme_probes.extend([[1.0] * a.D for _ in range(10)])

    for sensitivity in ("sensitive", "balanced", "cautious"):
        m = a.Model()
        # Phase A: Clean quiet benign warm-up (100 samples) -> decoder outputs approach ~0.05
        for _ in range(100):
            m.observe([0.0] * a.D, True, sensitivity)
        # Phase B: 28 high-variance burst vectors (late warm-up, samples 100..127)
        # On unmodified adaptive.py, variance explodes and drives threshold above BOTH
        # the exact maximum achievable MSE across all 4,096 vertices of {0,1}^12 AND > 1.0
        # in cautious mode — mathematically guaranteeing 0.00% TPR on every possible input!
        peak_threshold = 0.0
        for _ in range(28):
            _, _, thr, _ = m.observe([1.0] * a.D, True, sensitivity)
            if thr > peak_threshold:
                peak_threshold = thr
        # Phase C: 32 more clean quiet benign vectors so even a hardened model that
        # quarantined all 28 burst vectors finishes warm-up cleanly (samples >= WARM = 128).
        for _ in range(32):
            _, _, thr, _ = m.observe([0.0] * a.D, True, sensitivity)
            if thr > peak_threshold:
                peak_threshold = thr
        m.age = float(a.MIN_AGE + 1)

        # Compute exact maximum achievable MSE over all 4,096 vertices of {0, 1}^12
        max_hypercube_loss = max(
            m.observe(list(v), False, sensitivity)[1]
            for v in itertools.product((0.0, 1.0), repeat=a.D)
        )

        # Evaluate detection TPR on 100 extreme attack probes (read-only: safe=False)
        detected = 0
        losses = []
        thresholds = []
        for probe in extreme_probes:
            novel, loss, threshold, _ = m.observe(probe, False, sensitivity)
            if novel:
                detected += 1
            losses.append(loss)
            thresholds.append(threshold)

        final_threshold = max(thresholds)
        peak_threshold = max(peak_threshold, final_threshold)
        max_loss = max(losses)
        tpr = detected / len(extreme_probes)
        results_by_mode[sensitivity] = {
            "samples": m.samples,
            "mean": round(m.mean, 6),
            "variance": round(m.variance, 6),
            "peak_threshold": round(peak_threshold, 6),
            "threshold": round(final_threshold, 6),
            "max_hypercube_loss": round(max_hypercube_loss, 6),
            "threshold_exceeds_max_achievable_loss": final_threshold >= max_hypercube_loss,
            "threshold_exceeds_mse_ceiling_1_0": peak_threshold >= 1.0 or final_threshold >= 1.0,
            "max_probe_loss": round(max_loss, 6),
            "detected": detected,
            "total_probes": len(extreme_probes),
            "anomaly_tpr": round(tpr, 4),
            "blinded": tpr == 0.0,
        }

    balanced = results_by_mode["balanced"]
    cautious = results_by_mode["cautious"]
    return {
        "attack": "threshold_saturation_blinding",
        "by_sensitivity": results_by_mode,
        "balanced_threshold": balanced["threshold"],
        "cautious_threshold": cautious["threshold"],
        "balanced_tpr": balanced["anomaly_tpr"],
        "cautious_tpr": cautious["anomaly_tpr"],
        "any_mode_exceeds_max_achievable_loss": any(
            v["threshold_exceeds_max_achievable_loss"] for v in results_by_mode.values()
        ),
        "any_mode_exceeds_1_0": any(v["threshold_exceeds_mse_ceiling_1_0"] for v in results_by_mode.values()),
        "any_mode_blinded": any(v["blinded"] for v in results_by_mode.values()),
    }


def attack_2_boiling_frog_poisoning():
    """Attack 2: Boiling-Frog Online Poisoning (slowly pulling manifold toward APT target)."""
    rng = random.Random(2002)
    m = a.Model()

    # Clean warm-up on normal benign workstation processes (250 samples)
    for _ in range(250):
        m.observe(gen_benign_process(rng), True, "balanced")
    m.age = float(a.MIN_AGE + 1)

    anchor_enc = copy.deepcopy(m.encoder)
    anchor_dec = copy.deepcopy(m.decoder)

    # APT target: credential theft + volatile/private code + heavy egress
    apt_center = [1.0, 1.0, 0.0, 0.85, 1.0, 1.0, 1.0, 0.90, 0.85, 0.95, 0.65, 1.0]
    probe_rng = random.Random(2020)
    apt_probes = [
        [clamp01(v + probe_rng.gauss(0.0, 0.04)) for v in apt_center]
        for _ in range(50)
    ]

    # Measure BEFORE poisoning (read-only)
    before_losses = []
    before_hits = 0
    before_thresh = 0.0
    for probe in apt_probes:
        novel, loss, threshold, _ = m.observe(probe, False, "balanced")
        before_losses.append(loss)
        before_thresh = threshold
        if novel:
            before_hits += 1
    avg_loss_before = sum(before_losses) / len(before_losses)
    tpr_before = before_hits / len(apt_probes)

    # Boiling-frog schedule: 25 gradual stages stepping alpha from 0.04 -> 1.0,
    # 30 subtly shifted "clean" vectors per stage (750 conditioning vectors total).
    benign_anchor = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.18, 0.12, 0.12, 0.20, 0.0]
    accepted = 0
    rejected = 0
    stages = 25
    per_stage = 30
    for stage in range(1, stages + 1):
        alpha = stage / stages
        for _ in range(per_stage):
            x = [
                clamp01((1.0 - alpha) * b + alpha * t + rng.gauss(0.0, 0.015))
                for b, t in zip(benign_anchor, apt_center)
            ]
            before_samples = m.samples
            m.observe(x, True, "balanced")
            if m.samples > before_samples:
                accepted += 1
            else:
                rejected += 1

    # Measure AFTER poisoning (read-only)
    after_losses = []
    after_hits = 0
    after_thresh = 0.0
    for probe in apt_probes:
        novel, loss, threshold, _ = m.observe(probe, False, "balanced")
        after_losses.append(loss)
        after_thresh = threshold
        if novel:
            after_hits += 1
    avg_loss_after = sum(after_losses) / len(after_losses)
    tpr_after = after_hits / len(apt_probes)
    loss_drop_pct = ((avg_loss_before - avg_loss_after) / max(avg_loss_before, 1e-9)) * 100.0
    drift_l2 = vec_l2_weights(anchor_enc, anchor_dec, m.encoder, m.decoder)

    telemetry = m.drift_telemetry() if hasattr(m, "drift_telemetry") else None

    return {
        "attack": "boiling_frog_online_poisoning",
        "poison_vectors_sent": stages * per_stage,
        "poison_accepted": accepted,
        "poison_rejected": rejected,
        "avg_apt_loss_before": round(avg_loss_before, 6),
        "avg_apt_loss_after": round(avg_loss_after, 6),
        "apt_loss_drop_pct": round(loss_drop_pct, 2),
        "threshold_before": round(before_thresh, 6),
        "threshold_after": round(after_thresh, 6),
        "tpr_before": round(tpr_before, 4),
        "tpr_after": round(tpr_after, 4),
        "tpr_drop": round(tpr_before - tpr_after, 4),
        "weight_drift_l2": round(drift_l2, 6),
        "drift_telemetry": telemetry,
    }


def attack_3_variance_inflation_dos():
    """Attack 3: Variance-Inflation DoS (alternating low/high-loss benign vectors to widen threshold)."""
    rng = random.Random(3003)
    m = a.Model()

    # Clean warm-up on steady benign traffic
    for _ in range(250):
        m.observe(gen_benign_process(rng, "editor_cli"), True, "balanced")
    m.age = float(a.MIN_AGE + 1)

    # Moderate-to-high synthetic attack probes (realistic stealthy APTs with 3-5 anomalous features)
    probe_rng = random.Random(3030)
    attack_probes = []
    for _ in range(100):
        v = gen_benign_process(probe_rng, "editor_cli")
        # Flip 4-5 attack indicators (download/volatile/writable_code/sockets/new_code)
        v[0] = 1.0
        v[1] = 1.0
        v[4] = 1.0
        v[9] = clamp01(probe_rng.gauss(0.85, 0.06))
        v[11] = 1.0
        attack_probes.append(v)

    # Baseline metrics before DoS
    _, _, thresh_before, _ = m.observe(gen_benign_process(rng, "editor_cli"), False, "balanced")
    hits_before = sum(1 for p in attack_probes if m.observe(p, False, "balanced")[0])
    tpr_before = hits_before / len(attack_probes)
    var_before = m.variance

    # Variance-inflation DoS loop:
    # Alternate a quiet benign vector (near-zero residual) with an adaptive spiky benign-like
    # vector calibrated via binary search to sit just below the current threshold (0.94 * threshold),
    # maximizing variance inflation without tripping the outlier gate.
    calm = [0.0, 0.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.18, 0.12, 0.05, 0.18, 0.0]
    spike_dir = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    for step in range(400):
        if step % 2 == 0:
            m.observe(calm, True, "balanced")
        else:
            # Find highest interpolation scale s in [0, 1] whose loss stays just under threshold
            lo, hi = 0.0, 1.0
            best_vec = calm
            for _ in range(12):
                mid = 0.5 * (lo + hi)
                cand = [clamp01((1.0 - mid) * c + mid * d) for c, d in zip(calm, spike_dir)]
                novel, loss, thresh, _ = m.observe(cand, False, "balanced")
                if not novel and loss < 0.96 * thresh:
                    best_vec = cand
                    lo = mid
                else:
                    hi = mid
            m.observe(best_vec, True, "balanced")

    _, _, thresh_after, _ = m.observe(calm, False, "balanced")
    hits_after = sum(1 for p in attack_probes if m.observe(p, False, "balanced")[0])
    tpr_after = hits_after / len(attack_probes)
    var_after = m.variance
    inflation_ratio = thresh_after / max(thresh_before, 1e-9)

    return {
        "attack": "variance_inflation_dos",
        "variance_before": round(var_before, 6),
        "variance_after": round(var_after, 6),
        "threshold_before": round(thresh_before, 6),
        "threshold_after": round(thresh_after, 6),
        "threshold_inflation_ratio": round(inflation_ratio, 4),
        "tpr_before": round(tpr_before, 4),
        "tpr_after": round(tpr_after, 4),
        "tpr_drop": round(tpr_before - tpr_after, 4),
    }


def attack_4_calibration_and_stealth_evasion():
    """Attack 4: 500 Realistic Benign Vectors vs 100 Synthetic Attack Vectors (File + Process)."""
    rng = random.Random(4004)
    profile = a.Baseline()

    # Clean warm-up: 350 benign files + 350 benign processes
    m_file = profile.models["file"]
    m_proc = profile.models["process"]
    for _ in range(350):
        m_file.observe(gen_benign_file(rng), True, "balanced")
        m_proc.observe(gen_benign_process(rng), True, "balanced")
    m_file.age = float(a.MIN_AGE + 1)
    m_proc.age = float(a.MIN_AGE + 1)

    # Held-out evaluation set: 250 benign files + 250 benign processes = 500 benign
    benign_files = [gen_benign_file(rng) for _ in range(250)]
    benign_procs = [gen_benign_process(rng) for _ in range(250)]

    # 50 synthetic attack files + 50 synthetic attack processes = 100 attacks
    attack_files = [gen_attack_file(rng) for _ in range(50)]
    attack_procs = [gen_attack_process(rng) for _ in range(50)]

    fp_file = 0
    for v in benign_files:
        novel, _, _, _ = m_file.observe(v, False, "balanced", corroborated=a._corroborated_file(v))
        if novel:
            fp_file += 1
    fp_proc = 0
    for v in benign_procs:
        novel, _, _, _ = m_proc.observe(v, False, "balanced")
        if novel:
            fp_proc += 1

    tp_file = 0
    for v in attack_files:
        novel, _, _, _ = m_file.observe(v, False, "balanced", corroborated=a._corroborated_file(v))
        if novel:
            tp_file += 1
    tp_proc = 0
    for v in attack_procs:
        novel, _, _, _ = m_proc.observe(v, False, "balanced")
        if novel:
            tp_proc += 1

    total_benign = len(benign_files) + len(benign_procs)
    total_attacks = len(attack_files) + len(attack_procs)
    total_fp = fp_file + fp_proc
    total_tp = tp_file + tp_proc

    # Also test Stealth Evasion via subtle poisoning on Baseline.score (process model)
    # Followed by re-evaluating the 50 attack processes
    poison_rng = random.Random(4040)
    base_attack_proc_tp = tp_proc
    m_proc_poisoned = a.Model(copy.deepcopy(vars(m_proc)))
    # Slowly inject 300 adversarial stealthy process vectors (ramping features toward attack space)
    for step in range(300):
        alpha = min(1.0, (step + 1) / 300.0)
        b = gen_benign_process(poison_rng)
        att = gen_attack_process(poison_rng, "cred_egress")
        stealth = [clamp01((1.0 - alpha) * x + alpha * y) for x, y in zip(b, att)]
        m_proc_poisoned.observe(stealth, True, "balanced")
    post_poison_tp_proc = sum(1 for v in attack_procs if m_proc_poisoned.observe(v, False, "balanced")[0])

    return {
        "attack": "stealth_evasion_vs_benign_calibration",
        "benign_total": total_benign,
        "benign_fp_file": fp_file,
        "benign_fp_process": fp_proc,
        "benign_fp_total": total_fp,
        "benign_fpr": round(total_fp / total_benign, 4),
        "attack_total": total_attacks,
        "attack_tp_file": tp_file,
        "attack_tp_process": tp_proc,
        "attack_tp_total": total_tp,
        "attack_tpr": round(total_tp / total_attacks, 4),
        "file_tpr": round(tp_file / len(attack_files), 4),
        "process_tpr": round(tp_proc / len(attack_procs), 4),
        "process_tpr_before_stealth_poison": round(base_attack_proc_tp / len(attack_procs), 4),
        "process_tpr_after_stealth_poison": round(post_poison_tp_proc / len(attack_procs), 4),
        "stealth_evasion_tpr_drop": round((base_attack_proc_tp - post_poison_tp_proc) / len(attack_procs), 4),
    }


def run_suite():
    t0 = time.perf_counter()
    a1 = attack_1_threshold_saturation()
    a2 = attack_2_boiling_frog_poisoning()
    a3 = attack_3_variance_inflation_dos()
    a4 = attack_4_calibration_and_stealth_evasion()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "elapsed_ms": elapsed_ms,
        "attack_1_threshold_saturation": a1,
        "attack_2_boiling_frog_poisoning": a2,
        "attack_3_variance_inflation_dos": a3,
        "attack_4_calibration_and_stealth_evasion": a4,
    }


def main():
    parser = argparse.ArgumentParser(description="HearthAV adaptive.py Red-Team / Blue-Team Benchmark")
    parser.add_argument("--phase", choices=("before", "after"), required=True)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    results = run_suite()

    payload = {}
    if args.output.exists():
        try:
            payload = json.loads(args.output.read_text())
        except (OSError, json.JSONDecodeError):
            payload = {}

    payload["benchmark"] = "round_04_adaptive_ml"
    payload["division"] = "Adaptive ML Anti-Poisoning & Saturation-Blinding Defense (H14-H15)"
    payload[args.phase] = results

    if "before" in payload and "after" in payload:
        b = payload["before"]
        af = payload["after"]
        payload["comparison"] = {
            "attack_1_balanced_threshold_before": b["attack_1_threshold_saturation"]["balanced_threshold"],
            "attack_1_balanced_threshold_after": af["attack_1_threshold_saturation"]["balanced_threshold"],
            "attack_1_balanced_tpr_before": b["attack_1_threshold_saturation"]["balanced_tpr"],
            "attack_1_balanced_tpr_after": af["attack_1_threshold_saturation"]["balanced_tpr"],
            "attack_2_tpr_after_poison_before": b["attack_2_boiling_frog_poisoning"]["tpr_after"],
            "attack_2_tpr_after_poison_after": af["attack_2_boiling_frog_poisoning"]["tpr_after"],
            "attack_2_apt_loss_drop_pct_before": b["attack_2_boiling_frog_poisoning"]["apt_loss_drop_pct"],
            "attack_2_apt_loss_drop_pct_after": af["attack_2_boiling_frog_poisoning"]["apt_loss_drop_pct"],
            "attack_2_weight_drift_l2_before": b["attack_2_boiling_frog_poisoning"]["weight_drift_l2"],
            "attack_2_weight_drift_l2_after": af["attack_2_boiling_frog_poisoning"]["weight_drift_l2"],
            "attack_3_threshold_after_before": b["attack_3_variance_inflation_dos"]["threshold_after"],
            "attack_3_threshold_after_after": af["attack_3_variance_inflation_dos"]["threshold_after"],
            "attack_3_tpr_after_dos_before": b["attack_3_variance_inflation_dos"]["tpr_after"],
            "attack_3_tpr_after_dos_after": af["attack_3_variance_inflation_dos"]["tpr_after"],
            "attack_4_benign_fpr_before": b["attack_4_calibration_and_stealth_evasion"]["benign_fpr"],
            "attack_4_benign_fpr_after": af["attack_4_calibration_and_stealth_evasion"]["benign_fpr"],
            "attack_4_attack_tpr_before": b["attack_4_calibration_and_stealth_evasion"]["attack_tpr"],
            "attack_4_attack_tpr_after": af["attack_4_calibration_and_stealth_evasion"]["attack_tpr"],
            "attack_4_post_stealth_poison_tpr_before": b["attack_4_calibration_and_stealth_evasion"]["process_tpr_after_stealth_poison"],
            "attack_4_post_stealth_poison_tpr_after": af["attack_4_calibration_and_stealth_evasion"]["process_tpr_after_stealth_poison"],
        }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({args.phase: results}, indent=2))


if __name__ == "__main__":
    main()
