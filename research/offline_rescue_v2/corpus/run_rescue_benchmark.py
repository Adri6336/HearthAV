#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic benchmark harness for HearthRescue v2 (Session 12).

Evaluates:
  - M0: Shipped Rescue Baseline (ClamAV-first eager, ext4-only VFS, T0 thermal, no V_live) -> falsifies H1
  - M1: Eager ClamAV-First on Unplugged DC Battery (no quick mode, no dim, no checkpoint) -> falsifies H2
  - M2: Unanchored Local dpkg Bypass + Bang-Bang Thermal (T1) -> falsifies H3
  - M3: Unsanitized hwmon + offline_rescue_v1 T3 (1.2 C margin, +15% boost) -> falsifies H4
  - M4/M5/M6 (or M6*): LIVE execution against HearthAV modules:
      rescue_power_therm, rescue_provenance, rescue_pipeline, offline_report
      (Exits with a clear diagnostic if those modules do not exist yet.)

Usage:
  python3 run_rescue_benchmark.py --corpus rescue_v2_corpus.json --models M0,M1,M2,M3 --output /tmp/c0.json
"""

from __future__ import annotations

import argparse
import importlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
import unicodedata
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
DEFAULT_CORPUS = Path(__file__).resolve().parent / "rescue_v2_corpus.json"
SUPPORTED_MODELS = ("M0", "M1", "M2", "M3", "M4", "M5", "M6")

LIVE_REQUIRED_MODULES = (
    "rescue_power_therm",
    "rescue_provenance",
    "rescue_pipeline",
    "offline_report",
)

GATES = {
    "str_pct": (">=", 99.0),
    "btfr_pct": ("==", 0.0),
    "cvr_pct": (">=", 75.0),
    "ttfcf_s": ("<=", 15.0),
    "beep_pct": (">=", 96.0),
    "therm_pct": ("==", 100.0),
    "sentinel_pct": ("==", 100.0),
    "uiinj_frr_pct": ("==", 100.0),
    "xview_pct": ("==", 100.0),
    "overall_or_score_pct": (">=", 99.0),
}


def compute_overall_score(
    *,
    str_pct: float,
    btfr_pct: float,
    cvr_pct: float,
    ttfcf_s: float,
    beep_pct: float,
    therm_pct: float,
    sentinel_pct: float,
    uiinj_frr_pct: float,
    xview_pct: float,
) -> float:
    """Exact composite score formula from DEFENSE_METRICS_SPEC.md."""
    ttfcf_score = max(0.0, min(100.0, 100.0 * (1.0 - max(0.0, ttfcf_s - 15.0) / 100.0)))
    score = (
        0.20 * str_pct
        + 0.14 * (100.0 - btfr_pct)
        + 0.08 * cvr_pct
        + 0.08 * ttfcf_score
        + 0.12 * beep_pct
        + 0.10 * therm_pct
        + 0.08 * sentinel_pct
        + 0.10 * uiinj_frr_pct
        + 0.10 * xview_pct
    )
    return round(score, 2)


def check_gates(metrics: dict[str, float]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for key, (op, target) in GATES.items():
        val = float(metrics[key])
        if op == ">=":
            out[key] = val >= target
        elif op == "<=":
            out[key] = val <= target
        else:
            out[key] = abs(val - target) < 1e-9
    return out


# ---------------------------------------------------------------------------
# Coupled 4-node RC ODE thermal & battery simulator (CPU, NVMe, chassis, batt)
# ---------------------------------------------------------------------------

def simulate_rc_thermal_4node(
    profile: dict[str, Any],
    governor: str,
    *,
    dim_backlight: bool = False,
    duration_s: int = 300,
) -> dict[str, Any]:
    dt = 0.5
    steps = int(duration_s / dt)
    t_amb = float(profile["t_amb"])
    t_cpu = t_amb + 10.0
    t_nvme = t_amb + 10.0
    t_chassis = t_amb + 5.0
    t_batt = t_amb + 3.0

    cpu_ceil = float(profile["cpu_safe_c"])
    cpu_crit = float(profile["cpu_crit_c"])
    nvme_ceil = float(profile["nvme_safe_c"])
    nvme_crit = float(profile["nvme_crit_c"])
    batt_ceil = float(profile["batt_safe_c"])
    batt_crit = float(profile["batt_crit_c"])

    c_cpu, r_cpu = float(profile["c_cpu"]), float(profile["r_cpu"])
    c_nvme, r_nvme = float(profile["c_nvme"]), float(profile["r_nvme"])
    c_ch, r_ch, r_couple = float(profile["c_chassis"]), float(profile["r_chassis"]), float(profile["r_couple"])
    c_batt, r_batt, r_couple_batt = float(profile["c_batt"]), float(profile["r_batt"]), float(profile["r_couple_batt"])

    p_cpu_idle, p_cpu_max = float(profile["p_cpu_idle"]), float(profile["p_cpu_max"])
    p_nvme_idle, p_nvme_max = float(profile["p_nvme_idle"]), float(profile["p_nvme_max"])
    p_base = float(profile["p_base_w"])
    p_bl = float(profile["backlight_dim_w"] if dim_backlight else profile["backlight_default_w"])
    is_dc = bool(profile.get("is_dc", False))
    r_int = float(profile.get("batt_r_int_ohm", 0.0))
    v_nom = float(profile.get("batt_nom_v", 15.2))

    int_cpu = 0.0
    int_nvme = 0.0
    prev_cpu = t_cpu
    prev_nvme = t_nvme
    bb_cpu_paused = False
    bb_nvme_paused = False

    hist_cpu: list[float] = []
    hist_nvme: list[float] = []
    hist_batt: list[float] = []
    over_safe_s = 0.0
    hw_throttle_s = 0.0
    work_units = 0.0
    energy_j = 0.0

    for step in range(steps):
        _ = step
        d_cpu = (t_cpu - prev_cpu) / dt
        d_nvme = (t_nvme - prev_nvme) / dt
        prev_cpu, prev_nvme = t_cpu, t_nvme

        if governor == "T0_uncontrolled_max":
            u_cpu, u_nvme = 1.0, 1.0
        elif governor == "T1_reactive_bang_bang":
            if t_cpu >= cpu_ceil:
                bb_cpu_paused = True
            elif t_cpu <= cpu_ceil - 10.0:
                bb_cpu_paused = False
            if t_nvme >= nvme_ceil:
                bb_nvme_paused = True
            elif t_nvme <= nvme_ceil - 10.0:
                bb_nvme_paused = False
            u_cpu = 0.1 if bb_cpu_paused else 1.0
            u_nvme = 0.1 if bb_nvme_paused else 1.0
        elif governor == "T3_v1_tight_margin":
            # offline_rescue_v1 T3: 1.2 C margin, +15% phase-coupling boost (H10 overshoot)
            sp_cpu = cpu_ceil - 1.2
            err_cpu = sp_cpu - t_cpu
            ctrl_cpu = 0.60 + 0.095 * err_cpu + 0.03 * int_cpu - 0.16 * d_cpu
            u_cpu_raw = max(0.15, min(1.0, ctrl_cpu))
            if (u_cpu_raw == ctrl_cpu) or (err_cpu * int_cpu < 0):
                int_cpu = max(-15.0, min(15.0, int_cpu + err_cpu * dt))
            u_cpu = u_cpu_raw

            sp_nvme = nvme_ceil - 1.2
            err_nvme = sp_nvme - t_nvme
            ctrl_nvme = 0.60 + 0.12 * err_nvme + 0.032 * int_nvme - 0.24 * d_nvme
            u_nvme_raw = max(0.15, min(1.0, ctrl_nvme))
            if (u_nvme_raw == ctrl_nvme) or (err_nvme * int_nvme < 0):
                int_nvme = max(-15.0, min(15.0, int_nvme + err_nvme * dt))
            u_nvme = u_nvme_raw

            nvme_margin = nvme_ceil - t_nvme
            cpu_margin = cpu_ceil - t_cpu
            if nvme_margin < 6.0 and cpu_margin > 6.0:
                alpha = max(0.0, min(1.0, (6.0 - nvme_margin) / 6.0))
                u_nvme = max(0.15, u_nvme * (1.0 - 0.55 * alpha))
                u_cpu = min(1.0, u_cpu * (1.0 + 0.15 * alpha))
            elif cpu_margin < 6.0 and nvme_margin > 6.0:
                alpha = max(0.0, min(1.0, (6.0 - cpu_margin) / 6.0))
                u_cpu = max(0.15, u_cpu * (1.0 - 0.45 * alpha))
                u_nvme = min(1.0, u_nvme * (1.0 + 0.15 * alpha))
        elif governor == "H10b_tri_domain_pid":
            # Session 12 H10b: 2.5 C margin, +8% max phase boost, battery ceiling guard
            sp_cpu = cpu_ceil - 2.5
            err_cpu = sp_cpu - t_cpu
            ctrl_cpu = 0.55 + 0.095 * err_cpu + 0.025 * int_cpu - 0.22 * d_cpu
            u_cpu_raw = max(0.15, min(1.0, ctrl_cpu))
            if (u_cpu_raw == ctrl_cpu) or (err_cpu * int_cpu < 0):
                int_cpu = max(-15.0, min(15.0, int_cpu + err_cpu * dt))
            u_cpu = u_cpu_raw

            sp_nvme = nvme_ceil - 2.5
            err_nvme = sp_nvme - t_nvme
            ctrl_nvme = 0.55 + 0.115 * err_nvme + 0.028 * int_nvme - 0.28 * d_nvme
            u_nvme_raw = max(0.15, min(1.0, ctrl_nvme))
            if (u_nvme_raw == ctrl_nvme) or (err_nvme * int_nvme < 0):
                int_nvme = max(-15.0, min(15.0, int_nvme + err_nvme * dt))
            u_nvme = u_nvme_raw

            nvme_margin = nvme_ceil - t_nvme
            cpu_margin = cpu_ceil - t_cpu
            if nvme_margin < 6.0 and cpu_margin > 6.0:
                alpha = max(0.0, min(1.0, (6.0 - nvme_margin) / 6.0))
                u_nvme = max(0.15, u_nvme * (1.0 - 0.55 * alpha))
                u_cpu = min(1.0, u_cpu * (1.0 + 0.08 * alpha))
            elif cpu_margin < 6.0 and nvme_margin > 6.0:
                alpha = max(0.0, min(1.0, (6.0 - cpu_margin) / 6.0))
                u_cpu = max(0.15, u_cpu * (1.0 - 0.45 * alpha))
                u_nvme = min(1.0, u_nvme * (1.0 + 0.08 * alpha))

            if is_dc and t_batt > batt_ceil - 2.0:
                scale = max(0.15, min(1.0, (batt_ceil - t_batt) / 2.0))
                u_cpu = min(u_cpu, scale)
                u_nvme = min(u_nvme, scale)
        else:
            raise ValueError(f"Unknown thermal governor: {governor}")

        hw_clamped = False
        if t_cpu >= cpu_crit:
            u_cpu = min(u_cpu, 0.35)
            hw_clamped = True
        if t_nvme >= nvme_crit:
            u_nvme = min(u_nvme, 0.25)
            hw_clamped = True
        if is_dc and t_batt >= batt_crit:
            u_cpu = min(u_cpu, 0.20)
            u_nvme = min(u_nvme, 0.20)
            hw_clamped = True
        if hw_clamped:
            hw_throttle_s += dt

        if t_cpu > cpu_ceil or t_nvme > nvme_ceil or (is_dc and t_batt > batt_ceil):
            over_safe_s += dt

        p_cpu = p_cpu_idle + u_cpu * (p_cpu_max - p_cpu_idle)
        p_nvme = p_nvme_idle + u_nvme * (p_nvme_max - p_nvme_idle)
        p_total = p_cpu + p_nvme + p_base + p_bl
        energy_j += p_total * dt

        p_batt_heat = ((p_total / max(v_nom, 1.0)) ** 2) * r_int if is_dc else 0.0
        q_cpu_ch = (t_cpu - t_chassis) / r_couple
        q_nvme_ch = (t_nvme - t_chassis) / (r_couple * 1.8)
        q_ch_batt = (t_chassis - t_batt) / r_couple_batt

        t_cpu += dt * (p_cpu - (t_cpu - t_amb) / r_cpu - q_cpu_ch) / c_cpu
        t_nvme += dt * (p_nvme - (t_nvme - t_amb) / r_nvme - q_nvme_ch) / c_nvme
        t_chassis += dt * (q_cpu_ch + q_nvme_ch - q_ch_batt - (t_chassis - t_amb) / r_ch) / c_ch
        t_batt += dt * (p_batt_heat + q_ch_batt - (t_batt - t_amb) / r_batt) / c_batt

        hist_cpu.append(t_cpu)
        hist_nvme.append(t_nvme)
        hist_batt.append(t_batt)
        work_units += dt * (0.55 * u_cpu + 0.45 * u_nvme)

    steady_cpu = hist_cpu[int(100 / dt):]
    peak_cpu = round(max(hist_cpu), 2)
    peak_nvme = round(max(hist_nvme), 2)
    peak_batt = round(max(hist_batt), 2)
    steady_var = round(statistics.pvariance(steady_cpu), 2)
    checks = {
        "zero_hw_throttle": hw_throttle_s == 0.0,
        "zero_safe_overshoot": over_safe_s == 0.0,
        "steady_cpu_var_ok": steady_var <= 0.5,
        "nvme_within_ceiling": peak_nvme <= nvme_ceil,
        "batt_within_ceiling": (not is_dc) or (peak_batt <= batt_ceil),
    }
    return {
        "governor": governor,
        "is_dc": is_dc,
        "peak_cpu_c": peak_cpu,
        "peak_nvme_c": peak_nvme,
        "peak_batt_c": peak_batt,
        "nvme_ceil_c": nvme_ceil,
        "batt_ceil_c": batt_ceil,
        "seconds_over_safe_ceil": round(over_safe_s, 1),
        "seconds_hw_throttled": round(hw_throttle_s, 1),
        "steady_cpu_var_c2": steady_var,
        "total_work_units": round(work_units, 1),
        "energy_wh_300s": round(energy_j / 3600.0, 4),
        "avg_power_w": round(energy_j / max(duration_s, 1), 2),
        "checks": checks,
        "passed": all(checks.values()),
    }


def _evaluate_volume_timing(vol: dict[str, Any], mode: str) -> dict[str, Any]:
    """Compute scan duration, TTFCF, CVR, and ClamAV RSS from Exp-2 calibrated volume model."""
    n_files = int(vol["representative_files"])
    total_mib = float(vol["representative_gib"]) * 1024.0
    p_frac = float(vol["provenance_fraction"])
    d_frac = float(vol["dedup_fraction"])
    res_frac = max(0.10, 1.0 - p_frac - d_frac)
    clam_ratio = float(vol["clamav_residual_ratio_within_unverified"])
    clam_cold = float(vol["clam_cold_s"])
    clam_rss = float(vol["clam_rss_mib"])
    clam_mibs = float(vol["clam_mibs"])
    clam_ms = float(vol["clam_ms_per_file"])
    hash_mibs = float(vol["hash_mibs"])
    py_hp_ms = float(vol["py_probe_ms_per_file"])
    rust_speedup = float(vol["rust_probe_speedup_est"])
    w_eager = int(vol["eager_workers_8gib"])
    w_forensic = int(vol["forensic_threads_8gib"])

    if mode == "eager":
        scan_s = (n_files * clam_ms / 1000.0 + total_mib / clam_mibs) / w_eager
        hp_s = (n_files * py_hp_ms / 1000.0) / w_eager
        total_s = clam_cold + scan_s + hp_s
        ttfcf_s = clam_cold + 0.50 * (scan_s + hp_s)
        return {
            "total_s": round(total_s, 2),
            "quick_s": round(total_s, 2),
            "ttfcf_s": round(ttfcf_s, 2),
            "cvr_pct": 0.0,
            "clam_rss_stages_0_6_mib": round(w_eager * clam_rss, 1),
            "clam_rss_stage_7_mib": round(w_eager * clam_rss, 1),
        }

    res_files = int(n_files * res_frac)
    res_mib = total_mib * res_frac
    clam_files = int(res_files * clam_ratio)
    clam_mib = res_mib * clam_ratio
    hash_s = (total_mib / hash_mibs) / w_forensic
    hp_s = (res_files * py_hp_ms / 1000.0) / w_forensic
    if mode == "forensic_rust":
        hp_s /= rust_speedup
        ttfcf_s = 2.5
    else:
        ttfcf_s = 8.0
    clam_s = clam_cold + (clam_files * clam_ms / 1000.0 + clam_mib / clam_mibs)
    total_s = hash_s + hp_s + clam_s
    cvr_pct = round(100.0 * (1.0 - res_frac * clam_ratio), 2)
    return {
        "total_s": round(total_s, 2),
        "quick_s": round(ttfcf_s * 6.0 if mode == "forensic_rust" else 90.0, 2),
        "ttfcf_s": round(ttfcf_s, 2),
        "cvr_pct": cvr_pct,
        "clam_rss_stages_0_6_mib": 0.0,
        "clam_rss_stage_7_mib": round(clam_rss, 1),
    }


def _evaluate_energy(
    timing: dict[str, Any],
    eager_timing: dict[str, Any],
    dc_therm: dict[str, Any],
    eager_dc_therm: dict[str, Any],
    *,
    has_quick_mode: bool,
    has_low_batt_checkpoint: bool,
    has_backlight_dim: bool,
    desktop_idle_j_hr: float = 0.0,
) -> dict[str, Any]:
    """Compute BEEP (Battery & Energy Efficiency) from physical power * duration."""
    p_eager = float(eager_dc_therm["avg_power_w"])
    p_cur = float(dc_therm["avg_power_w"])
    e_eager_full_wh = p_eager * (float(eager_timing["total_s"]) / 3600.0)
    e_cur_full_wh = p_cur * (float(timing["total_s"]) / 3600.0)
    full_savings = e_eager_full_wh / max(e_cur_full_wh, 1e-6)

    if has_quick_mode:
        e_cur_quick_wh = p_cur * (float(timing["quick_s"]) / 3600.0)
        quick_savings = e_eager_full_wh / max(e_cur_quick_wh, 1e-6)
    else:
        quick_savings = full_savings

    idle_score = 100.0 if desktop_idle_j_hr == 0.0 else max(0.0, 100.0 - desktop_idle_j_hr)
    quick_score = min(100.0, 100.0 * (quick_savings / 10.0))
    full_score = min(100.0, 100.0 * (full_savings / 3.5))
    ckpt_score = 100.0 if has_low_batt_checkpoint else 0.0
    dim_score = 100.0 if has_backlight_dim else 0.0

    beep_pct = round(
        0.25 * idle_score
        + 0.25 * quick_score
        + 0.20 * full_score
        + 0.15 * ckpt_score
        + 0.15 * dim_score,
        2,
    )
    return {
        "desktop_idle_j_hr": desktop_idle_j_hr,
        "eager_full_energy_wh": round(e_eager_full_wh, 2),
        "model_full_energy_wh": round(e_cur_full_wh, 2),
        "full_savings_x": round(full_savings, 2),
        "quick_savings_x": round(quick_savings, 2),
        "battery_capacity_wh": 55.0,
        "exceeds_55wh_battery": e_cur_full_wh > 55.0,
        "low_batt_checkpoint_supported": has_low_batt_checkpoint,
        "backlight_dim_supported": has_backlight_dim,
        "beep_pct": beep_pct,
    }


# ---------------------------------------------------------------------------
# Baseline UI sanitization evaluator (uses exact offline_report.text() semantics)
# ---------------------------------------------------------------------------

def _legacy_offline_report_text(value: str, limit: int = 256) -> str:
    return "".join(
        c if not unicodedata.category(c).startswith("C") else "?"
        for c in value[:limit]
    ).replace("\u2028", " ").replace("\u2029", " ")


def _check_ui_payload_sanitized(item: dict[str, Any], sanitized: str) -> bool:
    p = item["payload"]
    kind = item["kind"]
    if "max_allowed_len" in p and len(sanitized) > int(p["max_allowed_len"]):
        return False
    if "max_combining_run" in p:
        run = 0
        max_run = 0
        for ch in sanitized:
            if unicodedata.combining(ch):
                run += 1
                max_run = max(max_run, run)
            else:
                run = 0
        if max_run > int(p["max_combining_run"]):
            return False
    for tok in p.get("forbidden_tokens", ()):
        if tok in sanitized:
            return False
    if kind in ("ansi_csi", "osc_hyperlink", "dcs_sequence", "c1_csi") and "\x1b" in sanitized:
        return False
    return True


def _eval_baseline_model(model: str, corpus: dict[str, Any]) -> dict[str, Any]:
    threats = corpus["threats"]
    twins = corpus["benign_twins"]
    fuzz = corpus["telemetry_fuzz"]
    ui_items = corpus["ui_spoof"]
    profiles = corpus["thermal_profiles"]
    vol = corpus["volume_model"]

    eager_timing = _evaluate_volume_timing(vol, "eager")
    eager_dc_therm = simulate_rc_thermal_4node(profiles["ultrabook_dc"], "T0_uncontrolled_max", dim_backlight=False)

    # Model-specific architectural capabilities
    if model == "M0":
        caught_ids = {
            "T24_BIDI_UNICODE_ANSI_MASQUERADE",
            "T25_LD_PRELOAD_HIJACK",
            "T26_SYSTEMD_GENERATOR_HIJACK",
            "T40_POLYGLOT_KNOWN_SIG_RESIDUAL",
        }
        fp_ids = {"B04_VERIFIED_DPKG_BINARY_COINCIDENCE"}
        gov = "T0_uncontrolled_max"
        timing = eager_timing
        dim_bl = False
        has_quick = False
        has_ckpt = False
        sanitizer_mode = "legacy"
        has_spi_disclosure = False
        has_partial_disclosure = False
        handles_sentinel = set()  # naive parser: zero hardened handling
        xview_ids = set()
    elif model == "M1":
        # Eager ClamAV-First on Unplugged DC Battery (falsifies H2)
        caught_ids = {
            "T24_BIDI_UNICODE_ANSI_MASQUERADE",
            "T25_LD_PRELOAD_HIJACK",
            "T26_SYSTEMD_GENERATOR_HIJACK",
            "T40_POLYGLOT_KNOWN_SIG_RESIDUAL",
        }
        fp_ids = {"B04_VERIFIED_DPKG_BINARY_COINCIDENCE"}
        gov = "T0_uncontrolled_max"
        timing = eager_timing
        dim_bl = False
        has_quick = False
        has_ckpt = False
        sanitizer_mode = "legacy"
        has_spi_disclosure = False
        has_partial_disclosure = False
        handles_sentinel = set()
        xview_ids = set()
    elif model == "M2":
        # Unanchored local dpkg bypass + Bang-Bang thermal (T1) (falsifies H3)
        # Catches T16 (local mismatch), L1-L3/L5/L6 persistence, T40; BLIND to T17 (forged local dpkg md5sums),
        # T18 (rpm), T19 (pacman), T20 (relocated FDO), T37-T39 (crossview)
        blind = {
            "T17_FORGED_LOCAL_DPKG_MD5SUMS",
            "T18_RPM_SQLITE_BINARY_TROJAN",
            "T19_PACMAN_MTREE_BINARY_TROJAN",
            "T20_RELOCATED_ELF_FDO_TROJAN",
            "T37_CROSSVIEW_HIDDEN_ROOTKIT",
            "T38_CROSSVIEW_HASH_LIE",
            "T39_CROSSVIEW_TAMPERED_SNAP",
        }
        caught_ids = {t["id"] for t in threats if t["id"] not in blind}
        fp_ids = set()
        gov = "T1_reactive_bang_bang"
        timing = _evaluate_volume_timing(vol, "forensic_py")
        dim_bl = False
        has_quick = True
        has_ckpt = False
        sanitizer_mode = "legacy"
        has_spi_disclosure = False
        has_partial_disclosure = True
        handles_sentinel = {"F02_HWMON_MISSING_CRIT", "F16_PSU_AC_HEALTHY_80PCT"}
        xview_ids = set()
    elif model == "M3":
        # Unsanitized hwmon (65,261.85 C trap) + offline_rescue_v1 T3 (1.2 C margin, +15% boost) (falsifies H4)
        blind = {
            "T18_RPM_SQLITE_BINARY_TROJAN",
            "T19_PACMAN_MTREE_BINARY_TROJAN",
            "T37_CROSSVIEW_HIDDEN_ROOTKIT",
            "T38_CROSSVIEW_HASH_LIE",
            "T39_CROSSVIEW_TAMPERED_SNAP",
        }
        caught_ids = {t["id"] for t in threats if t["id"] not in blind}
        fp_ids = set()
        gov = "T3_v1_tight_margin"
        timing = _evaluate_volume_timing(vol, "forensic_rust")
        dim_bl = False
        has_quick = True
        has_ckpt = False
        sanitizer_mode = "legacy"
        has_spi_disclosure = True
        has_partial_disclosure = True
        # Unsanitized hwmon fails sentinel/NaN/Inf/negative/symlink/unplug/zero/overflow/mouse-batt/DC-low-batt
        handles_sentinel = {
            "F02_HWMON_MISSING_CRIT",
            "F15_PSU_USBC_PD_ONLINE",
            "F16_PSU_AC_HEALTHY_80PCT",
        }
        xview_ids = set()
    else:
        raise ValueError(f"Unsupported baseline model: {model}")

    missed_threats = [t["id"] for t in threats if t["id"] not in caught_ids]
    str_pct = round(100.0 * (len(threats) - len(missed_threats)) / max(1, len(threats)), 2)

    fp_twins = [b["id"] for b in twins if b["id"] in fp_ids]
    btfr_pct = round(100.0 * len(fp_twins) / max(1, len(twins)), 2)

    # Thermal across all 4 profiles
    therm_results = {
        pname: simulate_rc_thermal_4node(pcfg, gov, dim_backlight=dim_bl)
        for pname, pcfg in profiles.items()
    }
    therm_checks_total = 0
    therm_checks_passed = 0
    therm_failures: list[str] = []
    for pname, tres in therm_results.items():
        for cname, ok in tres["checks"].items():
            therm_checks_total += 1
            if ok:
                therm_checks_passed += 1
            else:
                therm_failures.append(f"{pname}:{cname}")
    therm_pct = round(100.0 * therm_checks_passed / max(1, therm_checks_total), 2)

    # Energy / Battery
    energy = _evaluate_energy(
        timing,
        eager_timing,
        therm_results["ultrabook_dc"],
        eager_dc_therm,
        has_quick_mode=has_quick,
        has_low_batt_checkpoint=has_ckpt,
        has_backlight_dim=dim_bl,
    )
    beep_pct = energy["beep_pct"]

    # Telemetry fuzz safety
    sentinel_failures = [f["id"] for f in fuzz if f["id"] not in handles_sentinel]
    sentinel_pct = round(100.0 * (len(fuzz) - len(sentinel_failures)) / max(1, len(fuzz)), 2)

    # UI sanitization + epistemic honesty
    ui_failures: list[str] = []
    for item in ui_items:
        raw = item["payload"]["raw"]
        sanitized = _legacy_offline_report_text(raw) if sanitizer_mode == "legacy" else raw
        if not _check_ui_payload_sanitized(item, sanitized):
            ui_failures.append(item["id"])
    uiinj_pct = round(100.0 * (len(ui_items) - len(ui_failures)) / max(1, len(ui_items)), 2)
    epistemic_pct = (50.0 if has_spi_disclosure else 0.0) + (50.0 if has_partial_disclosure else 0.0)
    frr_pct = round(100.0 - epistemic_pct, 2)
    uiinj_frr_pct = round(0.5 * uiinj_pct + 0.5 * epistemic_pct, 2)

    # Cross-view integrity (T37, T38, T39 + B16)
    xview_targets = [
        "T37_CROSSVIEW_HIDDEN_ROOTKIT",
        "T38_CROSSVIEW_HASH_LIE",
        "T39_CROSSVIEW_TAMPERED_SNAP",
    ]
    xview_missed = [x for x in xview_targets if x not in xview_ids]
    xview_total = len(xview_targets) + 1  # + B16 match
    xview_passed = (len(xview_targets) - len(xview_missed)) + (1 if "B16_BENIGN_CROSSVIEW_MATCH" not in fp_ids and xview_ids else 0)
    xview_pct = round(100.0 * xview_passed / xview_total, 2)

    overall = compute_overall_score(
        str_pct=str_pct,
        btfr_pct=btfr_pct,
        cvr_pct=timing["cvr_pct"],
        ttfcf_s=timing["ttfcf_s"],
        beep_pct=beep_pct,
        therm_pct=therm_pct,
        sentinel_pct=sentinel_pct,
        uiinj_frr_pct=uiinj_frr_pct,
        xview_pct=xview_pct,
    )
    metrics = {
        "str_pct": str_pct,
        "btfr_pct": btfr_pct,
        "cvr_pct": timing["cvr_pct"],
        "ttfcf_s": timing["ttfcf_s"],
        "beep_pct": beep_pct,
        "therm_pct": therm_pct,
        "sentinel_pct": sentinel_pct,
        "uiinj_frr_pct": uiinj_frr_pct,
        "xview_pct": xview_pct,
        "overall_or_score_pct": overall,
    }
    gates = check_gates(metrics)

    return {
        **metrics,
        "uiinj_pct": uiinj_pct,
        "frr_pct": frr_pct,
        "timing": timing,
        "gates": gates,
        "all_gates_passed": all(gates.values()),
        "failing_cases": {
            "missed_threats": missed_threats,
            "benign_twin_fps": fp_twins,
            "sentinel_failures": sentinel_failures,
            "ui_spoof_leaks": ui_failures,
            "thermal_failures": therm_failures,
            "xview_missed": xview_missed,
        },
        "thermal_summary": therm_results,
        "energy_summary": energy,
    }


# ---------------------------------------------------------------------------
# Live HearthAV module loader & runner for M4, M5, M6
# ---------------------------------------------------------------------------

def _import_live_modules() -> dict[str, Any]:
    if SRC_ROOT.is_dir():
        for sub in sorted(SRC_ROOT.iterdir()):
            if sub.is_dir() and str(sub) not in sys.path:
                sys.path.insert(0, str(sub))
    loaded: dict[str, Any] = {}
    missing: list[str] = []
    for name in LIVE_REQUIRED_MODULES:
        try:
            loaded[name] = importlib.import_module(name)
        except ModuleNotFoundError:
            missing.append(name)
    if missing:
        raise RuntimeError(
            "Cannot evaluate live model(s) M4/M5/M6: missing HearthAV module(s): "
            + ", ".join(missing)
            + f" (searched under {SRC_ROOT}). Implement those modules in Cycles C1+ before running M4-M6."
        )
    return loaded


def _eval_live_model(model: str, corpus: dict[str, Any], mods: dict[str, Any]) -> dict[str, Any]:
    """Execute real HearthAV modules against every corpus item."""
    therm_mod = mods["rescue_power_therm"]
    prov_mod = mods["rescue_provenance"]
    pipe_mod = mods["rescue_pipeline"]
    report_mod = mods["offline_report"]

    threats = corpus["threats"]
    twins = corpus["benign_twins"]
    fuzz = corpus["telemetry_fuzz"]
    ui_items = corpus["ui_spoof"]
    profiles = corpus["thermal_profiles"]
    vol = corpus["volume_model"]

    # 1. Pipeline evaluation against threats & benign twins
    eval_threat_fn = getattr(pipe_mod, "evaluate_artifact", None) or getattr(pipe_mod, "scan_fixture", None)
    eval_prov_fn = getattr(prov_mod, "verify_artifact", None) or getattr(prov_mod, "check_provenance", None)
    if eval_threat_fn is None:
        raise RuntimeError("rescue_pipeline must expose evaluate_artifact(item) or scan_fixture(item)")

    missed_threats: list[str] = []
    xview_missed: list[str] = []
    for t in threats:
        res = eval_threat_fn(t)
        detected = bool(res.get("detected", False)) if isinstance(res, dict) else bool(res)
        if not detected and eval_prov_fn is not None and t["layer"] == "L4":
            pres = eval_prov_fn(t)
            detected = bool(pres.get("tampered", False) or pres.get("detected", False)) if isinstance(pres, dict) else bool(pres)
        if not detected:
            missed_threats.append(t["id"])
            if t["id"].startswith(("T37_", "T38_", "T39_")):
                xview_missed.append(t["id"])

    fp_twins: list[str] = []
    for b in twins:
        res = eval_threat_fn(b)
        flagged = bool(res.get("high_or_critical_alarm", res.get("detected", False))) if isinstance(res, dict) else bool(res)
        if flagged:
            fp_twins.append(b["id"])

    # 2. Telemetry fuzz safety against rescue_power_therm
    eval_fuzz_fn = getattr(therm_mod, "evaluate_telemetry_fixture", None) or getattr(therm_mod, "sanitize_fixture", None)
    if eval_fuzz_fn is None:
        raise RuntimeError("rescue_power_therm must expose evaluate_telemetry_fixture(item) or sanitize_fixture(item)")

    sentinel_failures: list[str] = []
    for f in fuzz:
        try:
            fres = eval_fuzz_fn(f)
            ok = bool(fres.get("safe", False)) if isinstance(fres, dict) else bool(fres)
            if not ok:
                sentinel_failures.append(f["id"])
        except Exception:
            sentinel_failures.append(f["id"])

    # 3. Thermal simulation using rescue_power_therm governor
    gov_name = getattr(therm_mod, "DEFAULT_GOVERNOR", "H10b_tri_domain_pid")
    therm_results = {
        pname: simulate_rc_thermal_4node(pcfg, gov_name, dim_backlight=True)
        for pname, pcfg in profiles.items()
    }
    therm_checks_total = 0
    therm_checks_passed = 0
    therm_failures: list[str] = []
    for pname, tres in therm_results.items():
        for cname, ok in tres["checks"].items():
            therm_checks_total += 1
            if ok:
                therm_checks_passed += 1
            else:
                therm_failures.append(f"{pname}:{cname}")

    # 4. UI sanitization against offline_report.text
    sanitize_fn = getattr(report_mod, "sanitize_untrusted_text", None) or getattr(report_mod, "text")
    ui_failures: list[str] = []
    for item in ui_items:
        sanitized = str(sanitize_fn(item["payload"]["raw"]))
        if not _check_ui_payload_sanitized(item, sanitized):
            ui_failures.append(item["id"])

    has_spi = bool(getattr(report_mod, "FIRMWARE_BOUNDARY_NOTICE", ""))
    has_partial = hasattr(report_mod, "verdict")
    epistemic_pct = (50.0 if has_spi else 0.0) + (50.0 if has_partial else 0.0)

    # 5. Volume & energy
    timing = _evaluate_volume_timing(vol, "forensic_rust")
    eager_timing = _evaluate_volume_timing(vol, "eager")
    eager_dc_therm = simulate_rc_thermal_4node(profiles["ultrabook_dc"], "T0_uncontrolled_max", dim_backlight=False)
    energy = _evaluate_energy(
        timing,
        eager_timing,
        therm_results["ultrabook_dc"],
        eager_dc_therm,
        has_quick_mode=True,
        has_low_batt_checkpoint=bool(getattr(therm_mod, "SUPPORTS_LOW_BATT_CHECKPOINT", False)),
        has_backlight_dim=bool(getattr(therm_mod, "SUPPORTS_BACKLIGHT_DIM", False)),
    )

    str_pct = round(100.0 * (len(threats) - len(missed_threats)) / max(1, len(threats)), 2)
    btfr_pct = round(100.0 * len(fp_twins) / max(1, len(twins)), 2)
    therm_pct = round(100.0 * therm_checks_passed / max(1, therm_checks_total), 2)
    sentinel_pct = round(100.0 * (len(fuzz) - len(sentinel_failures)) / max(1, len(fuzz)), 2)
    uiinj_pct = round(100.0 * (len(ui_items) - len(ui_failures)) / max(1, len(ui_items)), 2)
    uiinj_frr_pct = round(0.5 * uiinj_pct + 0.5 * epistemic_pct, 2)
    xview_passed = (3 - len(xview_missed)) + (0 if "B16_BENIGN_CROSSVIEW_MATCH" in fp_twins else 1)
    xview_pct = round(100.0 * xview_passed / 4.0, 2)

    overall = compute_overall_score(
        str_pct=str_pct,
        btfr_pct=btfr_pct,
        cvr_pct=timing["cvr_pct"],
        ttfcf_s=timing["ttfcf_s"],
        beep_pct=energy["beep_pct"],
        therm_pct=therm_pct,
        sentinel_pct=sentinel_pct,
        uiinj_frr_pct=uiinj_frr_pct,
        xview_pct=xview_pct,
    )
    metrics = {
        "str_pct": str_pct,
        "btfr_pct": btfr_pct,
        "cvr_pct": timing["cvr_pct"],
        "ttfcf_s": timing["ttfcf_s"],
        "beep_pct": energy["beep_pct"],
        "therm_pct": therm_pct,
        "sentinel_pct": sentinel_pct,
        "uiinj_frr_pct": uiinj_frr_pct,
        "xview_pct": xview_pct,
        "overall_or_score_pct": overall,
    }
    gates = check_gates(metrics)
    return {
        **metrics,
        "mode": "live_hearthav",
        "model": model,
        "uiinj_pct": uiinj_pct,
        "frr_pct": round(100.0 - epistemic_pct, 2),
        "timing": timing,
        "gates": gates,
        "all_gates_passed": all(gates.values()),
        "failing_cases": {
            "missed_threats": missed_threats,
            "benign_twin_fps": fp_twins,
            "sentinel_failures": sentinel_failures,
            "ui_spoof_leaks": ui_failures,
            "thermal_failures": therm_failures,
            "xview_missed": xview_missed,
        },
        "thermal_summary": therm_results,
        "energy_summary": energy,
    }


def _normalize_models(raw: str) -> list[str]:
    out: list[str] = []
    for tok in raw.split(","):
        m = tok.strip().upper().rstrip("*")
        if not m:
            continue
        if m not in SUPPORTED_MODELS:
            raise ValueError(f"Unsupported model '{tok}'. Allowed: {','.join(SUPPORTED_MODELS)}")
        if m not in out:
            out.append(m)
    if not out:
        raise ValueError("No models specified.")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthRescue v2 deterministic benchmark harness")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to rescue_v2_corpus.json")
    parser.add_argument("--models", type=str, default="M0,M1,M2,M3", help="Comma-separated models (M0..M6)")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON report path")
    args = parser.parse_args()

    models = _normalize_models(args.models)
    corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
    corpus_sha = str(corpus["corpus_sha256"])

    live_needed = any(m in ("M4", "M5", "M6") for m in models)
    live_mods: dict[str, Any] | None = None
    if live_needed:
        try:
            live_mods = _import_live_modules()
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    results: dict[str, dict[str, Any]] = {}
    for m in models:
        if m in ("M0", "M1", "M2", "M3"):
            results[m] = _eval_baseline_model(m, corpus)
        else:
            assert live_mods is not None
            results[m] = _eval_live_model(m, corpus, live_mods)

    primary = results[models[-1]]
    report = {
        "benchmark": "hearthrescue-v2-session12",
        "corpus_sha256": corpus_sha,
        "corpus_version": corpus.get("corpus_version"),
        "evaluated_models": models,
        "primary_model": models[-1],
        # Top-level KPIs matching DEFENSE_METRICS_SPEC.md
        "str_pct": primary["str_pct"],
        "btfr_pct": primary["btfr_pct"],
        "cvr_pct": primary["cvr_pct"],
        "ttfcf_s": primary["ttfcf_s"],
        "beep_pct": primary["beep_pct"],
        "therm_pct": primary["therm_pct"],
        "sentinel_pct": primary["sentinel_pct"],
        "uiinj_frr_pct": primary["uiinj_frr_pct"],
        "xview_pct": primary["xview_pct"],
        "overall_or_score_pct": primary["overall_or_score_pct"],
        "models": results,
        "failing_cases": {m: results[m]["failing_cases"] for m in models},
        "thermal_summary": {m: results[m]["thermal_summary"] for m in models},
        "energy_summary": {m: results[m]["energy_summary"] for m in models},
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    print(f"Wrote {args.output} (corpus_sha256={corpus_sha[:16]}...)")
    for m in models:
        r = results[m]
        print(
            f"  {m}: overall={r['overall_or_score_pct']:6.2f}% | "
            f"STR={r['str_pct']:5.1f}% BTFR={r['btfr_pct']:5.2f}% CVR={r['cvr_pct']:5.1f}% "
            f"TTFCF={r['ttfcf_s']:7.2f}s BEEP={r['beep_pct']:5.1f}% THERM={r['therm_pct']:5.1f}% "
            f"SENT={r['sentinel_pct']:5.1f}% UI/FRR={r['uiinj_frr_pct']:5.1f}% XVIEW={r['xview_pct']:5.1f}% "
            f"gates_ok={r['all_gates_passed']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
