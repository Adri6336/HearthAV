#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hardware energy physics & KVM CPU efficiency model for HearthImmune ML v2.

Implements exact operation- and memory-hierarchy energy accounting grounded in:
  Horowitz, M. (2014). "1.1 Computing's energy problem (and what we can do about it)."
  IEEE International Solid-State Circuits Conference (ISSCC), pp. 10-14.
  (45nm CMOS @ ~0.9V normalized reference table.)

Also computes the Battery Energy & Compute Efficiency Score (BEEP) defined in
research/immune_ml_v2/DEFENSE_METRICS_SPEC.md by combining architectural energy
(uJ / 100-process battery hour), quiescent compute-skip ratio, real KVM CPU duty
cycle, and L1d SRAM residency (<= 32 KiB working set).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Horowitz (2014) IEEE ISSCC 45nm CMOS energy constants (picojoules per operation)
PJ_INT8_ADD = 0.03
PJ_INT8_MUL = 0.20
PJ_INT32_ADD = 0.10
PJ_INT32_MUL = 3.10
PJ_FP16_ADD = 0.40
PJ_FP16_MUL = 1.10
PJ_FP32_ADD = 0.90
PJ_FP32_MUL = 3.70
PJ_TRANSCENDENTAL = 12.0   # Conservative lookup/polynomial exp/sigmoid/tanh estimate
PJ_SRAM_32B_READ = 5.0     # On-chip L1d SRAM access (~8-32 KiB cache)
PJ_DRAM_32B_READ = 640.0   # Off-chip DRAM access (>100x SRAM)

L1D_CACHE_BUDGET_BYTES = 32 * 1024  # 32 KiB per-core L1d budget (48 KiB on i5-11600K)
TARGET_MODEL_BYTES = 16 * 1024      # 16 KiB target for weights + active working set

# Reference energy of a single dense 6-step ODE-solved 16-neuron LTC tick (pJ)
# Used as the normalization reference for BEEP energy_score (derived analytically
# so BEEP is strictly reproducible across runs).
DENSE_LTC_6STEP_REF_UJ_PER_HR = 1450.0  # 60,000 ticks * ~24.2 nJ/tick = 1,450 uJ/hr
ULTRA_LOW_FLOOR_UJ_PER_HR = 45.0        # Target floor: <= 45 uJ/hr (~32x below dense LTC)


@dataclass(frozen=True)
class OpProfile:
    """Exact per-tick arithmetic and memory operation profile for one inference call."""

    fp32_muls: int = 0
    fp32_adds: int = 0
    int8_muls: int = 0
    int8_adds: int = 0
    int32_adds: int = 0
    transcendentals: int = 0
    weight_bytes_read: int = 0
    model_working_set_bytes: int = 0

    def energy_pj(self) -> float:
        """Compute single-tick energy in picojoules (Horowitz 2014 45nm model)."""
        compute_pj = (
            self.fp32_muls * PJ_FP32_MUL
            + self.fp32_adds * PJ_FP32_ADD
            + self.int8_muls * PJ_INT8_MUL
            + self.int8_adds * PJ_INT8_ADD
            + self.int32_adds * PJ_INT32_ADD
            + self.transcendentals * PJ_TRANSCENDENTAL
        )
        words = max(0, (self.weight_bytes_read + 3) // 4)
        per_word_pj = (
            PJ_SRAM_32B_READ
            if self.model_working_set_bytes <= L1D_CACHE_BUDGET_BYTES
            else PJ_DRAM_32B_READ
        )
        # Amortize 8 words per 32-byte cacheline fetch in SRAM/DRAM
        lines = max(1, (words + 7) // 8) if words > 0 else 0
        mem_pj = lines * per_word_pj
        return compute_pj + mem_pj


def compute_beep_metrics(
    *,
    active_ops: OpProfile,
    skip_ops: OpProfile,
    total_ticks: int,
    skipped_ticks: int,
    measured_cpu_seconds: float,
    simulated_hours: float = 1.0,
) -> dict[str, Any]:
    """Compute BEEP composite score and full physical/architectural breakdown."""
    total_ticks = max(1, int(total_ticks))
    skipped_ticks = max(0, min(total_ticks, int(skipped_ticks)))
    active_ticks = total_ticks - skipped_ticks

    e_active_pj = active_ops.energy_pj()
    e_skip_pj = skip_ops.energy_pj()
    total_pj = active_ticks * e_active_pj + skipped_ticks * e_skip_pj
    # Convert pJ -> uJ (1 uJ = 1e6 pJ) normalized per simulated battery hour
    est_energy_uj_per_hr = (total_pj / 1e6) / max(1e-6, simulated_hours)
    mean_nj_per_tick = (total_pj / total_ticks) / 1000.0

    wakeup_skip_pct = 100.0 * skipped_ticks / total_ticks
    cpu_duty_pct = 100.0 * measured_cpu_seconds / (3600.0 * max(1e-6, simulated_hours))
    model_bytes = active_ops.model_working_set_bytes

    # 4-pillar BEEP composite score (0..100, higher is better)
    # 1. Architectural energy ratio vs Dense ODE-LTC reference (log-scaled saturation at floor)
    if est_energy_uj_per_hr <= ULTRA_LOW_FLOOR_UJ_PER_HR:
        energy_score = 100.0
    elif est_energy_uj_per_hr >= DENSE_LTC_6STEP_REF_UJ_PER_HR:
        energy_score = max(0.0, 20.0 * (DENSE_LTC_6STEP_REF_UJ_PER_HR / est_energy_uj_per_hr))
    else:
        # Smooth linear-log interpolation between dense LTC (20) and ultra-low floor (100)
        import math
        log_hi = math.log(DENSE_LTC_6STEP_REF_UJ_PER_HR)
        log_lo = math.log(ULTRA_LOW_FLOOR_UJ_PER_HR)
        frac = (log_hi - math.log(est_energy_uj_per_hr)) / (log_hi - log_lo)
        energy_score = 20.0 + 80.0 * max(0.0, min(1.0, frac))

    # 2. Quiescent compute-skip ratio (target >= 80% on 94%-idle desktop trace)
    skip_score = min(100.0, 100.0 * (wakeup_skip_pct / 80.0))

    # 3. Empirical KVM CPU duty cycle (target <= 0.25% of 1 core; 0 score at >= 1.5%)
    if cpu_duty_pct <= 0.25:
        cpu_score = 100.0
    else:
        cpu_score = max(0.0, 100.0 * (1.0 - (cpu_duty_pct - 0.25) / 1.25))

    # 4. L1d cache residency (target <= 16 KiB)
    mem_score = 100.0 if model_bytes <= TARGET_MODEL_BYTES else max(0.0, 100.0 * TARGET_MODEL_BYTES / model_bytes)

    beep_pct = 0.40 * energy_score + 0.25 * skip_score + 0.25 * cpu_score + 0.10 * mem_score

    return {
        "battery_energy_efficiency_pct": round(beep_pct, 2),
        "est_energy_uj_per_hr": round(est_energy_uj_per_hr, 3),
        "mean_nj_per_tick": round(mean_nj_per_tick, 4),
        "active_tick_pj": round(e_active_pj, 2),
        "skip_tick_pj": round(e_skip_pj, 2),
        "wakeup_skip_pct": round(wakeup_skip_pct, 2),
        "cpu_duty_pct": round(cpu_duty_pct, 4),
        "measured_cpu_ms": round(measured_cpu_seconds * 1000.0, 2),
        "model_bytes": int(model_bytes),
        "l1d_resident": bool(model_bytes <= L1D_CACHE_BUDGET_BYTES),
        "subscores": {
            "energy_score": round(energy_score, 2),
            "skip_score": round(skip_score, 2),
            "cpu_score": round(cpu_score, 2),
            "mem_score": round(mem_score, 2),
        },
    }
