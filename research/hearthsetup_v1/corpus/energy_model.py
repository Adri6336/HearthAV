#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Physics-grounded energy & battery model for HearthSetup v1 (Session 8).

Grounded in:
  - Horowitz (ISSCC 2014): DRAM ~80 pJ/B, SRAM ~0.625 pJ/B, storage I/O dominance
  - Carroll & Heiser (USENIX ATC 2010): active CPU/flash/display power breakdown
  - Le Sueur & Heiser (USENIX ATC 2011): active power convexity P(f) ~ C*V^2*f + P_static
    and C-state deep-sleep wakeup penalties (~120 uJ per C6/PC8 wakeup)

Evaluates two realistic laptop battery workloads:
  1. Incremental Update + 2-min Interactive Menu Session (DC battery power)
  2. 1-Hour Steady-State Self-Protection (45 min calm idle + 15 min active desktop)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Physical constants (mobile x86-64 / ARM64 laptop class, 15W TDP ultrabook)
E_WAKEUP_J = 120e-6          # 120 uJ per CPU package C6/PC8 idle wakeup
E_SSD_READ_MIB_J = 18e-3     # 18 mJ per MiB sequential NVMe/SSD read + page cache DRAM copy
E_BPF_LOOKUP_J = 0.08e-6     # 0.08 uJ per kernel eBPF LSM hash map lookup (L1/L2 resident)
E_VERITY_PAGE_J = 0.90e-6    # 0.90 uJ per 4 KiB fs-verity SHA-256 page verification on demand
P_CPU_CORE_ACTIVE_W = 3.5    # 3.5 W per active thread at nominal mobile frequency
P_TURBO_CONVEXITY = 1.48     # Le Sueur & Heiser convex V^2*f penalty for unconstrained all-core turbo on DC battery


@dataclass(frozen=True)
class LifecycleEnergyProfile:
    """Measured or modeled parameters for one installer/self-protection architecture."""

    name: str
    # Workload 1: Incremental update (1 Python file changed, Rust core unchanged) + 2-min menu
    recompiles_rust_on_py_change: bool
    rust_compile_wall_s: float        # e.g., 195 s cold build vs 0 s incremental cache hit
    compile_threads_on_battery: int   # e.g., 8 (unconstrained) vs 2-4 (governed)
    bundle_hash_passes: int           # how many times 450 MiB bundle/tree is hashed during menu+install
    bundle_size_mib: float
    tui_poll_hz_idle: float           # 6.67 Hz (select 0.15s) vs 0.0 Hz (SIGWINCH wakeup fd)
    tui_render_cpu_ms_per_wake: float
    # Workload 2: 1-Hour Steady-State Self-Protection (45m idle + 15m active, 40k file/proc events)
    steady_sweep_interval_s: float    # 0.0 = event-driven (no periodic disk sweep), >0 = periodic sweep
    steady_sweep_mib: float           # MiB hashed per sweep
    steady_bpf_lookups_hr: int        # O(1) kernel LSM inode checks on active mutations
    steady_verity_pages_hr: int       # on-demand 4 KiB pages verified on exec/open
    steady_userspace_cpu_s_hr: float  # userspace guard/verifier CPU time per hour


def evaluate_energy(profile: LifecycleEnergyProfile) -> dict[str, Any]:
    """Compute exact Joules, wakeup counts, and normalized sub-metrics."""
    # Workload 1: 2-minute interactive menu + 1 incremental update on battery
    if profile.recompiles_rust_on_py_change and profile.rust_compile_wall_s > 0:
        eff_threads = max(1, profile.compile_threads_on_battery)
        turbo_mult = P_TURBO_CONVEXITY if eff_threads >= 6 else 1.0
        compile_j = profile.rust_compile_wall_s * eff_threads * P_CPU_CORE_ACTIVE_W * turbo_mult
    else:
        compile_j = 0.0

    hash_read_mib = profile.bundle_hash_passes * profile.bundle_size_mib
    hash_j = hash_read_mib * E_SSD_READ_MIB_J + (hash_read_mib * 0.0018) * P_CPU_CORE_ACTIVE_W

    # 2 minutes = 120 s menu dwell; report idle rate extrapolated to wakeups/hr too
    tui_idle_wakeups_hr = int(round(profile.tui_poll_hz_idle * 3600.0))
    tui_menu_wakes = profile.tui_poll_hz_idle * 120.0
    tui_menu_j = tui_menu_wakes * (E_WAKEUP_J + (profile.tui_render_cpu_ms_per_wake / 1000.0) * P_CPU_CORE_ACTIVE_W)

    update_total_j = compile_j + hash_j + tui_menu_j

    # Workload 2: 1-Hour Steady-State Self-Protection
    if profile.steady_sweep_interval_s > 0:
        sweeps_hr = 3600.0 / profile.steady_sweep_interval_s
        steady_idle_wakeups_hr = int(round(sweeps_hr * 0.75))  # 45 min idle portion
        sweep_read_mib = sweeps_hr * profile.steady_sweep_mib
        sweep_j = (
            sweeps_hr * E_WAKEUP_J
            + sweep_read_mib * E_SSD_READ_MIB_J
            + (sweep_read_mib * 0.0018) * P_CPU_CORE_ACTIVE_W
        )
    else:
        steady_idle_wakeups_hr = 0
        sweep_j = 0.0

    bpf_j = profile.steady_bpf_lookups_hr * E_BPF_LOOKUP_J
    verity_j = profile.steady_verity_pages_hr * E_VERITY_PAGE_J
    user_cpu_j = profile.steady_userspace_cpu_s_hr * P_CPU_CORE_ACTIVE_W
    steady_total_j_hr = sweep_j + bpf_j + verity_j + user_cpu_j

    return {
        "model": profile.name,
        "update_compile_j": round(compile_j, 4),
        "update_hash_j": round(hash_j, 4),
        "update_tui_j": round(tui_menu_j, 4),
        "update_total_j": round(update_total_j, 4),
        "tui_idle_wakeups_per_hr": tui_idle_wakeups_hr,
        "steady_sweep_j_hr": round(sweep_j, 5),
        "steady_bpf_j_hr": round(bpf_j, 5),
        "steady_verity_j_hr": round(verity_j, 5),
        "steady_selfprotect_j_hr": round(steady_total_j_hr, 5),
        "steady_idle_wakeups_per_hr": steady_idle_wakeups_hr,
    }


def compute_beep_score(
    metrics: dict[str, Any],
    *,
    e_update_m0: float,
    e_steady_m1: float,
) -> dict[str, Any]:
    """Compute BEEP score [0..100] per DEFENSE_METRICS_SPEC.md Section 5."""
    e_upd = max(float(metrics["update_total_j"]), 0.01)
    e_st = max(float(metrics["steady_selfprotect_j_hr"]), 0.0001)
    tui_wakes = int(metrics["tui_idle_wakeups_per_hr"])
    steady_wakes = int(metrics["steady_idle_wakeups_per_hr"])

    upd_red = e_update_m0 / e_upd
    steady_red = e_steady_m1 / e_st

    s_upd = min(100.0, 100.0 * (upd_red / 10.0))
    s_tui = 100.0 if tui_wakes == 0 else max(0.0, 100.0 - tui_wakes / 240.0)
    s_steady_cap = (
        100.0
        if (steady_wakes == 0 and e_st <= 0.05)
        else max(0.0, 100.0 * (0.05 / max(e_st, 0.001)) * (1.0 if steady_wakes == 0 else 0.5))
    )
    s_steady_red = min(100.0, 100.0 * (steady_red / 100.0))

    beep = 0.30 * s_upd + 0.25 * s_tui + 0.25 * s_steady_cap + 0.20 * s_steady_red
    return {
        **metrics,
        "update_energy_reduction_vs_m0": round(upd_red, 2),
        "steady_energy_reduction_vs_m1": round(steady_red, 2),
        "battery_energy_efficiency_pct": round(min(100.0, max(0.0, beep)), 2),
    }
