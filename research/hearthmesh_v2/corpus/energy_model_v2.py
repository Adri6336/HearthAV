#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full-stack silicon energy model for HearthMesh v2 (Session 14).

Grounded in peer-reviewed hardware energy measurements:
  - Le Sueur & Heiser (USENIX ATC 2011): Race-to-Idle law — coalesced short
    bursts followed by uninterrupted deep package sleep dominate spread-out wakes.
  - Horowitz (IEEE ISSCC 2014): L2 SRAM ~0.625 pJ/B vs off-chip DRAM ~80 pJ/B.
    HearthMesh v2 raises the fixed L2 SRAM budget ceiling from 512 KiB to 640 KiB
    (`655,360 B`) to house `SessionCluster` (<= 32 KiB) + precedence/calibrator
    (<= 8 KiB) without spilling to DRAM.
  - Carroll & Heiser (USENIX ATC 2010): Active laptop CPU core power ~3.5 W and
    peripheral/memory subsystem overhead.
  - Intel/AMD `PC10 -> C0` package wakeup physics: ~1.2 mJ per full uncoalesced
    package wakeup on modern laptops, discounted by the C0-piggyback factor `0.20`
    when the package is already awake for active user work.

Explicitly models wakeup contributions from:
  - `hearthd` `readiness.rs` loop wakeups/hr
  - `monitor.py` `select()` loop wakeups/hr
  - eBPF `rb_telemetry` / `hw_samples` routine benign traffic wakeups/hr
  - `DeepProbe` active wakeups/hr
  - Coalesced active cue wakeups/hr
  - NVMe/SSD checkpoint `fsync` writes/hr
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Physical constants (SI units in Joules / Watts)
E_PC10_WAKE_J: float = 1.2e-3       # 1.2 mJ per full PC10 -> C0 package wakeup
E_CORE_WAKE_J: float = 120e-6       # 120 uJ core C6 -> C0 wakeup (residual reference)
E_MEM_SCAN_PID_J: float = 18e-6     # 18 uJ per targeted single-PID HearthMem PTE scan
E_PROBE_SCAN_J: float = 450e-6      # 450 uJ per targeted single-file HearthProbe scan
E_DEEP_PROBE_J: float = 2.8e-3      # 2.8 mJ per targeted DeepProbe streaming analysis
E_IPC_MSG_J: float = 2.4e-6         # 2.4 uJ per Unix SEQPACKET / ringbuf copy
E_NVME_SYNC_J: float = 2.5e-3       # 2.5 mJ per NVMe/SSD fsync checkpoint commit
E_RADIO_WAKE_J: float = 45e-3       # 45 mJ per uncoalesced Wi-Fi radio tail wake
E_DRAM_J_PER_B: float = 80e-12      # 80 pJ/B off-chip DRAM access (Horowitz 2014)
E_SRAM_J_PER_B: float = 0.625e-12   # 0.625 pJ/B L1/L2 SRAM access (Horowitz 2014)
P_CPU_ACTIVE_W: float = 3.5         # 3.5 W active laptop core power
C0_PIGGYBACK_FACTOR: float = 0.20   # Marginal wake cost multiplier when already in C0

# Fixed memory budget from DESIGN_CONTRACT.md Section 1
FIXED_MEMORY_BUDGET_BYTES: int = 655_360
L2_CAP_KIB: float = FIXED_MEMORY_BUDGET_BYTES / 1024.0  # 640.0 KiB exact

# Standard 1-hour mixed desktop workload on Battery
WORKLOAD_EVENTS_HR: int = 120_000
WORKLOAD_RESIDENT_PIDS: int = 100
WORKLOAD_IDLE_SECONDS: int = 2_700    # 45 minutes calm idle
WORKLOAD_ACTIVE_SECONDS: int = 900    # 15 minutes active browsing/coding
IDLE_WAKE_TARGET_HR: int = 360        # KPI #4 gate (<= 360 / hr)


@dataclass(frozen=True)
class WakeupBreakdownV2:
    """Explicit decomposition of full-stack hourly idle and active wakeups."""

    readiness_wakes_hr: int
    monitor_select_wakes_hr: int
    ebpf_rb_wakes_hr: int
    active_cued_wakes_hr: int
    deep_probe_wakes_hr: int
    c0_piggyback_frac: float = 0.0

    @property
    def idle_wakeups_hr(self) -> int:
        return (
            max(0, int(self.readiness_wakes_hr))
            + max(0, int(self.monitor_select_wakes_hr))
            + max(0, int(self.ebpf_rb_wakes_hr))
        )

    @property
    def active_wakeups_hr(self) -> int:
        return max(0, int(self.active_cued_wakes_hr)) + max(0, int(self.deep_probe_wakes_hr))

    def to_dict(self) -> dict[str, Any]:
        return {
            "readiness_wakes_hr": int(self.readiness_wakes_hr),
            "monitor_select_wakes_hr": int(self.monitor_select_wakes_hr),
            "ebpf_rb_wakes_hr": int(self.ebpf_rb_wakes_hr),
            "idle_wakeups_hr": self.idle_wakeups_hr,
            "active_cued_wakes_hr": int(self.active_cued_wakes_hr),
            "deep_probe_wakes_hr": int(self.deep_probe_wakes_hr),
            "c0_piggyback_frac": round(max(0.0, min(1.0, self.c0_piggyback_frac)), 4),
        }


@dataclass(frozen=True)
class EnergyBreakdownV2:
    """Exact 1-hour laptop energy accounting across all hardware subsystems."""

    wakeups: WakeupBreakdownV2
    mem_pid_scans_hr: int
    probe_scans_hr: int
    deep_probe_scans_hr: int
    ipc_msgs_hr: int
    nvme_syncs_hr: int
    radio_wakes_hr: int
    fixed_memory_bytes: int
    fixed_memory_kib: float
    quiescent_skip_pct: float
    cpu_seconds_hr: float
    e_idle_wake_j: float
    e_active_wake_j: float
    e_sensor_j: float
    e_ipc_j: float
    e_nvme_j: float
    e_radio_j: float
    e_mem_bus_j: float
    e_cpu_j: float
    total_j_hr: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "wakeups": self.wakeups.to_dict(),
            "idle_wakeups_hr": self.wakeups.idle_wakeups_hr,
            "mem_pid_scans_hr": self.mem_pid_scans_hr,
            "probe_scans_hr": self.probe_scans_hr,
            "deep_probe_scans_hr": self.deep_probe_scans_hr,
            "ipc_msgs_hr": self.ipc_msgs_hr,
            "nvme_syncs_hr": self.nvme_syncs_hr,
            "radio_wakes_hr": self.radio_wakes_hr,
            "fixed_memory_bytes": self.fixed_memory_bytes,
            "fixed_memory_kib": round(self.fixed_memory_kib, 2),
            "quiescent_skip_pct": round(self.quiescent_skip_pct, 3),
            "cpu_seconds_hr": round(self.cpu_seconds_hr, 6),
            "e_idle_wake_j": round(self.e_idle_wake_j, 5),
            "e_active_wake_j": round(self.e_active_wake_j, 5),
            "e_sensor_j": round(self.e_sensor_j, 5),
            "e_ipc_j": round(self.e_ipc_j, 5),
            "e_nvme_j": round(self.e_nvme_j, 5),
            "e_radio_j": round(self.e_radio_j, 5),
            "e_mem_bus_j": round(self.e_mem_bus_j, 5),
            "e_cpu_j": round(self.e_cpu_j, 5),
            "total_j_hr": round(self.total_j_hr, 5),
        }


def lambda_eff_v2(
    *,
    on_ac: bool = False,
    soc_frac: float = 0.80,
    cpu_temp_c: float = 45.0,
    nvme_temp_c: float = 38.0,
    c0_piggyback: bool = False,
    strict: bool = False,
) -> float:
    """Smooth thermal/battery/C0-piggyback shadow price matching DESIGN_CONTRACT.md §5.1."""
    soc = max(0.0, min(1.0, float(soc_frac)))
    if on_ac:
        lam_base = 0.14 if strict else 0.18
    else:
        lam_base = (0.28 if strict else 0.35) + 0.65 * ((1.0 - soc) ** 2)
    cpu_thresh = 85.0 if on_ac else 75.0
    nvme_thresh = 68.0 if on_ac else 60.0
    cpu_over = max(0.0, (float(cpu_temp_c) - cpu_thresh) / 10.0)
    nvme_over = max(0.0, (float(nvme_temp_c) - nvme_thresh) / 10.0)
    lam_base += min(0.60, 0.30 * cpu_over + 0.30 * nvme_over)
    return lam_base * (C0_PIGGYBACK_FACTOR if c0_piggyback else 1.0)


def check_lambda_monotonicity() -> tuple[bool, dict[str, Any]]:
    """Verify continuous monotonicity of `lambda_eff_v2` across SoC, temperature & C0 piggyback."""
    socs = [1.0, 0.8, 0.6, 0.4, 0.2, 0.05]
    soc_vals = [lambda_eff_v2(on_ac=False, soc_frac=s) for s in socs]
    soc_mono = all(soc_vals[i] <= soc_vals[i + 1] + 1e-12 for i in range(len(soc_vals) - 1))

    cpu_temps = [45.0, 65.0, 75.0, 80.0, 85.0, 95.0]
    cpu_vals = [lambda_eff_v2(on_ac=False, soc_frac=0.60, cpu_temp_c=t) for t in cpu_temps]
    cpu_mono = all(cpu_vals[i] <= cpu_vals[i + 1] + 1e-12 for i in range(len(cpu_vals) - 1))

    nvme_temps = [38.0, 55.0, 60.0, 65.0, 70.0, 80.0]
    nvme_vals = [lambda_eff_v2(on_ac=False, soc_frac=0.60, nvme_temp_c=t) for t in nvme_temps]
    nvme_mono = all(nvme_vals[i] <= nvme_vals[i + 1] + 1e-12 for i in range(len(nvme_vals) - 1))

    piggy_cold = lambda_eff_v2(on_ac=False, soc_frac=0.80, c0_piggyback=False)
    piggy_warm = lambda_eff_v2(on_ac=False, soc_frac=0.80, c0_piggyback=True)
    piggy_ok = abs((piggy_warm / piggy_cold) - C0_PIGGYBACK_FACTOR) < 1e-9

    ac_vs_bat = lambda_eff_v2(on_ac=True) < lambda_eff_v2(on_ac=False, soc_frac=0.80)
    ok = bool(soc_mono and cpu_mono and nvme_mono and piggy_ok and ac_vs_bat)
    return ok, {
        "soc_monotonic": soc_mono,
        "cpu_temp_monotonic": cpu_mono,
        "nvme_temp_monotonic": nvme_mono,
        "c0_piggyback_exact": piggy_ok,
        "ac_lower_than_battery": ac_vs_bat,
    }


def compute_hourly_energy_v2(
    *,
    readiness_wakes_hr: int,
    monitor_select_wakes_hr: int,
    ebpf_rb_wakes_hr: int,
    active_cued_wakes_hr: int,
    deep_probe_wakes_hr: int = 0,
    c0_piggyback_frac: float = 0.0,
    mem_pid_scans_hr: int = 0,
    probe_scans_hr: int = 0,
    deep_probe_scans_hr: int = 0,
    ipc_msgs_hr: int = 0,
    nvme_syncs_hr: int = 0,
    radio_wakes_hr: int = 0,
    fixed_memory_bytes: int = 524_288,
    quiescent_skip_pct: float = 95.0,
    mean_event_us: float = 1.0,
    bytes_touched_per_event: int = 128,
) -> EnergyBreakdownV2:
    """Compute exact 1-hour laptop energy in Joules under PC10->C0 & L2/DRAM physics."""
    pf = max(0.0, min(1.0, float(c0_piggyback_frac)))
    wakes = WakeupBreakdownV2(
        readiness_wakes_hr=max(0, int(readiness_wakes_hr)),
        monitor_select_wakes_hr=max(0, int(monitor_select_wakes_hr)),
        ebpf_rb_wakes_hr=max(0, int(ebpf_rb_wakes_hr)),
        active_cued_wakes_hr=max(0, int(active_cued_wakes_hr)),
        deep_probe_wakes_hr=max(0, int(deep_probe_wakes_hr)),
        c0_piggyback_frac=pf,
    )

    # Idle wakes exit deep PC10 sleep directly at full 1.2 mJ cost.
    e_idle_wake = wakes.idle_wakeups_hr * E_PC10_WAKE_J

    # Active cues partially piggyback on already-awake C0 bursts (0.20x marginal cost).
    eff_wake_multiplier = (1.0 - pf) + pf * C0_PIGGYBACK_FACTOR
    e_active_wake = wakes.active_wakeups_hr * E_PC10_WAKE_J * eff_wake_multiplier

    e_sensor = (
        max(0, int(mem_pid_scans_hr)) * E_MEM_SCAN_PID_J
        + max(0, int(probe_scans_hr)) * E_PROBE_SCAN_J
        + max(0, int(deep_probe_scans_hr)) * E_DEEP_PROBE_J
    )
    e_ipc = max(0, int(ipc_msgs_hr)) * E_IPC_MSG_J
    e_nvme = max(0, int(nvme_syncs_hr)) * E_NVME_SYNC_J
    e_radio = max(0, int(radio_wakes_hr)) * E_RADIO_WAKE_J

    mem_bytes = max(1, int(fixed_memory_bytes))
    mem_kib = mem_bytes / 1024.0
    total_bytes_touched = WORKLOAD_EVENTS_HR * max(32, int(bytes_touched_per_event))
    if mem_kib <= L2_CAP_KIB:
        sram_frac = 0.98
    else:
        sram_frac = max(0.15, L2_CAP_KIB / mem_kib)
    dram_frac = 1.0 - sram_frac
    e_mem_bus = total_bytes_touched * (
        sram_frac * E_SRAM_J_PER_B + dram_frac * E_DRAM_J_PER_B
    )

    cpu_seconds_hr = (WORKLOAD_EVENTS_HR * max(0.01, float(mean_event_us))) * 1e-6
    e_cpu = cpu_seconds_hr * P_CPU_ACTIVE_W
    total_j = e_idle_wake + e_active_wake + e_sensor + e_ipc + e_nvme + e_radio + e_mem_bus + e_cpu

    return EnergyBreakdownV2(
        wakeups=wakes,
        mem_pid_scans_hr=max(0, int(mem_pid_scans_hr)),
        probe_scans_hr=max(0, int(probe_scans_hr)),
        deep_probe_scans_hr=max(0, int(deep_probe_scans_hr)),
        ipc_msgs_hr=max(0, int(ipc_msgs_hr)),
        nvme_syncs_hr=max(0, int(nvme_syncs_hr)),
        radio_wakes_hr=max(0, int(radio_wakes_hr)),
        fixed_memory_bytes=mem_bytes,
        fixed_memory_kib=mem_kib,
        quiescent_skip_pct=float(quiescent_skip_pct),
        cpu_seconds_hr=cpu_seconds_hr,
        e_idle_wake_j=e_idle_wake,
        e_active_wake_j=e_active_wake,
        e_sensor_j=e_sensor,
        e_ipc_j=e_ipc,
        e_nvme_j=e_nvme,
        e_radio_j=e_radio,
        e_mem_bus_j=e_mem_bus,
        e_cpu_j=e_cpu,
        total_j_hr=total_j,
    )


def compute_beep_v2_score(
    *,
    breakdown: EnergyBreakdownV2,
    e_ref_m1_j_hr: float,
    lambda_monotonic_ok: bool = True,
) -> tuple[float, float, dict[str, float]]:
    """Compute Session 14 `BEEP_V2` (0-100) matching DEFENSE_METRICS_SPEC.md KPI #8.

    Weights:
      - 45%: Total 1-hr silicon energy reduction vs `M1_EAGER_EDR` (target >= 15x reduction)
      - 25%: Rust fixed L2 SRAM budget (`<= 640 KiB` / `655,360 B`)
      - 15%: Thermal/SoC/C0-piggyback continuous `lambda` monotonicity
      - 15%: Idle wakeup discipline (`<= 360 / hr`)
    """
    ratio = float(e_ref_m1_j_hr) / max(breakdown.total_j_hr, 1e-4)
    c_energy = min(100.0, (ratio / 15.0) * 100.0)
    if breakdown.fixed_memory_bytes <= FIXED_MEMORY_BUDGET_BYTES:
        c_mem = 100.0
    else:
        c_mem = max(0.0, 100.0 * (FIXED_MEMORY_BUDGET_BYTES / breakdown.fixed_memory_bytes))
    c_mono = 100.0 if lambda_monotonic_ok else 0.0
    wakes = breakdown.wakeups.idle_wakeups_hr
    if wakes <= IDLE_WAKE_TARGET_HR:
        c_wake = 100.0
    else:
        c_wake = max(0.0, 100.0 * (IDLE_WAKE_TARGET_HR / wakes))
    beep = 0.45 * c_energy + 0.25 * c_mem + 0.15 * c_mono + 0.15 * c_wake
    return round(beep, 2), round(ratio, 2), {
        "energy_component": round(c_energy, 2),
        "l2_mem_component": round(c_mem, 2),
        "lambda_mono_component": round(c_mono, 2),
        "idle_wake_component": round(c_wake, 2),
    }


def m1_eager_reference_energy_j_hr() -> float:
    """Canonical 1-hr reference energy of `M1_EAGER_EDR` (1 Hz always-on polling EDR)."""
    return compute_hourly_energy_v2(
        readiness_wakes_hr=3_600,
        monitor_select_wakes_hr=3_600,
        ebpf_rb_wakes_hr=1_800,
        active_cued_wakes_hr=120,
        deep_probe_wakes_hr=40,
        c0_piggyback_frac=0.0,
        mem_pid_scans_hr=3_600 * WORKLOAD_RESIDENT_PIDS,
        probe_scans_hr=600,
        deep_probe_scans_hr=40,
        ipc_msgs_hr=12_000,
        nvme_syncs_hr=60,
        radio_wakes_hr=0,
        fixed_memory_bytes=1_515_520,  # ~1,480 KiB spills out of L2 into DRAM
        quiescent_skip_pct=0.0,
        mean_event_us=18.5,
        bytes_touched_per_event=512,
    ).total_j_hr
