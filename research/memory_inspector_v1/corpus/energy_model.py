#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Horowitz (2014) ISSCC hardware energy physics & battery efficiency model for HearthMem v1.

Grounds all Session 5 battery-optimization comparisons in peer-reviewed 45nm CMOS
energy-per-operation and memory-hierarchy constants (Horowitz, IEEE ISSCC 2014):
  - Off-chip DRAM 64-bit read:  640 pJ  (80.0 pJ / byte; 327.68 nJ / 4 KiB page)
  - On-chip L1d SRAM 64-bit rd:   5 pJ  (0.625 pJ / byte; 128x cheaper than DRAM)
  - Linux syscall crossing:     1.5 uJ  (kernel entry/exit + VMA/procfs walk overhead)
  - Swap-in SSD/NVMe wakeup:   50.0 mJ  (catastrophic storage wakeup if swapped page read)
  - Laptop single-core active:  3.5 W   (active power delta over C6/C8 idle)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

DRAM_PJ_PER_BYTE: float = 80.0          # 640 pJ / 8 B (Horowitz, ISSCC 2014)
SRAM_PJ_PER_BYTE: float = 0.625         # 5 pJ / 8 B (L1d cache resident)
SYSCALL_UJ: float = 1.5                 # Conservative kernel crossing cost (uJ)
SWAP_IN_MJ: float = 50.0                # NVMe/SSD wakeup penalty per swapped-in page (mJ)
CORE_ACTIVE_W: float = 3.5              # Ultrabook active single-core power delta (W)

# Realistic desktop battery hour: 100 processes polled every 6 s (economy cadence) = 600 ticks = 60,000 process-ticks
SIM_HOUR_SECONDS: float = 3600.0
SIM_HOUR_TICKS: int = 600
SIM_PROCESSES: int = 100
SIM_TOTAL_PROC_TICKS: int = SIM_HOUR_TICKS * SIM_PROCESSES


@dataclass
class EnergyCounters:
    """Exact empirical hardware-activity counters recorded during a KVM benchmark run."""

    process_ticks: int = 0
    quiescent_skipped_ticks: int = 0
    dram_bytes_read: int = 0
    sram_meta_bytes: int = 0
    syscalls: int = 0
    swap_in_violations: int = 0
    cpu_seconds: float = 0.0
    target_minor_faults_delta: int = 0

    def to_hourly_metrics(self, ref_bruteforce_mj_hr: float | None = None) -> dict[str, Any]:
        """Scale measured workload counters to a 1-hour 100-process economy battery profile."""
        ticks = max(1, self.process_ticks)
        scale = SIM_TOTAL_PROC_TICKS / float(ticks)

        dram_bytes_hr = self.dram_bytes_read * scale
        sram_bytes_hr = self.sram_meta_bytes * scale
        syscalls_hr = self.syscalls * scale
        cpu_sec_hr = self.cpu_seconds * scale
        swap_hr = self.swap_in_violations * scale

        # Component energies in millijoules (mJ) per simulated battery hour:
        e_dram_mj = (dram_bytes_hr * DRAM_PJ_PER_BYTE) * 1e-9
        e_sram_mj = (sram_bytes_hr * SRAM_PJ_PER_BYTE) * 1e-9
        e_sys_mj = (syscalls_hr * SYSCALL_UJ) * 1e-3
        e_cpu_mj = (cpu_sec_hr * CORE_ACTIVE_W) * 1e3
        e_swap_mj = swap_hr * SWAP_IN_MJ
        # Target minor-fault perturbation penalty (soft-dirty clear_refs induces write-protect faults ~2.5 uJ each)
        e_fault_mj = (self.target_minor_faults_delta * scale * 2.5) * 1e-3

        total_mj_hr = e_dram_mj + e_sram_mj + e_sys_mj + e_cpu_mj + e_swap_mj + e_fault_mj
        dram_skip_pct = 100.0 * self.quiescent_skipped_ticks / float(ticks)
        cpu_duty_pct = 100.0 * cpu_sec_hr / SIM_HOUR_SECONDS

        ref = ref_bruteforce_mj_hr if (ref_bruteforce_mj_hr and ref_bruteforce_mj_hr > 0) else max(total_mj_hr, 1.0)
        reduction_ratio = ref / max(total_mj_hr, 0.001)

        skip_score = min(100.0, 100.0 * dram_skip_pct / 90.0)
        energy_score = min(100.0, 100.0 * reduction_ratio / 25.0)
        cpu_score = max(0.0, min(100.0, 100.0 * (1.0 - cpu_duty_pct / 1.0)))
        swap_score = 100.0 if self.swap_in_violations == 0 else 0.0
        beep = 0.35 * skip_score + 0.30 * energy_score + 0.20 * cpu_score + 0.15 * swap_score

        return {
            "process_ticks_measured": self.process_ticks,
            "quiescent_skipped_ticks": self.quiescent_skipped_ticks,
            "dram_skip_pct": round(dram_skip_pct, 2),
            "dram_mb_per_hr": round(dram_bytes_hr / (1024.0 * 1024.0), 3),
            "syscalls_per_hr": int(round(syscalls_hr)),
            "cpu_duty_pct": round(cpu_duty_pct, 4),
            "swap_in_violations": self.swap_in_violations,
            "target_minor_faults_delta": self.target_minor_faults_delta,
            "energy_breakdown_mj_hr": {
                "dram_mj": round(e_dram_mj, 3),
                "sram_mj": round(e_sram_mj, 4),
                "syscall_mj": round(e_sys_mj, 3),
                "cpu_mj": round(e_cpu_mj, 3),
                "swap_mj": round(e_swap_mj, 3),
                "target_fault_mj": round(e_fault_mj, 3),
            },
            "est_energy_mj_per_hr": round(total_mj_hr, 3),
            "energy_reduction_vs_bruteforce": round(reduction_ratio, 2),
            "battery_energy_efficiency_pct": round(beep, 2),
        }
