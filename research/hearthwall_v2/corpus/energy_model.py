# SPDX-License-Identifier: GPL-2.0-only
"""Hardware, CPU, and Wi-Fi Radio Tail Energy Physics Model for HearthWall v2.

Grounded in peer-reviewed measurements:
  - M. Horowitz, "Computing's Energy Problem (and What We Can Do About It),"
    IEEE ISSCC Plenary, 2014 (DRAM ~80 pJ/B, L2 SRAM ~0.625 pJ/B).
  - A. Carroll and G. Heiser, "An Analysis of Power Consumption in a Smartphone,"
    USENIX ATC, 2010 (package C6/C8 wakeup ~120 uJ, active single-core ~3.5 W).
  - N. Balasubramanian, A. Balasubramanian, and A. Venkataramani, "Energy
    Consumption in Mobile Phones: A Measurement Study and Implications for
    Network Applications," ACM IMC, 2009 (Wi-Fi NIC TX radio tail ~45 mJ/burst).
"""

from __future__ import annotations

from dataclasses import dataclass

# Verified hardware energy constants (Joules)
DRAM_JOULES_PER_BYTE = 80e-12          # ~640 pJ per 64-bit word (Horowitz 2014)
SRAM_JOULES_PER_BYTE = 0.625e-12       # ~5 pJ per 64-bit word (Horowitz 2014)
CPU_WAKEUP_JOULES = 120e-6             # Package C8->C0 wakeup cost (Carroll & Heiser 2010)
SYSCALL_COPY_JOULES = 1.8e-6           # Kernel->userspace ring/copy crossing
WIFI_TX_TAIL_JOULES = 45e-3            # Uncoalesced Wi-Fi TX radio tail (Balasubramanian 2009)
WIFI_TX_PKT_RF_JOULES = 0.2e-3         # Incremental RF energy inside an active TX window
CORE_ACTIVE_WATTS = 3.5                # Modern ultrabook single-core active power delta


@dataclass
class EnergyCounters:
    """Raw workload counters collected during a 1-hour laptop network simulation."""

    total_packets: int = 0
    fastpath_bypassed_packets: int = 0
    idle_timer_wakeups_per_hr: int = 0
    packet_userspace_wakeups: int = 0
    userspace_packet_copies: int = 0
    wifi_tx_deception_bursts: int = 0
    wifi_tx_deception_packets: int = 0
    dram_bytes_read_write: int = 0
    sram_bytes_read_write: int = 0
    cpu_active_seconds: float = 0.0
    peak_memory_kib: float = 0.0


def compute_hourly_energy_joules(c: EnergyCounters) -> dict[str, float]:
    """Compute itemized and total estimated hourly energy (Joules/hour)."""
    e_wake = (c.idle_timer_wakeups_per_hr + c.packet_userspace_wakeups) * CPU_WAKEUP_JOULES
    e_wifi = (
        c.wifi_tx_deception_bursts * WIFI_TX_TAIL_JOULES
        + c.wifi_tx_deception_packets * WIFI_TX_PKT_RF_JOULES
    )
    e_copy = c.userspace_packet_copies * SYSCALL_COPY_JOULES
    e_dram = c.dram_bytes_read_write * DRAM_JOULES_PER_BYTE
    e_sram = c.sram_bytes_read_write * SRAM_JOULES_PER_BYTE
    e_cpu = c.cpu_active_seconds * CORE_ACTIVE_WATTS
    total = e_wake + e_wifi + e_copy + e_dram + e_sram + e_cpu
    return {
        "wakeup_j_hr": round(e_wake, 6),
        "wifi_tx_tail_j_hr": round(e_wifi, 6),
        "syscall_copy_j_hr": round(e_copy, 6),
        "dram_j_hr": round(e_dram, 6),
        "sram_j_hr": round(e_sram, 6),
        "cpu_compute_j_hr": round(e_cpu, 6),
        "total_j_hr": round(total, 6),
    }


def compute_beep_score(
    counters: EnergyCounters,
    *,
    e_ref_naive_j_hr: float,
) -> dict[str, float]:
    """Compute the composite BEEP metric (0..100%) per DEFENSE_METRICS_SPEC.md."""
    breakdown = compute_hourly_energy_joules(counters)
    e_total = max(breakdown["total_j_hr"], 1e-6)
    fastpath_pct = (
        100.0 * counters.fastpath_bypassed_packets / max(counters.total_packets, 1)
    )
    energy_ratio = e_ref_naive_j_hr / e_total

    s_bypass = min(100.0, fastpath_pct / 0.99)
    s_energy = min(100.0, 100.0 * (energy_ratio / 50.0))
    if counters.idle_timer_wakeups_per_hr == 0:
        s_idle = 100.0
    else:
        s_idle = max(0.0, 100.0 - (counters.idle_timer_wakeups_per_hr / 36.0))
    if counters.peak_memory_kib <= 512.0:
        s_mem = 100.0
    else:
        s_mem = max(0.0, 100.0 * (512.0 / counters.peak_memory_kib))

    beep = 0.30 * s_bypass + 0.30 * s_energy + 0.20 * s_idle + 0.20 * s_mem
    return {
        "battery_energy_efficiency_pct": round(beep, 2),
        "total_energy_j_hr": round(e_total, 4),
        "energy_reduction_vs_naive": round(energy_ratio, 2),
        "fastpath_bypass_pct": round(fastpath_pct, 2),
        "idle_timer_wakeups_per_hr": int(counters.idle_timer_wakeups_per_hr),
        "peak_memory_kib": round(counters.peak_memory_kib, 2),
        "cpu_duty_pct": round(100.0 * counters.cpu_active_seconds / 3600.0, 5),
        "energy_breakdown": breakdown,
    }
