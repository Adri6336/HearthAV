#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 5: Dual-Domain Hardware Thermal Sensor Audit & Closed-Loop PID Control.

1. Real Live Host Sensor Audit (/sys/class/hwmon, /sys/class/thermal):
   Detects firmware sentinel anomalies (e.g., NVMe 0xFFFF Kelvin -> 65,261.85 C)
   that crash or disable naive thermal-threshold parsers. (Evaluates H8.)
2. Safe Bounded Real Hardware Thermal Step-Response Calibration:
   3 s idle baseline -> gentle 6 s 4-thread SHA-256 burst (immediate hard abort
   if CPU > 80 C or NVMe > 65 C) -> 4 s cooldown, sampling hwmon at 250 ms.
   Measures real polling overhead (us), sensor noise, delta-T, and dT/dt.
3. Physics-Calibrated Dual-Domain Coupled RC Thermal Simulation (Skadron et al.):
   300 s sustained offline scan across 3 realistic plugged-in device profiles:
     - Thin-and-Light Ultrabook (no thermald in minimal Rescue ISO)
     - Aged/Dusty Laptop (+35% thermal resistance R_th)
     - Desktop Workstation (calibrated toward host i5-11600K + dual NVMe)
   Comparing 4 thermal governors:
     - T0: Uncontrolled Max-Concurrency (current Rescue ISO baseline)
     - T1: Reactive Bang-Bang (pause at ceiling, resume at -10 C)
     - T2: Sentinel-Sanitized Dual-Domain PID + dT/dt Feed-Forward
     - T3: Stage-Aware Predictive PID (CPU/NVMe phase interleaving)
   Evaluates Hypotheses H9 and H10 honestly.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import statistics
import threading
import time

OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp5_results.json"

MAX_PLAUSIBLE_TEMP_C = 150.0
MIN_PLAUSIBLE_TEMP_C = -20.0
ABORT_CPU_C = 80.0
ABORT_NVME_C = 65.0


def _read_text(p: Path) -> str | None:
    try:
        return p.read_text(encoding="ascii", errors="ignore").strip()
    except OSError:
        return None


def audit_host_sensors() -> dict[str, object]:
    """Enumerate all hwmon and thermal_zone sensors and detect sentinel traps."""
    hwmon_sensors = []
    anomalies = []
    hwmon_root = Path("/sys/class/hwmon")
    if hwmon_root.is_dir():
        for hdir in sorted(hwmon_root.iterdir()):
            name = _read_text(hdir / "name") or "unknown"
            for inp in sorted(hdir.glob("temp*_input")):
                prefix = inp.name[:-6]
                raw_val = _read_text(inp)
                label = _read_text(hdir / f"{prefix}_label") or ""
                raw_max = _read_text(hdir / f"{prefix}_max")
                raw_crit = _read_text(hdir / f"{prefix}_crit")

                temp_c = int(raw_val) / 1000.0 if raw_val and raw_val.lstrip("-").isdigit() else None
                max_c = int(raw_max) / 1000.0 if raw_max and raw_max.lstrip("-").isdigit() else None
                crit_c = int(raw_crit) / 1000.0 if raw_crit and raw_crit.lstrip("-").isdigit() else None

                sensor_anoms = []
                if max_c is not None and (max_c > MAX_PLAUSIBLE_TEMP_C or max_c < MIN_PLAUSIBLE_TEMP_C):
                    sensor_anoms.append(f"max_sentinel_{max_c:.2f}C")
                if crit_c is not None and (crit_c > MAX_PLAUSIBLE_TEMP_C or crit_c < MIN_PLAUSIBLE_TEMP_C):
                    sensor_anoms.append(f"crit_sentinel_{crit_c:.2f}C")
                if crit_c is None:
                    sensor_anoms.append("missing_crit_threshold")
                if temp_c is None or temp_c <= 0.0 or temp_c > MAX_PLAUSIBLE_TEMP_C:
                    sensor_anoms.append(f"invalid_reading_{temp_c}")

                entry = {
                    "hwmon": hdir.name,
                    "chip": name,
                    "channel": prefix,
                    "label": label,
                    "temp_c": temp_c,
                    "max_c": max_c,
                    "crit_c": crit_c,
                    "sanitized_max_c": max_c if (max_c is not None and MIN_PLAUSIBLE_TEMP_C <= max_c <= MAX_PLAUSIBLE_TEMP_C) else None,
                    "sanitized_crit_c": crit_c if (crit_c is not None and MIN_PLAUSIBLE_TEMP_C <= crit_c <= MAX_PLAUSIBLE_TEMP_C) else None,
                    "anomalies": sensor_anoms,
                }
                hwmon_sensors.append(entry)
                if sensor_anoms:
                    anomalies.append(f"{hdir.name}/{name}/{prefix}: {','.join(sensor_anoms)}")

    tz_sensors = []
    tz_root = Path("/sys/class/thermal")
    if tz_root.is_dir():
        for tdir in sorted(tz_root.glob("thermal_zone*")):
            ttype = _read_text(tdir / "type") or "unknown"
            raw_val = _read_text(tdir / "temp")
            temp_c = int(raw_val) / 1000.0 if raw_val and raw_val.lstrip("-").isdigit() else None
            tz_sensors.append({"zone": tdir.name, "type": ttype, "temp_c": temp_c})

    return {
        "hwmon_sensors": hwmon_sensors,
        "thermal_zones": tz_sensors,
        "sentinel_anomaly_count": sum(
            1 for s in hwmon_sensors
            if any("sentinel" in a for a in s["anomalies"])
        ),
        "missing_crit_count": sum(
            1 for s in hwmon_sensors
            if "missing_crit_threshold" in s["anomalies"]
        ),
        "all_anomalies": anomalies,
        "power_supply_driver": _read_text(Path("/sys/devices/system/cpu/cpufreq/policy0/scaling_driver")),
        "scaling_governor": _read_text(Path("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor")),
    }


def _find_fast_paths() -> tuple[list[Path], list[Path]]:
    cpu_paths = []
    nvme_paths = []
    for hdir in sorted(Path("/sys/class/hwmon").iterdir()):
        name = _read_text(hdir / "name") or ""
        if name in ("coretemp", "k10temp", "zenpower"):
            p = hdir / "temp1_input"
            if p.is_file():
                cpu_paths.append(p)
        elif name == "nvme":
            p = hdir / "temp1_input"
            if p.is_file():
                nvme_paths.append(p)
    return cpu_paths, nvme_paths


def run_bounded_step_calibration() -> dict[str, object]:
    """Safe 3s idle -> 6s 4-thread SHA-256 burst -> 4s cooldown calibration."""
    cpu_paths, nvme_paths = _find_fast_paths()
    all_paths = cpu_paths + nvme_paths

    # Poll latency microbenchmark
    poll_lat_us = []
    for _ in range(100):
        t0 = time.perf_counter()
        for p in all_paths:
            _ = _read_text(p)
        poll_lat_us.append((time.perf_counter() - t0) * 1e6)

    def sample() -> tuple[float, float]:
        cs = []
        for p in cpu_paths:
            v = _read_text(p)
            if v and v.isdigit():
                cs.append(int(v) / 1000.0)
        ns = []
        for p in nvme_paths:
            v = _read_text(p)
            if v and v.isdigit():
                ns.append(int(v) / 1000.0)
        return (max(cs) if cs else 0.0, max(ns) if ns else 0.0)

    samples = []
    aborted = False
    stop_burst = threading.Event()

    def _cpu_worker() -> None:
        buf = b"HearthAV-thermal-calibration-block" * 2048
        while not stop_burst.is_set():
            hashlib.sha256(buf).digest()

    t_start = time.monotonic()
    # 3s idle baseline
    while time.monotonic() - t_start < 3.0:
        c, n = sample()
        samples.append({"t": round(time.monotonic() - t_start, 2), "phase": "idle", "cpu_c": c, "nvme_c": n})
        time.sleep(0.25)

    # 6s gentle 4-thread burst with hard safety abort
    threads = [threading.Thread(target=_cpu_worker, daemon=True) for _ in range(4)]
    for th in threads:
        th.start()
    try:
        while time.monotonic() - t_start < 9.0:
            c, n = sample()
            samples.append({"t": round(time.monotonic() - t_start, 2), "phase": "burst", "cpu_c": c, "nvme_c": n})
            if c >= ABORT_CPU_C or n >= ABORT_NVME_C:
                aborted = True
                break
            time.sleep(0.25)
    finally:
        stop_burst.set()
        for th in threads:
            th.join(timeout=1.0)

    # 4s cooldown
    cool_end = time.monotonic() + 4.0
    while time.monotonic() < cool_end:
        c, n = sample()
        samples.append({"t": round(time.monotonic() - t_start, 2), "phase": "cooldown", "cpu_c": c, "nvme_c": n})
        time.sleep(0.25)

    idle_cpu = [s["cpu_c"] for s in samples if s["phase"] == "idle"]
    burst_cpu = [s["cpu_c"] for s in samples if s["phase"] == "burst"]
    cool_cpu = [s["cpu_c"] for s in samples if s["phase"] == "cooldown"]
    idle_mean = statistics.mean(idle_cpu) if idle_cpu else 0.0
    burst_peak = max(burst_cpu) if burst_cpu else idle_mean
    cool_end_t = cool_cpu[-1] if cool_cpu else idle_mean
    delta_t = round(burst_peak - idle_mean, 2)
    rise_rate = round(delta_t / 6.0, 3)

    return {
        "poll_overhead_us_mean": round(statistics.mean(poll_lat_us), 1),
        "poll_overhead_us_p95": round(sorted(poll_lat_us)[94], 1),
        "idle_cpu_mean_c": round(idle_mean, 2),
        "idle_cpu_noise_std_c": round(statistics.pstdev(idle_cpu), 3) if len(idle_cpu) > 1 else 0.0,
        "burst_cpu_peak_c": round(burst_peak, 2),
        "cooldown_end_cpu_c": round(cool_end_t, 2),
        "delta_t_cpu_c": delta_t,
        "observed_rise_rate_c_per_s": rise_rate,
        "nvme_idle_c": samples[0]["nvme_c"] if samples else 0.0,
        "nvme_peak_c": max((s["nvme_c"] for s in samples), default=0.0),
        "hard_safety_abort_triggered": aborted,
        "samples_count": len(samples),
    }


def simulate_rc_thermal(profile: dict[str, float], governor: str, duration_s: int = 300) -> dict[str, object]:
    """Two-node coupled RC thermal ODE (Skadron et al. HotSpot style) with dt=0.5s."""
    dt = 0.5
    steps = int(duration_s / dt)
    t_amb = profile["t_amb"]
    t_cpu = t_amb + 10.0
    t_nvme = t_amb + 10.0
    t_chassis = t_amb + 5.0

    cpu_ceil = profile["cpu_safe_c"]
    cpu_crit = profile["cpu_crit_c"]
    nvme_ceil = profile["nvme_safe_c"]
    nvme_crit = profile["nvme_crit_c"]

    c_cpu, r_cpu = profile["c_cpu"], profile["r_cpu"]
    c_nvme, r_nvme = profile["c_nvme"], profile["r_nvme"]
    c_ch, r_ch, r_couple = profile["c_chassis"], profile["r_chassis"], profile["r_couple"]

    p_cpu_idle, p_cpu_max = profile["p_cpu_idle"], profile["p_cpu_max"]
    p_nvme_idle, p_nvme_max = profile["p_nvme_idle"], profile["p_nvme_max"]

    # State
    int_cpu = 0.0
    int_nvme = 0.0
    prev_cpu = t_cpu
    prev_nvme = t_nvme
    bb_cpu_paused = False
    bb_nvme_paused = False

    hist_cpu = []
    hist_nvme = []
    over_safe_s = 0.0
    hw_throttle_s = 0.0
    work_units = 0.0

    # Safe steady-state baseline reference: maximum simultaneous continuous work keeping T <= ceil
    # Approximated using decoupled steady power limit for normalized % throughput comparison
    p_cpu_safe_ss = (cpu_ceil - t_amb) / (r_cpu + 0.35 * r_ch)
    u_cpu_safe_ss = max(0.15, min(1.0, (p_cpu_safe_ss - p_cpu_idle) / max(p_cpu_max - p_cpu_idle, 1.0)))
    p_nvme_safe_ss = (nvme_ceil - t_amb) / (r_nvme + 0.35 * r_ch)
    u_nvme_safe_ss = max(0.15, min(1.0, (p_nvme_safe_ss - p_nvme_idle) / max(p_nvme_max - p_nvme_idle, 0.5)))

    for step in range(steps):
        t = step * dt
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
        elif governor == "T2_dual_domain_pid":
            # Predictive setpoint (margin 1.5 C below ceiling) with anti-windup + dT/dt damping
            sp_cpu = cpu_ceil - 1.5
            err_cpu = sp_cpu - t_cpu
            ctrl_cpu = 0.55 + 0.085 * err_cpu + 0.025 * int_cpu - 0.14 * d_cpu
            u_cpu_raw = max(0.15, min(1.0, ctrl_cpu))
            if (u_cpu_raw == ctrl_cpu) or (err_cpu * int_cpu < 0):
                int_cpu = max(-15.0, min(15.0, int_cpu + err_cpu * dt))
            u_cpu = u_cpu_raw

            sp_nvme = nvme_ceil - 1.5
            err_nvme = sp_nvme - t_nvme
            ctrl_nvme = 0.55 + 0.11 * err_nvme + 0.03 * int_nvme - 0.22 * d_nvme
            u_nvme_raw = max(0.15, min(1.0, ctrl_nvme))
            if (u_nvme_raw == ctrl_nvme) or (err_nvme * int_nvme < 0):
                int_nvme = max(-15.0, min(15.0, int_nvme + err_nvme * dt))
            u_nvme = u_nvme_raw
        else:  # T3_stage_aware_predictive_pid
            # Interleave CPU-heavy probe/hash vs NVMe-heavy prefetch when either domain nears ceiling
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

            # Smooth phase-coupling ramp (no step oscillation): shift I/O -> CPU when NVMe nears ceiling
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

        # Hardware PROCHOT / NVMe HCTM emergency clamp
        hw_clamped = False
        if t_cpu >= cpu_crit:
            u_cpu = min(u_cpu, 0.35)
            hw_clamped = True
        if t_nvme >= nvme_crit:
            u_nvme = min(u_nvme, 0.25)
            hw_clamped = True
        if hw_clamped:
            hw_throttle_s += dt
        if t_cpu > cpu_ceil or t_nvme > nvme_ceil:
            over_safe_s += dt

        p_cpu = p_cpu_idle + u_cpu * (p_cpu_max - p_cpu_idle)
        p_nvme = p_nvme_idle + u_nvme * (p_nvme_max - p_nvme_idle)

        # Coupled RC heat flow equations
        q_cpu_ch = (t_cpu - t_chassis) / r_couple
        q_nvme_ch = (t_nvme - t_chassis) / (r_couple * 1.8)
        t_cpu += dt * (p_cpu - (t_cpu - t_amb) / r_cpu - q_cpu_ch) / c_cpu
        t_nvme += dt * (p_nvme - (t_nvme - t_amb) / r_nvme - q_nvme_ch) / c_nvme
        t_chassis += dt * (q_cpu_ch + q_nvme_ch - (t_chassis - t_amb) / r_ch) / c_ch

        hist_cpu.append(t_cpu)
        hist_nvme.append(t_nvme)
        # Useful scan progress weights both CPU analysis and NVMe read throughput
        work_units += dt * (0.55 * u_cpu + 0.45 * u_nvme)

    ss_ref_work = duration_s * (0.55 * u_cpu_safe_ss + 0.45 * u_nvme_safe_ss)
    # Oscillation variance measured during steady-state window (last 200 s)
    steady_cpu = hist_cpu[int(100 / dt):]
    steady_nvme = hist_nvme[int(100 / dt):]
    return {
        "peak_cpu_c": round(max(hist_cpu), 2),
        "peak_nvme_c": round(max(hist_nvme), 2),
        "seconds_over_safe_ceil": round(over_safe_s, 1),
        "seconds_hw_throttled": round(hw_throttle_s, 1),
        "steady_cpu_var_c2": round(statistics.pvariance(steady_cpu), 2),
        "steady_nvme_var_c2": round(statistics.pvariance(steady_nvme), 2),
        "total_work_units": round(work_units, 1),
        "normalized_throughput_pct": round(100.0 * work_units / max(ss_ref_work, 1e-6), 1),
    }


def main() -> int:
    sensor_audit = audit_host_sensors()
    calibration = run_bounded_step_calibration()

    profiles = {
        "thin_light_ultrabook": {
            "t_amb": 25.0, "cpu_safe_c": 85.0, "cpu_crit_c": 95.0,
            "nvme_safe_c": 68.0, "nvme_crit_c": 80.0,
            "c_cpu": 24.0, "r_cpu": 2.95, "c_nvme": 12.0, "r_nvme": 14.5,
            "c_chassis": 95.0, "r_chassis": 1.65, "r_couple": 4.8,
            "p_cpu_idle": 4.0, "p_cpu_max": 45.0, "p_nvme_idle": 0.4, "p_nvme_max": 6.5,
        },
        "aged_dusty_laptop": {
            "t_amb": 26.0, "cpu_safe_c": 85.0, "cpu_crit_c": 95.0,
            "nvme_safe_c": 68.0, "nvme_crit_c": 80.0,
            "c_cpu": 22.0, "r_cpu": 3.98, "c_nvme": 11.0, "r_nvme": 19.6,
            "c_chassis": 90.0, "r_chassis": 2.23, "r_couple": 4.2,
            "p_cpu_idle": 4.0, "p_cpu_max": 42.0, "p_nvme_idle": 0.4, "p_nvme_max": 6.5,
        },
        "desktop_workstation_i5_11600k": {
            "t_amb": 23.0, "cpu_safe_c": 85.0, "cpu_crit_c": 100.0,
            "nvme_safe_c": 68.0, "nvme_crit_c": 80.0,
            "c_cpu": 55.0, "r_cpu": 0.58, "c_nvme": 26.0, "r_nvme": 4.8,
            "c_chassis": 350.0, "r_chassis": 0.45, "r_couple": 8.0,
            "p_cpu_idle": 8.0, "p_cpu_max": 125.0, "p_nvme_idle": 0.6, "p_nvme_max": 7.0,
        },
    }

    governors = [
        "T0_uncontrolled_max",
        "T1_reactive_bang_bang",
        "T2_dual_domain_pid",
        "T3_stage_aware_predictive_pid",
    ]
    sim_results = {
        pname: {gov: simulate_rc_thermal(pcfg, gov, duration_s=300) for gov in governors}
        for pname, pcfg in profiles.items()
    }

    h8_pass = int(sensor_audit["sentinel_anomaly_count"]) == 0
    ultra_t0 = sim_results["thin_light_ultrabook"]["T0_uncontrolled_max"]
    dusty_t0 = sim_results["aged_dusty_laptop"]["T0_uncontrolled_max"]
    h9_pass = (ultra_t0["seconds_hw_throttled"] == 0.0 and dusty_t0["seconds_hw_throttled"] == 0.0)

    ultra_t3 = sim_results["thin_light_ultrabook"]["T3_stage_aware_predictive_pid"]
    dusty_t3 = sim_results["aged_dusty_laptop"]["T3_stage_aware_predictive_pid"]
    desk_t3 = sim_results["desktop_workstation_i5_11600k"]["T3_stage_aware_predictive_pid"]
    ultra_t1 = sim_results["thin_light_ultrabook"]["T1_reactive_bang_bang"]
    h10_pass = (
        ultra_t3["seconds_hw_throttled"] == 0.0
        and dusty_t3["seconds_hw_throttled"] == 0.0
        and desk_t3["seconds_hw_throttled"] == 0.0
        and ultra_t3["seconds_over_safe_ceil"] <= 5.0
        and dusty_t3["seconds_over_safe_ceil"] <= 5.0
        and ultra_t3["steady_cpu_var_c2"] < ultra_t1["steady_cpu_var_c2"]
    )

    report = {
        "experiment": "exp5_dual_domain_thermal_control",
        "host_sensor_audit": sensor_audit,
        "real_hardware_step_calibration": calibration,
        "simulation_profiles": profiles,
        "simulation_results_300s": sim_results,
        "hypotheses": [
            {
                "id": "H8",
                "statement": "Naive sysfs hwmon parsing encounters zero invalid/sentinel thermal thresholds on real commodity hardware.",
                "threshold": "sentinel_anomaly_count == 0",
                "measured": f"sentinel_anomaly_count={sensor_audit['sentinel_anomaly_count']}, missing_crit_count={sensor_audit['missing_crit_count']}",
                "verdict": "ACCEPTED" if h8_pass else "REJECTED",
            },
            {
                "id": "H9",
                "statement": "Uncontrolled max-concurrency offline scanning (T0) stays free of hardware PROCHOT/NVMe HCTM throttling across plugged-in laptops.",
                "threshold": "ultrabook_hw_throttle_s == 0 AND dusty_hw_throttle_s == 0",
                "measured": f"ultrabook_t0_hw_throttle={ultra_t0['seconds_hw_throttled']}s (peak CPU {ultra_t0['peak_cpu_c']}C, NVMe {ultra_t0['peak_nvme_c']}C); dusty_t0_hw_throttle={dusty_t0['seconds_hw_throttled']}s",
                "verdict": "ACCEPTED" if h9_pass else "REJECTED",
            },
            {
                "id": "H10",
                "statement": "Stage-aware dual-domain predictive PID (T3) achieves 0 s hardware throttling, <= 5 s over safe ceiling, and lower oscillation variance than Bang-Bang (T1).",
                "threshold": "0s hw_throttle AND <=5s over_ceil AND var(T3) < var(T1)",
                "measured": f"ultrabook_t3: {ultra_t3['seconds_hw_throttled']}s throttle, {ultra_t3['seconds_over_safe_ceil']}s over, var={ultra_t3['steady_cpu_var_c2']} vs T1 var={ultra_t1['steady_cpu_var_c2']}; dusty_t3: {dusty_t3['seconds_hw_throttled']}s throttle, {dusty_t3['seconds_over_safe_ceil']}s over",
                "verdict": "ACCEPTED" if h10_pass else "REJECTED",
            },
        ],
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"Sensor anomalies: {sensor_audit['sentinel_anomaly_count']} sentinels, {sensor_audit['missing_crit_count']} missing crit")
    print(f"Hardware calibration: idle={calibration['idle_cpu_mean_c']}C -> burst={calibration['burst_cpu_peak_c']}C (delta={calibration['delta_t_cpu_c']}C, poll={calibration['poll_overhead_us_mean']} us)")
    for h in report["hypotheses"]:
        print(f"  {h['id']}: {h['verdict']} ({h['measured']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
