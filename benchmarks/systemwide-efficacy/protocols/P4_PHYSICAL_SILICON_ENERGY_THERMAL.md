# Protocol P4 — Physical Silicon Energy, Wakeups, Latency & Thermal Governance (`D9`)

**Metrics Covered:** `AM-49`, `AM-50` *(external-only lock `u = 1.0`)*, `AM-51`, `AM-52`, `AM-53` *(external-only lock `u = 1.0`)*, `AM-54`  
**Telemetry Template:** [`../templates/p4_energy_telemetry.template.csv`](../templates/p4_energy_telemetry.template.csv)

## 1. Why Emulators Cannot Replace Physical Silicon

Hypervisors distort C-state residency, timer coalescing, RAPL package power, battery coulomb-counter dynamics, and NVMe/CPU thermal throttling. Both `AM-50` and `AM-53` are **hard-locked by Axiom A8** until measured on physical hardware.

## 2. Paired Randomized AB/BA Experimental Design

- **Hardware panel:** At least 2 laptops (1 Intel with RAPL, 1 AMD with `amd_energy`/battery coulomb counter); optionally add an inline USB-C PD wattmeter for ground-truth wall power.
- **Controlled environment:** Airplane mode ON, fixed display brightness (e.g., 50%), fixed ambient temperature, identical AC/battery state, background indexers paused, thermal cool-down between blocks (`T_cpu <= 45°C`).
- **Order:** Randomized paired `AB` / `BA` blocks (`A` = baseline without HearthAV; `B` = HearthAV active in default quiet profile; optional `C` = enhanced profile). Run `>= 3` paired blocks per workload (idle desktop 60 min, browser + editor 30 min, large compile/archive copy 15 min).

## 3. Measurements

1. **`AM-49` (`IWR`):** Record `turbostat` / `powertop` wakeups/hr and deep C-state (`C8`/`C10` or `PC6`) residency delta.
2. **`AM-50` (`DeltaE_hr`, external-only lock):** Record delta Joules/hour and Wh/hour from RAPL, `amd_energy`, battery discharge (`upower`/coulomb counter), and optional inline wattmeter. Compute paired AB/BA 95% confidence interval.
3. **`AM-51` (`TailLat_EVT`):** Collect **$N \ge 2{,}995$** bare-metal scan/hook latency samples; fit Peaks-Over-Threshold Generalized Pareto (POT-GPD) tail quantiles (`p99`, `p99.9`).
4. **`AM-52` (`WSMF`):** Record steady-state PSS/RSS and peak memory across idle and burst scans.
5. **`AM-53` (`TTGF`, external-only lock):** Sweep sustained NVMe/CPU load while logging CPU package temp, NVMe SMART composite temp, and kernel thermal-throttle event counts (`sensors`, `nvme smart-log`).
6. **`AM-54` (`VCE`):** Measure actual energy ratio between always-on deep probing vs. `CueKind::DeepProbe` VoI-gated escalation.

## 4. Mandatory Attestation

Populate [`../templates/p4_energy_telemetry.template.csv`](../templates/p4_energy_telemetry.template.csv), compute its lowercase 64-hex SHA-256, and attach `external_study_attestation` records for `AM-50` and `AM-53`.
