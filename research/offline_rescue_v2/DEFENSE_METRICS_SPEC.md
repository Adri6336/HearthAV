# HearthRescue v2 (Session 12) — Quantitative Defense Metrics Specification

**Program:** HearthRescue v2 (`research/offline_rescue_v2/`, implementing & extending Proposal `offline_rescue_v1`)  
**Branch:** `research/offline-rescue-v2` (base `main` @ `9afd1d2` — **`main` untouched**)  
**Methodology:** HearthAV Adversarial Scientific Method (Laws 1–7, air-gapped Linux 6.8 KVM guest `hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4)  
**Date:** December 27, 2026

---

## 1. Moved-Goalpost Evaluation Philosophy

Proposal `offline_rescue_v1` established a `12.5%` baseline coverage gap, ClamAV-first RSS/speed bottleneck (`7.62 s` cold, `968 MiB` RSS/worker, `17.81 MiB/s`), `33.33%` stealth recall, live `65,261.85°C` NVMe sentinel traps, and `T3` minor thermal overshoot (`7.0 s / 5.5 s`). Session 12 moves the goalpost further to **unplugged DC laptop battery physics, live-instantiated `V_live ↔ V_off` cross-view handoff, tamper-resistant multi-distro provenance, AI-APT multi-hop persistence graphs, hostile telemetry/UI fuzzing, and 3-round independent Red-Team audits** — with **`0.0 J/hr` desktop idle** and **zero workflow interruption**.

---

## 2. Nine Quantitative Primary KPIs & Hard Acceptance Gates

| # | Metric Key | Name | Gate | Direction | Definition |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `str_pct` | Stealth & AI-APT Recall (`STR`) | `>= 99.0%` | Higher ↑ | Fraction of `>= 32` L1–L7 stealth, bootkit, rawfs, provenance-tamper, kernel/eBPF, AI-APT persistence & residual ClamAV-Last vectors detected. |
| 2 | `btfr_pct` | Benign-Twin FPR (`BTFR`) | `== 0.00%` | Lower ↓ | Fraction of `>= 16` minimal-pair benign twins (`ping` `cap_net_raw`, zstd firmware, verified `dpkg`/`rpm`/`pacman` binaries, Timeshift snapshots, benign configs, dual-boot Windows ESP, UTF-8 names) producing uncontextualized `HIGH`/`CRITICAL` alarms. |
| 3 | `cvr_pct` | ClamAV Workload Reduction (`CVR`) | `>= 75.0%` | Higher ↑ | Percentage of files/bytes excluded from Stage-7 ClamAV via anchored provenance + `(dev,ino)`/`SHA-256` dedup, WITH `0 MiB` ClamAV RSS during Stages 0–6. |
| 4 | `ttfcf_s` | Time-to-First-Critical-Finding (`TTFCF`) | `<= 15.0 s` | Lower ↓ | Modeled/measured time on an 8 GiB representative volume until the first critical L1–L6 finding surfaces (`>= 100×` faster than `M0`). |
| 5 | `beep_pct` | Battery & Energy Score (`BEEP`) | `>= 96.0%` | Higher ↑ | Composite: `0.25·idle(0 J/hr) + 0.25·quick_savings(>=10×) + 0.20·full_savings(>=3.5×) + 0.15·low_batt_checkpoint(100%) + 0.15·backlight_dim_safe`. |
| 6 | `therm_pct` | Tri-Domain Thermal Safety (`THERM`) | `== 100.0%` | Higher ↑ | Across all 4 coupled RC ODE profiles (Desktop AC, Ultrabook AC, Dusty AC, Ultrabook DC): `0.0 s` HW throttle, `0.0 s` safe-ceiling overshoot (`H10b`), steady CPU var `<= 0.5 °C²`, NVMe `<= 68°C AC / 60°C DC`, Battery `<= 42°C`. |
| 7 | `sentinel_pct` | Telemetry & Power Fuzz Safety (`SENTINEL`) | `== 100.0%` | Higher ↑ | Fraction of `>= 15` hostile `hwmon`/`power_supply` fixtures (`65,261.85°C`, missing `crit`, `NaN`/`Inf`, symlinks, hot-unplug, `scope=Device` mouse battery, `14%` SoC, `46°C` cell) safely handled with `0` crashes. |
| 8 | `uiinj_frr_pct` | UI Sanitization & Epistemic Honesty | `== 100.0%` | Higher ↑ | `0.5·UIINJ + 0.5·(100 - FRR)`: `100%` neutralization of `>= 20` ANSI/OSC/DCS/BiDi/Pango/newline/tab/surrogate payloads AND `0%` forbidden reassurance + explicit SPI-flash & partial-scan disclosure. |
| 9 | `xview_pct` | Cross-View & Tamper Integrity (`XVIEW`) | `== 100.0%` | Higher ↑ | `V_live ↔ V_off ↔ V_pkg` detection of hidden rootkit files, hash lies, tampered/replayed/truncated/missing live snapshots, plus `100%` zero regression (`ZREG`). |

### Overall Composite Score (`overall_or_score_pct`, Gate: `>= 99.0%`)

$$\text{TTFCF\_score} = \text{clip}\!\left(100 \cdot \left(1 - \max(0, \text{ttfcf\_s} - 15.0) / 100.0\right), 0, 100\right)$$

$$\text{Overall} = 0.20\,\text{STR} + 0.14\,(100-\text{BTFR}) + 0.08\,\text{CVR} + 0.08\,\text{TTFCF\_score} + 0.12\,\text{BEEP} + 0.10\,\text{THERM} + 0.08\,\text{SENTINEL} + 0.10\,\text{UIINJ\_FRR} + 0.10\,\text{XVIEW}$$

*(Plus hard per-metric gates: every single KPI above must individually meet its gate; a high composite cannot hide a single gate failure.)*

---

## 3. Controlled Ablation Models (`M0`–`M6★`)

| Model | Description | Scientific Purpose |
| :--- | :--- | :--- |
| **`M0`** | Shipped Rescue Baseline (ClamAV-first eager *N* workers, ext4-only mounted VFS, static post-scan ref, no thermal/battery governor, no `V_live`) | Honest baseline (`S12_C0_BASELINE`, falsifies `H1`) |
| **`M1`** | Eager ClamAV-First on Unplugged DC Battery (no quick mode, no dimming, no auto-checkpoint, uncontrolled concurrency) | Falsifies eager scanning on laptops (`H2`) |
| **`M2`** | Unanchored Local `dpkg` Bypass + Bang-Bang Thermal (`T1`) | Falsifies unanchored local DB suppression & bang-bang oscillation (`H3`) |
| **`M3`** | Unsanitized `hwmon` (`65,261.85°C` trap) + `offline_rescue_v1` `T3` (`1.2°C` margin, `+15%` boost) | Falsifies unsanitized sysfs & tight `T3` margin (`H4`) |
| **`M4`** | Stream A + Stream B Standalone (`rescue_power_therm.py` `H10b` + `rescue_provenance.py` + `rescue_pipeline.py`) | Measures isolated gains of `H5`, `H6`, `H7` |
| **`M5`** | Full Integrated `HearthRescue v2` (`host.py` `V_live` + `controller.py` + `app.py` + `offline_ui.py` + `offline_report.py` + `base.sh`) | Pre-Red-Team integrated system (`H8`, `H9`) |
| **`M6★`** | **3-Round Independent Red-Team-Hardened `HearthRescue v2`** (`RC-*` closed at root cause) | Final candidate achieving Law 5b **`UNCONDITIONAL ACCEPT`** |
