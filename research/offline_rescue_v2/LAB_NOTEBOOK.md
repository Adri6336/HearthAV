# HearthRescue v2 (Session 12) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 19:08:21 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 0 · Toolkit Bootup & Falsifiable Hypotheses
- **Branch:** `research/offline-rescue-v2`
- **KVM VM Runs:** 0

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `str_pct` | `—` | **`—`** | `>= 99.0%` |
| `btfr_pct` | `—` | **`—`** | `== 0.00%` |
| `cvr_pct` | `—` | **`—`** | `>= 75.0%` |
| `ttfcf_s` | `—` | **`—`** | `<= 15.0 s` |
| `beep_pct` | `—` | **`—`** | `>= 96.0%` |
| `therm_pct` | `—` | **`—`** | `== 100.0%` |
| `sentinel_pct` | `—` | **`—`** | `== 100.0%` |
| `uiinj_frr_pct` | `—` | **`—`** | `== 100.0%` |
| `xview_pct` | `—` | **`—`** | `== 100.0%` |
| `overall_or_score_pct` | `—` | **`—`** | `>= 99.0%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `PROPOSED` | Shipped Rescue baseline (M0) covers L1-L7 stealth threats and TTFCF <= 15s |  |
| **`H2`** | `PROPOSED` | Eager ClamAV-first on unplugged DC battery (M1) stays within energy & thermal budgets |  |
| **`H3`** | `PROPOSED` | Unanchored local dpkg bypass + bang-bang thermal (M2) is tamper-proof and smooth |  |
| **`H4`** | `PROPOSED` | Unsanitized hwmon + offline_rescue_v1 T3 (1.2 C margin, +15% boost) (M3) is safe |  |
| **`H5`** | `PROPOSED` | Tri-Domain HearthThermPower (H10b: 2.5 C margin, +8% boost) eliminates overshoot & protects battery |  |
| **`H6`** | `PROPOSED` | Multi-distro anchored provenance (dpkg+APT+FDO, rpm SQLite, pacman mtree) blocks DB forgery |  |
| **`H7`** | `PROPOSED` | 8-stage Forensic-First + single-pass I/O + lazy ClamAV-Last achieves STR>=99%, TTFCF<=15s & BEEP>=96% |  |
| **`H8`** | `PROPOSED` | Live-instantiated V_live<->V_off handoff & multi-FS Rescue integration closes rootkit gap cleanly |  |
| **`H9`** | `PROPOSED` | Progressive plain-English Rescue UX achieves UIINJ=100% & FRR=0% with honest firmware boundaries |  |
| **`H10`** | `PROPOSED` | Independent Law 4 Red-Team Wargame (>=80 SHA-256-disjoint probes) finds zero unmitigated defects |  |
| **`H11`** | `PROPOSED` | Blue-Team root-cause fixes generalize to Law 5 Round 2 unseen variants (>=30 new probes) |  |
| **`H12`** | `PROPOSED` | Law 5b Final Convergence achieves UNCONDITIONAL ACCEPT with all 9 KPIs green on M6* |  |

## Benchmark Cycles

| Cycle ID | Description | Overall % | STR % | BTFR % | CVR % | TTFCF s | BEEP % | THERM % | SENT % | UI/FRR % | XVIEW % |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
