# HearthProc v1 (Session 11) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 18:22:11 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 0 · Toolkit Bootup & Falsifiable Hypotheses
- **Branch:** `research/process-inspector-v1`
- **KVM VM Runs:** 0

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `vcr_pct` | `—` | **`—`** | `>= 99.8%` |
| `mdr_pct` | `—` | **`—`** | `>= 99.0%` |
| `btfr_pct` | `—` | **`—`** | `== 0.00%` |
| `frr_pct` | `—` | **`—`** | `== 0.00%` |
| `slr_pct` | `—` | **`—`** | `== 0.00%` |
| `beep_pct` | `—` | **`—`** | `>= 95.0%` |
| `rq_pct` | `—` | **`—`** | `>= 95.0%` |
| `uiinj_pct` | `—` | **`—`** | `== 100.0%` |
| `overall_hp_score_pct` | `—` | **`—`** | `>= 99.0%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `PROPOSED` | Closed static dictionary (hs_atlas.bin) + naive comm achieves >= 80% VCR & >= 95% MDR |  |
| **`H2`** | `PROPOSED` | Always-polling (1 Hz) uncached sequential per-PID scanner meets battery & latency budget |  |
| **`H3`** | `PROPOSED` | Uncontextualized static/CDLL/io_uring alarms keep benign twin FPR at 0.00% |  |
| **`H4`** | `PROPOSED` | Stratified 5-tier cached vocabulary achieves VCR >= 99.8% and warm load <= 25 ms |  |
| **`H5`** | `PROPOSED` | Hardened sanitize_single_line() neutralizes 100% of hostile Pango/BiDi/ANSI/LF/CR/TAB metadata |  |
| **`H6`** | `PROPOSED` | Deterministic Reiter-Dale NLG + anti-reassurance guard achieves RQ >= 95% and FRR == 0.0% |  |
| **`H7`** | `PROPOSED` | Identity-verified multi-engine fusion + io_uring/AI-APT correlation achieves MDR >= 99% & BTFR == 0% |  |
| **`H8`** | `PROPOSED` | On-request two-pass inode-dedup streaming achieves 0 J/hr idle, TTFT <= 200 ms, TTDC <= 2000 ms, DoS < 250 ms |  |
| **`H9`** | `PROPOSED` | Independent Law 4 Red-Team Wargame finds zero bypasses, DoS, cache poisoning, or leaks |  |
| **`H10`** | `PROPOSED` | Hardened M6* passes Law 5 generalization audit (12+ brand-new unseen probes) & zero regressions |  |

## Benchmark Cycles

| Cycle ID | Description | Overall % | VCR % | MDR % | BTFR % | FRR % | SLR % | BEEP % | RQ % | UIINJ % |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
