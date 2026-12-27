# HearthProc v1 (Session 11) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 18:24:03 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 2 · Implementing HearthProc v1 (M4 → M5)
- **Branch:** `research/process-inspector-v1`
- **KVM VM Runs:** 4

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `vcr_pct` | `50.96` | **`50.96`** | `>= 99.8%` |
| `mdr_pct` | `3.7` | **`3.7`** | `>= 99.0%` |
| `btfr_pct` | `21.43` | **`21.43`** | `== 0.00%` |
| `frr_pct` | `96.3` | **`96.3`** | `== 0.00%` |
| `slr_pct` | `50.0` | **`50.0`** | `== 0.00%` |
| `beep_pct` | `58.0` | **`58.0`** | `>= 95.0%` |
| `rq_pct` | `38.0` | **`38.0`** | `>= 95.0%` |
| `uiinj_pct` | `76.19` | **`76.19`** | `== 100.0%` |
| `overall_hp_score_pct` | `43.16` | **`43.16`** | `>= 99.0%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `REJECTED` | Closed static dictionary (hs_atlas.bin) + naive comm achieves >= 80% VCR & >= 95% MDR | M1 KVM: VCR=50.96% (<80%), MDR=0.0% (<95%), FRR=100.0% |
| **`H2`** | `REJECTED` | Always-polling (1 Hz) uncached sequential per-PID scanner meets battery & latency budget | M2 KVM: BEEP=18.0% (<95%), idle=4.2 J/hr (3600 wakes/hr), TTFT=2400 ms |
| **`H3`** | `REJECTED` | Uncontextualized static/CDLL/io_uring alarms keep benign twin FPR at 0.00% | M3 KVM: BTFR=42.86% (>0%, 6/14 benign twins falsely alarmed) |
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
| `S11_C0_M0` | Pre-Session-11 baseline (hs_atlas + raw escape_display + unmodified AST) | 43.16 | 50.96 | 3.7 | 21.43 | 96.3 | 50.0 | 58.0 | 38.0 | 76.19 |
| `S11_C0_M1` | Naive static dictionary + comm-only inspector | 41.94 | 50.96 | 0.0 | 0.0 | 100.0 | 100.0 | 72.0 | 38.0 | 76.19 |
| `S11_C0_M2` | Naive 1 Hz always-polling sequential no-dedup scanner | 35.46 | 50.96 | 0.0 | 0.0 | 100.0 | 100.0 | 18.0 | 38.0 | 76.19 |
| `S11_C0_M3` | Naive uncontextualized static/CDLL/io_uring alarm engine | 60.52 | 50.96 | 62.96 | 42.86 | 37.04 | 50.0 | 72.0 | 52.0 | 76.19 |
