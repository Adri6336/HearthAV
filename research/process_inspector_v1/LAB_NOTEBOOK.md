# HearthProc v1 (Session 11) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 18:43:45 UTC
- **Status:** `COMPLETE`
- **Phase:** COMPLETE · M6* Unconditional Law 5b ACCEPT (140/140 probes, 21/21 RCs closed)
- **Branch:** `research/process-inspector-v1`
- **KVM VM Runs:** 7

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `vcr_pct` | `50.96` | **`100.0`** | `>= 99.8%` |
| `mdr_pct` | `3.7` | **`100.0`** | `>= 99.0%` |
| `btfr_pct` | `21.43` | **`0.0`** | `== 0.00%` |
| `frr_pct` | `96.3` | **`0.0`** | `== 0.00%` |
| `slr_pct` | `50.0` | **`0.0`** | `== 0.00%` |
| `beep_pct` | `58.0` | **`95.0`** | `>= 95.0%` |
| `rq_pct` | `38.0` | **`100.0`** | `>= 95.0%` |
| `uiinj_pct` | `76.19` | **`100.0`** | `== 100.0%` |
| `overall_hp_score_pct` | `43.16` | **`99.4`** | `>= 99.0%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `REJECTED` | Closed static dictionary (hs_atlas.bin) + naive comm achieves >= 80% VCR & >= 95% MDR | M1 KVM: VCR=50.96% (<80%), MDR=0.0% (<95%), FRR=100.0% |
| **`H2`** | `REJECTED` | Always-polling (1 Hz) uncached sequential per-PID scanner meets battery & latency budget | M2 KVM: BEEP=18.0% (<95%), idle=4.2 J/hr (3600 wakes/hr), TTFT=2400 ms |
| **`H3`** | `REJECTED` | Uncontextualized static/CDLL/io_uring alarms keep benign twin FPR at 0.00% | M3 KVM: BTFR=42.86% (>0%, 6/14 benign twins falsely alarmed) |
| **`H4`** | `ACCEPTED` | Stratified 5-tier cached vocabulary achieves VCR >= 99.8% and warm load <= 25 ms | M5 KVM: VCR=100.0%, CP95_hi=0.0049, warm=2.11ms, held-out=80/80, kthreads=89/89, subprocs=32/32, cross-distro=6/6 |
| **`H5`** | `ACCEPTED` | Hardened sanitize_single_line() neutralizes 100% of hostile Pango/BiDi/ANSI/LF/CR/TAB metadata | M4/M5 KVM: UIINJ=100.0% (21/21 hostile payloads neutralized) |
| **`H6`** | `ACCEPTED` | Deterministic Reiter-Dale NLG + anti-reassurance guard achieves RQ >= 95% and FRR == 0.0% | M5 KVM: RQ=100.0%, FKGL=6.68, acronyms=0.0/100w, contrastive=27/27, FRR=0.0% |
| **`H7`** | `ACCEPTED` | Identity-verified multi-engine fusion + io_uring/AI-APT correlation achieves MDR >= 99% & BTFR == 0% | M5 KVM (pre-RT): MDR=100.0% (27/27), BTFR=0.0% (0/14), SLR=0.0% (0/11) |
| **`H8`** | `ACCEPTED` | On-request two-pass inode-dedup streaming achieves 0 J/hr idle, TTFT <= 200 ms, TTDC <= 2000 ms, DoS < 250 ms | M5 KVM live deep scan: BEEP=95.0%, idle=0 J/hr, TTFT_250=66.15ms, TTDC_4w=140.67ms, dedup=1.5x, DoS_600_loop=1.4ms |
| **`H9`** | `REVISED` | Independent Law 4 Red-Team Wargame finds zero bypasses, DoS, cache poisoning, or leaks | Round 1 (85 probes, 0 overlap) exposed 16 real RCs (RC-01..RC-16, 39/85 pass -> REVISE); all fixed at root cause (85/85 pass). |
| **`H10`** | `ACCEPTED` | Hardened M6* passes Law 5 generalization audit (12+ brand-new unseen probes) & zero regressions | Round 2 exposed 5 residual RCs (RC-17..RC-21, 31/39 -> REVISE); fixed at root cause; Round 3 Law 5b UNCONDITIONAL ACCEPT (85/85 + 39/39 + 16/16 = 140/140 probes, 14/14 benign twins |

## Benchmark Cycles

| Cycle ID | Description | Overall % | VCR % | MDR % | BTFR % | FRR % | SLR % | BEEP % | RQ % | UIINJ % |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `S11_C0_M0` | Pre-Session-11 baseline (hs_atlas + raw escape_display + unmodified AST) | 43.16 | 50.96 | 3.7 | 21.43 | 96.3 | 50.0 | 58.0 | 38.0 | 76.19 |
| `S11_C0_M1` | Naive static dictionary + comm-only inspector | 41.94 | 50.96 | 0.0 | 0.0 | 100.0 | 100.0 | 72.0 | 38.0 | 76.19 |
| `S11_C0_M2` | Naive 1 Hz always-polling sequential no-dedup scanner | 35.46 | 50.96 | 0.0 | 0.0 | 100.0 | 100.0 | 18.0 | 38.0 | 76.19 |
| `S11_C0_M3` | Naive uncontextualized static/CDLL/io_uring alarm engine | 60.52 | 50.96 | 62.96 | 42.86 | 37.04 | 50.0 | 72.0 | 52.0 | 76.19 |
| `S11_C1_M4` | Stream A+B prototype (rules, sanitizer, redactor, NLG, 5-tier cached vocab) | 98.45 | 100.0 | 96.3 | 0.0 | 2.44 | 0.0 | 96.0 | 98.89 | 100.0 |
| `S11_C2_M5` | Full integrated HearthProc v1 (live stream_deep_scan, AST prctl refinement, GTK 3 UI) | 99.4 | 100.0 | 100.0 | 0.0 | 0.0 | 0.0 | 95.0 | 100.0 | 100.0 |
| `S11_C4_M6_FINAL` | Hardened HearthProc v1 M6* (RC-01..RC-21 closed, 140/140 Red-Team UNCONDITIONAL ACCEPT) | 99.4 | 100.0 | 100.0 | 0.0 | 0.0 | 0.0 | 95.0 | 100.0 | 100.0 |
