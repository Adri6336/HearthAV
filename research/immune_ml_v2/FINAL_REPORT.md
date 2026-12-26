# HearthImmune ML v2 (Session 4) — Final Research & Graduation Report

- **Branch:** `research/immune-ml-v2` (`main` untouched at `30ef008`)
- **Date:** December 25, 2026
- **Final Graduated Model:** **`M10f` (`H7h`)** — Zero-Equilibrium Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP Liquid Sentinel (`150 / 810` non-zero UINT8 synapses, `81.48%` sparse, `804 B` L1d SRAM, zero third-party runtime dependencies)
- **Independent Red-Team Verdict:** **UNCONDITIONAL `ACCEPT`** (Law 5h Final Audit — `180/180` non-dominated Critical/High historical probes + `14/14` brand-new unseen Law 5h probes, `0/560` corpus BTFR, `0` safety invariant breaks)
- **Formal Research Paper:** [`../papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md`](../papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md)

---

## 1. Headline Air-Gapped KVM VM Results (`S4_C0_BASELINE` → `S4_C11_H7H_M10F`)

| Metric | Baseline (`M0_PROD_ADAPTIVE_AE`) | Dense ODE-LTC (`M2`, `H2` REJECTED) | Final Graduated (`M10f★`, `H7h` ACCEPTED) | Improvement vs. Baseline |
| :--- | :---: | :---: | :---: | :---: |
| **8-Metric Composite Score** | `70.70%` | `91.82%` | **`99.21%`** | **`+28.51 pp`** |
| **Temporal Kill-Chain Recall (`TKCR`)** | `25.00%` | `100.00%` | **`100.00%` (`160/160`)** | **`+75.00 pp`** |
| **Benign Twin FPR (`BTFR`)** | `0.00%` | `0.00%` | **`0.00%` (`0/560` corpus)** | **Zero regression** |
| **Irregular-$\Delta t$ Robustness (`IDTR`)** | `62.50%` | `100.00%` | **`100.00%` (`80/80`)** | **`+37.50 pp`** |
| **Closed-Loop Healing (`HEBG`)** | `30.00%` (`78/78` files) | `86.15%` | **`93.65%` (`11/78` files, `100%` shadow, `0%` FCR)** | **`+63.65 pp`** |
| **Battery Efficiency (`BEEP`)** | `73.10%` | `48.40%` | **`100.00%`** | **`+26.90 pp`** |
| **Estimated Energy (Horowitz 45nm)** | `55.29 μJ/hr` | `739.97 μJ/hr` | **`17.211 μJ/hr`** | **`3.21×` lower (`43.0×` vs LTC)** |
| **Delta-LIF Quiescent Wakeup Skip** | `0.00%` | `0.00%` | **`92.30%`** | **`+92.30 pp`** |
| **KVM Inference `p99` Latency** | `39.90 μs` | `311.54 μs` | **`67.22 μs`** (`0.023%` CPU duty) | **`7.4×` under `500 μs` SLA** |
| **L1d Model Footprint** | `147` FP32 params | Dense FP32 | **`150` UINT8 NNZ (`81.48%` sparse, `804 B`)** | **40× below 32 KiB L1d** |
| **Anti-Poisoning (`APDR`) / Fuzz (`FRLA`) / Zero-Reg (`ZREG`)** | `100%` / `100%` / `100%` | `100%` / `100%` / `100%` | **`100%` / `100%` / `100%`** | **`57/57` KVM unit tests OK** |

---

## 2. Complete Hypothesis & Scientific Falsification Ledger (`H1`–`H7h`)

| ID | Cycle | Verdict | Summary & Scientific Evidence |
| :--- | :--- | :---: | :--- |
| **`H1`** | `S4-C0` | **ACCEPTED** | Quantified `M0` baseline deficiency (`70.70%` overall, `25%` TKCR, `62.5%` IDTR, `30%` HEBG, `55.29 uJ/hr`). |
| **`H2`** | `S4-C1` | **REJECTED** | Dense 6-step ODE-LTC (Hasani et al., 2021) hit `100%` TKCR/IDTR but burned `739.97 uJ/hr` (`13.4×` baseline; `BEEP = 48.4%`). |
| **`H3`** | `S4-C1` | **ACCEPTED** | Closed-form continuous-time models (`minGRU-CT`, `CfC`, `NCP-CfC`) matched ODE-LTC accuracy at `3.5×` lower energy; `OnlineHD` suffered `56.25%` FPR. |
| **`H4` / `H4b`** | `S4-C2` | **REVISED → ACCEPTED** | 1.58-bit ternary (`M7a`) lost precision (`13.12%` BTFR); quiescent-calibrated INT8 Delta-LIF models (`M4b`, `M7b`) hit `100%` BEEP (`14.3–16.0 uJ/hr`, `91.5%` skip). |
| **`H5`** | `S4-C3` | **REVISED** | Initial production graduation of `M4b` (`99.62%` internal KVM) falsified by `H6` Red-Team Wargame (`13/50` held). |
| **`H6`** | `S4-C4` | **ACCEPTED** | Independent Law 4 Wargame (`50` probes, 0 SHA-256 overlap) uncovered `RC-1..RC-10` and forced monotone dual-stage architecture. |
| **`H7`** | `S4-C5` | **REVISED** | `M8` closed all `50/50` `H6` probes; Law 5 audit (`8/25` new held) caught `write_delta` denominator anti-monotonicity (`L5-RC1`). |
| **`H7b`** | `S4-C5b` | **REVISED** | `M9b` (`210` NNZ) introduced 4-pillar sparse NCP wiring (`0/900` mono drops); Law 5b (`9/21`) caught `ent`/`cred` cliffs & unscoped swarm. |
| **`H7c`** | `S4-C6` | **REVISED** | `M10` (`177` NNZ) smoothed `_project_phi` + 3-tier cache + 256 KiB SHA-256; Law 5c (`10/20`) verified **Theorem 1** and caught idle-pumped `u_enc` (`L5C-RC1`). |
| **`H7d`** | `S4-C7` | **REVISED** | `M10b` (`177` NNZ) added active-gated `u_conf` + exact-$\tau$ skips (`0/4,000` idle rises); Law 5d (`15/20`) caught Job-2 mousetrap & `systemd` stem collision. |
| **`H7e`** | `S4-C8` | **REVISED** | `M10c` (`177` NNZ) passed `131/131` Crit/High historical; Law 5e (`8/20`) caught non-expiring swarm `seen` set (`L5E-RC1`) & 3/5-job periodic freeze (`L5E-RC2`). |
| **`H7f`** | `S4-C9` | **REVISED** | `M10d` (`160` NNZ) introduced **Theorem 2′** (Dual-Scale Exact Bateman) + Sliding-TTL swarm (`20/20` Law 5e, `14/16` Law 5f); Law 5f caught `u_lat` latch omission & resting fast bias. |
| **`H7g`** | `S4-C10` | **REVISED** | `M10e` (`160` NNZ) introduced **Theorem 3** (Zero-Anchored Fast Units, `0/10,000` idle rises, `16/16` Law 5f); Law 5g (`12/14`) caught `0.62%` `BTFR` & `~/Downloads/` AppImage freeze. |
| **`H7h`** | `S4-C11` | **ACCEPTED** | **`M10f` (`150` NNZ, `804 B` L1d) restored `0.00%` corpus BTFR (`0/560`), `100%` IDTR, `99.21%` KVM overall, `17.211 uJ/hr`, and earned Law 5h UNCONDITIONAL `ACCEPT` (`14/14` new + `180/180` Crit/High historical, `0` safety breaks)!** |

---

## 3. Production Changes & Revertibility Map

- **Graduated Production Files (registered across `subsystems.json`, `guard.py`, `recovery.py`, `build-setup.py`, `test_source_bundle.py`, and `HearthAV/docs/generated/`):**
  - [`HearthAV/src/immune/hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) — Zero-dependency `LiquidImmuneSentinel` (`M10f`, `150` NNZ, `804 B` L1d).
  - [`HearthAV/src/immune/hearth_immune.py`](../../HearthAV/src/immune/hearth_immune.py) — `ImmuneEngine.assess_telemetry()`, fail-closed `_safe_threshold()`, W2-7 freeze/thaw hooks (`handle_signal` lowered to `347` LOC ratchet).
  - [`HearthAV/tests/immune/test_hearth_immune_ml.py`](../../HearthAV/tests/immune/test_hearth_immune_ml.py) — `17` deterministic offline & adversarial unit tests (`57/57` immune tests OK in KVM).
- **Atomic Revert Command (if ever needed):** `git checkout main -- HearthAV/` (leaves `main` completely untouched at `30ef008`).

---

## 4. Artifact Inventory (`research/immune_ml_v2/`)

- **Specs & Literature:** `LITERATURE_REVIEW.md`, `DEFENSE_METRICS_SPEC.md`, `LAB_NOTEBOOK.md`, `FINAL_REPORT.md`
- **Disjoint Corpus & Benchmark Harness:** `corpus/telemetry_corpus.py`, `corpus/immune_benchmark_runner.py`, `corpus/data/{train,val,test}_traces.json`, `corpus/data/idtr_clusters.json`, `corpus/data/battery_workload.json`
- **Training & Exported Weights:** `experiments/train_and_ablate.py`, `experiments/train_h7*.py` (`h7`..`h7h`), `experiments/exported_weights/m10f_h7h_zero_eq_bateman_ncp.json`
- **KVM Reports & Figures:** `reports/s4_ablation_matrix.json`, `reports/s4_c0_baseline.json`..`s4_c11_h7h_m10f.json`, `reports/figures/s4_pareto_and_metrics.png`, `reports/figures/s4_adversarial_progression.png`
- **Preserved 8-Round Read-Only Red-Team Audit Trail:** `redteam/{h6_*, h7_law5_*, h7b_law5b_*, h7c_law5c_*, h7d_law5d_*, h7e_law5e_*, h7f_law5f_*, h7g_law5g_*, h7h_law5h_*}` (all 24 files intact!)
- **Live Scientific Tracker & GTK 3 Viewer:** `scripts/research_tracker_immune.py`, `gui/research_viewer_immune.py`, `state/{STATE,hypotheses,benchmarks}.json`, `state/events.jsonl`
