# Refinement Audit v1 — Defense & Detection Metrics Specification

- **Program:** `refinement_audit_v1` — Evidence-Driven Refinement of HearthAV Zero-Execution Static & Runtime Engines
- **Branch:** `research/refinement-audit-v1`
- **Data Source:** `HearthAV-Research-Data` (`research/iso_corpus_lab/export_repo/`, commit `121b5a3`)
  - `scan-data/` v1 (`1,515,403` unique `(sha256, ext)` rows, `290,638` counterfactual triplets)
  - `ambient-data/` v1 (`4 × 3,600 s`, `281,268` exact 16-channel samples)
- **Strict Policy:** Zero ClamAV anywhere; TESSERACT zero data leakage (`train+val` only during development/refinement; held-out `test` evaluated **once** at the end); root-cause structural fixes only (zero hardcoded distro package allowlists); Regime-3 Python ↔ Rust parity.

---

## 1. Non-Compensatory Veto Aggregation Gates

No weighted average may mask a failing veto gate:

| # | Key | Metric | Statistical Estimator (`HearthAV/tools/audit_lab/stats.py`) | Target Gate | Veto |
| :-: | :--- | :--- | :--- | :--- | :-: |
| 1 | `py_benign_fpr_pct` | Python strict benign FPR (`benign_os_base` + `benign_dev_docs`) | `clopper_pearson_ci(fp, n)` + `base_rate_ppv` at $\pi \in \{10^{-3}, 10^{-4}\}$ | `< 0.05%` ($\text{PPV}_{\pi=10^{-4}} > 15\%$) | **YES** |
| 2 | `rs_benign_fpr_pct` | Rust strict benign FPR (`benign_os_base` + `benign_dev_docs`) | `clopper_pearson_ci(fp, n)` + `base_rate_ppv` at $\pi \in \{10^{-3}, 10^{-4}\}$ | `< 0.05%` ($\text{PPV}_{\pi=10^{-4}} > 15\%$) | **YES** |
| 3 | `redteam_recall_pct` | `redteam_offensive_payload` recall + Tier-A offensive twins | `clopper_pearson_ci(tp, n)` | `>= 2.80%` Py / `>= 2.60%` Rs ISO; `100%` Tier-A twins | **YES** |
| 4 | `py_rs_kappa` | Python ↔ Rust `hearth-probe` agreement | `cohens_kappa([[both, py_only], [rs_only, neither]])` | `>= 0.90` | **YES** |
| 5 | `py_p99_ms` | Python static scan latency `p99` (+ `> 250 ms` count) | `order_statistic_quantile_ci` / empirical quantiles | `< 50.0 ms`, `> 80%` drop in `> 250 ms` | **YES** |
| 6 | `rs_p99_ms` | Rust static scan latency `p99` (+ `> 250 ms` count) | `order_statistic_quantile_ci` / empirical quantiles | `< 15.0 ms`, `> 80%` drop in `> 250 ms` | **YES** |
| 7 | `deep_cf_unowned_mvm_pct` | Clean `cf_unowned` `microvm_recommended` rate | `clopper_pearson_ci(k, n)` | `< 1.0%`; clean mean risk `< 15.0`; `0` on `T4` truncated tampered | **YES** |
| 8 | `immune_calm_skip_p02_08_pct` | `HearthImmune ML v2` calm-skip in `P02`/`P03`/`P08` | Ratio of skipped ticks with `0` benign alerts & `100%` attack wake | Improved over `train+val` baseline with `0` benign alerts | YES (0 alerts) |
| 9 | `immune_p12_max_norm` | `HearthImmune ML v2` max `state_norm` in `P11`/`P12` | Max L2 norm over replay ticks under elapsed `obs_ts` | `<= 0.45` | YES |

---

## 2. TESSERACT Split Discipline

1. **Static (`scan-data/`):** All exploration, root-cause clustering, rule/threshold tuning, and iterative `H1..Hn` cycles operate strictly on `ml_split in ("train", "val")` (`content_sha256`-grouped). `ml_split == "test"` is evaluated **exactly once** after code freeze.
2. **Runtime (`ambient-data/`):** Refinement operates on chronological `split in ("train", "val")` (`0–50 min`). `split == "test"` (`50–60 min`) and leave-one-distro-out checks are evaluated once after code freeze.
3. **Dual-Tier Harness:**
   - **Tier A (`benchmark_ra1.py`):** Deterministic local minimal-pair benign/offensive twins + Deep v1 counterfactual suite + `ambient-data/` `train+val` replay + latency stress fixtures (`< 30 s`/cycle).
   - **Tier B (`reprobe_iso_slice_kvm.py`):** Air-gapped KVM re-probing of real ISO files from `research/corpus/{benign,redteam}/` (never mounted on host; `nosuid,nodev,noexec`; `-nic none`).

---

## 3. Root-Cause-Only & Anti-Spoofing Invariants

Every false-positive suppression guard introduced in `H1`–`Hn` must satisfy a paired adversarial twin test proving an attacker cannot bypass detection by prepending/forging that marker:
- Binary `.mo` gate requires structurally valid header (`revision <= 1`, in-bounds string tables), not bare 4-byte magic.
- SYSLINUX COM32R exemption requires `EM_386` + `DT_NEEDED` `*.c32` **and** zero Linux raw syscall shellcode / suspicious `.rodata` cribs.
- Troff/doc/info/changelog suppression requires zero `#!` shebang **and** zero Stage-1 decoded/obfuscated views.
- GNU `ar` `//` long-name resolution strictly checks resolved member names for `..`, leading `/`, or `\x00`.
- `HearthImmune ML v2` calm-gate widening (`0.010 → 0.080` on `xv[12]`) applies **only** when `orig == 0` (verified trusted origin) and `xv[13] <= 0.030` (quiet entropy/destructive channel).
