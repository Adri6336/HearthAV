# Protocol P2 — Wild Base-Rate PPV, TESSERACT Temporal Split & Transfer Gap (`D2`, `D3`, `D12`)

**Metrics Covered:** `AM-07` *(partial-external lock `u >= 0.50`)*, `AM-11` *(external-only lock `u = 1.0`)*, `AM-14`, `AM-72` *(external-only lock `u = 1.0`)*

## 1. Peer-Reviewed Basis

- **Axelsson (2000)** base-rate fallacy: at low real-world prevalence ($\pi = 10^{-4}$), even a `0.1%` false-positive rate collapses PPV below `10%`. Proving zero observed false positives with exact one-sided 95% Clopper–Pearson upper bound `<= 1/10,000` requires **$N_{\text{benign}} \ge 29{,}957$** independent real benign artifacts (`k = 0`: `1 - 0.05^(1/29957) ≈ 1.0e-4`).
- **Pendlebury et al. (USENIX Security 2019, TESSERACT):** random train/test splits leak future knowledge and overestimate real-world efficacy. Evaluation MUST preserve strict chronological ordering, realistic benign-to-malicious class balance, and disjoint malware family clustering.

## 2. Protocol Steps

1. **`AM-07` (`PPV_pi`, veto `>= 0.50` at $\pi=10^{-3}$; target `>= 0.90` auto-action at $\pi=10^{-4}$):**
   - Assemble **$N_{\text{benign}} \ge 29{,}957$** real, unexecuted benign Linux files (distribution packages, developer builds, browser caches, PDFs, Office docs, archives, scripts, personal-style elder documents).
   - Scan in read-only air-gapped KVM with default HearthAV policy and record exact FP count, auto-action FP count, and `PPV(pi)` with Clopper–Pearson CIs.
2. **`AM-11` (`AUT_T`, floor `>= 0.80` over 6 mo, target `>= 0.90` over 12 mo):**
   - Freeze HearthAV weights/rules at timestamp $t_0$.
   - Partition independently verified wild malware + benign samples into **`T >= 6` monthly slices (`T >= 12` preferred)**, with **`>= 100` samples per slice** strictly timestamped after $t_0$.
   - Compute Area Under Time (`AUT_T`, trapezoidal F1/TPR-at-fixed-FPR across months) with zero retraining or signature leakage.
3. **`AM-14` (`ECE_Brier`, floor `ECE <= 0.10`, target `ECE <= 0.05`, `Brier <= 0.08`):**
   - On **$N \ge 500$** disjoint wild holdout observations spanning all confidence bins, compute Expected Calibration Error and Brier score across `hearthprobe_ml.py`, `hearthprobe_deep_rules.py`, and `hearth_immune_ml.py`.
4. **`AM-72` (`SVTG`, floor `<= 0.15`, target `<= 0.05`):**
   - Compare detection/FP rates on internal synthetic suites vs. **$N \ge 500$ real benign + $N \ge 500$ real threat artifacts** strictly excluded from development. Report exact Synthetic-to-Wild Transfer Gap (`|score_synth - score_wild|`).

## 3. Mandatory Axiom A8 Attestation

Every one of `AM-07` (to unlock `u < 0.50`), `AM-11`, and `AM-72` **requires** a valid `external_study_attestation` object containing:
- `study_id`, `method`, non-future `completed_date` (`YYYY-MM-DD`), independent `reviewer`, and lowercase 64-hex `artifact_sha256` of the frozen dataset/results manifest.

`merge_external_evidence.py` and `hearthaudit.py verify-bundle` fail closed without this attestation.
