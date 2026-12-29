# HearthAudit v1 (Session 18) — Defense Metrics & Moved-Goalpost Specification

**Program:** `research/auditing-methods/` (Session 18: *HearthAudit v1*)  
**Branch:** `research/auditing-methods-v1` (base `main` at `477953c7`; **`main` untouched**)  
**Date:** December 28, 2026  
**Mission & Moral Imperative:** Protect ordinary Linux users—especially elders relying on family-installed Linux desktops to stay safe on a complex and dangerous internet—through **real, non-intrusive, falsifiable, scalable, and tamper-evident scientific auditing** rather than unvalidated marketing claims.

---

## 1. Why Move the Goalpost Beyond Static Baseline v0?

The initial `research/auditing-methods/` toolkit established 72 empirical metrics (`AM-01`–`AM-72`), Axioms `A1`–`A10`, and a zero-dependency statistical library—but its runner (`toolkit/audit_schema.py`) only inspected **6/72 (`8.33%`)** static metrics, leaving `mean_epistemic_u = 0.9201` (`66/72` unmeasured at `u = 1.0`). Worse, it lacked:
- A **Two-Layer Epistemic Verdict Algebra** separating automated offline/KVM assurance from metrics that genuinely require physical hardware, wild feeds, or human participants;
- A **tamper-evident, anytime-valid sequential auditing ledger** (`SAV-Audit`, Waudby-Smith & Ramdas 2024; Shin, Ramdas & Rinaldo 2024; Crosby & Wallach 2009);
- **Structural near-duplicate detection (`AM-67`)** defeating paraphrase/rename leakage without falsely flagging short minimal-pair benign twins (Broder 1997; Allamanis 2019);
- **Live executable probes** exercising HearthAV's real Python/KVM defense, LangSec, ML supply-chain, confinement, privacy, MCP, UI-sanitization, Pillai crash-consistency, and Elder benign-twin surfaces; and
- **CIRS-coupled selective execution** enabling fast continuous auditing at scale (`>= 4×` speedup on Tier 0–2 diffs with `100%` targeted regression recall).

---

## 2. Session 18 KPI Definitions & Quantitative Pass Gates

All binomial rates report **exact Clopper–Pearson 95% confidence intervals** (Clopper & Pearson, 1934). Latency metrics report **distribution-free order-statistic quantiles** (`q = 0.99`, `N >= 299` where sampled). Aggregation uses **non-compensatory veto logic** (Theorem 1 — no weighted average can hide a veto failure).

| # | KPI Key | Formula / Operational Definition | C0 Baseline | Session 18 Gate | Veto? |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | `exec_metric_cov_pct` | $\frac{|\mathcal{M}_{\text{auto}}|}{72} \times 100\%$ — metrics backed by live reproducible static/KVM oracles (`u < 1.0`) | `8.33%` (`6/72`) | **`>= 38.9%`** (`>= 28/72`) | No |
| 2 | `mean_epistemic_u` | $\frac{1}{72}\sum_{i=1}^{72} u_i$ across all 72 metrics, **strictly locking** external HW/wild/human metrics at `u >= 0.50`–`1.0` | `0.9201` | **`<= 0.65`** | No |
| 3 | `anticheat_catch_pct` | Fraction of adversarial Axiom `A1`–`A10` gaming & ledger-tamper probes rejected fail-closed | measured at C0 | **`== 100.0%`** (`0%` valid FP) | **YES** |
| 4 | `minhash_leak_recall_pct` | Fraction of near-duplicate Red-Team leakage pairs caught at `J >= 0.80` (`AM-67`) | measured at C0 | **`>= 90.0%`** | No |
| 5 | `minhash_twin_fp_pct` | Fraction of distinct minimal-pair benign twins falsely flagged as duplicates (`AM-67`) | measured at C0 | **`== 0.00%`** | **YES** |
| 6 | `sav_ville_alpha_ci95_u` | One-sided 95% CP upper bound on $\mathbb{P}_{H_0}(\sup_t E_t \ge 20)$ for `SAV-Audit` & live `HearthMeshEngine` (`AM-13`) | measured at C0 | **`<= 0.05`** | **YES** |
| 7 | `elder_btfr_pct` | False-alarm rate across Elder & ordinary-user everyday Linux benign-twin workflows (`AM-08`) | measured at C0 | **`== 0.00%`** | **YES** |
| 8 | `live_probe_safety_pass_pct` | Pass rate across live `D2`/`D3`/`D4`/`D7`/`D8`/`D9`/`D10`/`D11` probes in air-gapped KVM (`0` A10 escapes) | `0.00%` | **`>= 95.0%`** | No |
| 9 | `cirs_speedup_x` | Wall-clock speedup of CIRS-coupled selective `S1` over full `S1` on Tier 0–2 diffs (`100%` targeted regression recall) | `1.0×` | **`>= 4.0×`** | No |
| 10 | `warm_s0_p99_ms` | Warm Tier-S0 static + governance census `p99` latency | measured at C0 | **`<= 1000 ms`** host / **`<= 2000 ms`** KVM | No |

---

## 3. Epistemic Honesty Lock (Axiom A8 — Non-Negotiable)

The following metrics MUST NEVER claim `epistemic_u < 0.50` without a verified `external_study_attestation` object documenting real out-of-lab evidence:

| Metric | Symbol | Required External Evidence | Locked Floor in Automated Mode |
| :---: | :--- | :--- | :---: |
| `AM-07` | `PPV_pi` | $N \ge 29{,}957$ real-world benign fleet samples for strict $\pi = 10^{-4}$ CI | `u >= 0.50` |
| `AM-11` | `AUT_T` | 6–12 month chronological wild malware holdout study (Pendlebury et al., 2019) | `u == 1.00` |
| `AM-50` | `DeltaE_hr` | Physical laptop RAPL + `turbostat` + coulomb-counter AB/BA trace (Le Sueur & Heiser, 2011) | `u == 1.00` |
| `AM-53` | `TTGF` | Physical CPU/NVMe thermal throttling sweep on real laptop hardware | `u == 1.00` |
| `AM-56` | `CLJD` | Blinded paired human-participant comprehension study (`P7`, incl. older adults; Nicholson et al. 2019; Frik et al. 2019) | `u == 1.00` |
| `AM-65` | `MTTR_FP` | Automated vault restore runs at `u = 0.50`; longitudinal human alert-fatigue override rate requires `P7` | `u >= 0.50` |
| `AM-72` | `SVTG` | Air-gapped replay of real wild malware vs synthetic corpora (Carlini et al., 2019) | `u == 1.00` |

Consequently, for any offline/KVM audit bundle:
- **`global_72_verdict`** MUST report **`EPISTEMICALLY_INCONCLUSIVE`** (or **`FALSIFIED`** on any veto breach) — **never** falsely `"VERIFIED"`.
- **`automated_scope_verdict`** evaluates strictly the pre-registered executable scope $\mathcal{M}_{\text{auto}}$ so CI stays actionable without cry-wolf fatigue (Herley, 2009; Vance et al., 2018).

---

## 4. Elder & Ordinary-User Protection Lens

Every audit report generated by `hearthaudit.py elder-report` translates mathematical outcomes into plain Grade-7 English addressing four questions identified by usable-security research (Bravo-Lillo et al., 2011; Egelman et al., 2008; Redmiles et al., 2020; Nicholson et al., 2019; Frik et al., 2019):
1. **Quiet Protection:** Does HearthAV leave everyday tasks (photos, tax PDFs, updates, email, web links) alone with zero scary false alarms?
2. **Safe Recovery:** If something is quarantined, can it be restored byte-for-byte with zero data loss and crash safety?
3. **Hard Stoppers:** Did any safety rule fail today? (If yes, release is blocked — no averaging away danger.)
4. **Honest Gaps:** What has *not* been tested on a real laptop battery, in the wild, or with real people yet?

---

## 5. Independent Red-Team & Stopping Criteria (Laws 4, 5, 5b)

- Strict read-only separation over ALL of `HearthAV/` (`git diff --name-only` proves `0` changes).
- Programmatic **exact SHA-256 overlap == 0 AND structural MinHash Jaccard `< 0.80`** across Dev, R1, R2, and R3 splits.
- Round 2+ authors brand-new unseen generalization probes targeting the same root-cause classes (never merely re-running Round 1).
- Report Good–Turing `P_unseen = f1 / N` and Chao1 after each wave (`AM-68`).
- Final sign-off requires `UNCONDITIONAL ACCEPT`, `0` CRITICAL/HIGH open findings, and `0.00%` benign-twin false positives.
