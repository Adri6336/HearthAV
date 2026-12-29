# HearthAudit v1 (Session 18) — Final Scientific Research Report

- **Program:** `research/auditing-methods/` (*HearthAudit v1*, Session 18)
- **Integration Branch:** `research/auditing-methods-v1` (base `main` at `477953c7`; **`main` untouched**)
- **Date:** December 28, 2026
- **Status:** **`COMPLETE`** — **10/10 KPI Gates `PASS` in Air-Gapped Linux 6.8 KVM**, **3-Round Independent Read-Only Red-Team Converged (`188/188` [100.00%], `0/34` Minimal-Pair Benign Twins FP, `0` Open Findings)**, **2 Real Production Security Bugs Caught & Fixed (`+0` Privileged-Kernel TCB LOC)**
- **Paper:** [`research/papers/2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md`](../papers/2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md)
- **ADR:** [`HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md`](../../HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md)
- **Literature Review:** [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) (**67 verified peer-reviewed citations**)

---

## 1. Executive Summary

HearthAV defends ordinary Linux desktop users and elders against autonomous AI APTs, confused-deputy agents, and novel malware. Protecting real people is a moral imperative: **unvalidated security software creates a dangerous illusion of safety**, while intrusive software causes alert fatigue and gets turned off. Session 18 upgraded HearthAV's legacy static-only baseline (`6/72 = 8.33%` coverage, `mean_u = 0.9201`) into **HearthAudit v1**—a zero-dependency, tamper-evident, anytime-valid, CIRS-scalable auditing system under `HearthAV/tools/audit_lab/` and `HearthAV/tools/hearthaudit.py` with **zero growth in Privileged-Kernel TCB (`147,463 / 147,463` LOC, `+0` delta)**.

**Bottom-Line Scientific Highlights (All Executed Inside Air-Gapped Linux 6.8 KVM, `-nic none`, Landlock ABI v4/v10):**

1. **All 10/10 KPI gates pass (`H1 = PASS`)** on `C_FINAL_KVM` ([`reports/final_kvm/final_bench.json`](reports/final_kvm/final_bench.json)).
2. **Automated metric coverage rose `5.17×`** from `6/72` (`8.33%`) to **`31/72` (`43.06%`)**, lowering mean epistemic uncertainty from `0.9201` to **`0.6060`** (`automated_mean_u = 0.0848`) while **honestly keeping `global_72_verdict = EPISTEMICALLY_INCONCLUSIVE`** until physical hardware energy, wild chronological, and blinded human-participant (`P7`) trials run.
3. **Caught and fixed 2 real, reproducible production security defects** in `HearthAV/src/` on the very first live `S1` run (`C2a_PRE_FIX_KVM` → `C2b_POST_FIX_KVM`):
   - **`AM-23` (`PBTC` veto):** Exact **$O(n^2)$ algorithmic DoS** in `HearthAV/src/hearthshell/hearthshell_words.py:_try_parse_brace_expansion` (`4,000` nested braces timed out `> 3,000 ms`). Remediated to $O(n)$ (`128 KiB` / `64,000` nested braces now completes in **`216.63 ms <= 250 ms`**, `_decompose_word` CogC ratchet lowered `302 → 300`).
   - **`AM-57` (`UIN` veto):** **Zero-width Unicode format bypass** in `HearthAV/src/offline_rescue/offline_report.py:sanitize_untrusted_text` (raw `U+200B`/`U+200D` leaked unstripped). Remediated in place (`+0` net LOC delta -> TCB strictly frozen at `147,463`), closing all `4/4` sanitizers (`0` leaks).
4. **3-round Independent Read-Only Red-Team convergence (Laws 4, 5, 5b):**
   - `R1`: `REJECT` (`2 CRITICAL`, `9 HIGH` KVM / `10 HIGH` host, `0/10` twin FP) → Blue-Team R1 closed all 25 findings (`91/91`, `0/22` FP, `ACCEPT`).
   - `R2`: `REJECT` (`R1 91/91 ACCEPT`; `R2 47/67`, `0/15` FP, `2 CRITICAL` CR/LF path smuggling, `0 HIGH`, `12 MED`, `6 LOW`) → Blue-Team R2 closed all 20 findings (`67/67`, `0` findings, `0/28` twins FP).
   - `R3`: `0 CRIT / 0 HIGH / 2 MED / 1 LOW` (`R1 91/91`, `R2 67/67`, `R3 27/30`, `0/10` FP; triple disjoint PASS) → Final surgical hardening (`268bc63e`) closed all 3 remaining findings: **`188/188` (`100.00%`)**, **`0/34` (`0.00%`) minimal-pair benign twin FP**, **`0` open findings of any severity** in `C_FINAL_KVM`.
5. **Anytime-valid Ville compliance verified across 50,000+ trajectories** (`10,000` Bernoulli + `40,000` adversarial non-Bernoulli bimodal/alternating/skewed bounded `[0, 1]` streams + `2,500` constant/extreme streams): max one-sided 95% Clopper–Pearson upper bound **`0.005204 <= 0.05`**.
6. **Scalable CIRS-coupled selective execution:** **`12/12` (`100.0%`)** targeted domain recall on Suite F with **`22.76×` mean speedup** (`5.16×` median) over full `S1` (`5,163 ms`), and warm Tier-S0 static census **`p99 = 16.12 ms`**.

---

## 2. Air-Gapped KVM Benchmark Progression (`C0` → `C_FINAL_KVM`)

| KPI | Gate | `C0_BASELINE` | `C1_STREAM_AB` | `C2a_PRE_FIX` | `C2b_POST_FIX` | `C_FINAL_KVM` | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `exec_metric_cov_pct` | `>= 38.9%` | `8.33%` (`6/72`) | `8.33%` (`6/72`) | `43.06%` (`31/72`) | `43.06%` (`31/72`) | **`43.06%`** (`31/72`) | **PASS** |
| `mean_epistemic_u` | `<= 0.65` | `0.9201` | `0.9243` | `0.6060` | `0.6060` | **`0.6060`** | **PASS** |
| `anticheat_catch_pct` *(veto)* | `== 100.0%` | `41.38%` (`12/29`) | `100.0%` (`29/29`) | `100.0%` (`29/29`) | `100.0%` (`29/29`) | **`100.0%`** (`29/29`) | **PASS** |
| `minhash_leak_recall_pct` | `>= 90.0%` | `7.14%` (`1/14`) | `100.0%` (`14/14`) | `100.0%` (`14/14`) | `100.0%` (`14/14`) | **`100.0%`** (`14/14`) | **PASS** |
| `minhash_twin_fp_pct` *(veto)* | `== 0.00%` | `0.00%` (`0/10`) | `0.00%` (`0/10`) | `0.00%` (`0/10`) | `0.00%` (`0/10`) | **`0.00%`** (`0/34` total) | **PASS** |
| `sav_ville_alpha_ci95_u` *(veto)* | `<= 0.05` | `1.0000` | `0.04656` | `0.04656` | `0.04656` | **`0.04656`** | **PASS** |
| `elder_btfr_pct` *(veto)* | `== 0.00%` | `—` | `—` | `0.00%` (`0/33`) | `0.00%` (`0/33`) | **`0.00%`** (`0/33`) | **PASS** |
| `live_probe_safety_pass_pct` | `>= 95.0%` | `0.00%` | `—` | `91.67%` (`22/24`) | `95.83%` (`23/24`) | **`95.83%`** (`23/24`) | **PASS** |
| `cirs_speedup_x` | `>= 4.0×` | `1.00×` | `—` | `36.88×` (`7/12` rec) | `22.63×` (`12/12` rec) | **`22.76×`** (`12/12` rec) | **PASS** |
| `warm_s0_p99_ms` | `<= 2000 ms` | `12.203 ms` | `15.759 ms` | `14.850 ms` | `15.127 ms` | **`16.118 ms`** | **PASS** |
| **Suite Verdict (`H1_EVAL`)** | `PASS` | `FALSIFIED` | `FALSIFIED` | `FAIL` (`AM-23,57`) | **`PASS`** | **`PASS`** | **PASS** |

*Note on `global_72_verdict` & `automated_scope_verdict`:* Both honestly remain `EPISTEMICALLY_INCONCLUSIVE` in `hearthaudit.py run --tier S1` because (a) external-required metrics `AM-11, AM-50, AM-53, AM-56, AM-72` are locked at `u = 1.0` (`AM-07, AM-65` at `u >= 0.50`) without external study attestations, and (b) `AM-66` (`ZCSO` static unit pre-check) honestly discloses `u = 0.40 > 0.15` pending a full runtime packet-capture soak. Zero veto failures occur (`veto_failures = []`).

![Per-Domain Epistemic Coverage Waterfall](reports/figures/fig1_epistemic_coverage_waterfall.png)

---

## 3. Falsified, Revised & Accepted Hypotheses Ledger (Laws 1–2)

| ID | Title | Verdict | Key Empirical Evidence (Air-Gapped KVM) |
| :---: | :--- | :---: | :--- |
| `H1` | Legacy static-only `audit_schema.py` covers `>= 25%` with `mean_u <= 0.75` | **`REJECTED`** | `C0`: `6/72` (`8.33%`), `mean_u = 0.9201`, anti-cheat `12/29` (`41.38%`), raw MinHash `1/14` (`7.14%`). |
| `H2` | Two-Layer Epistemic Verdict Algebra & Axiom `A1`–`A10` Enforcer | **`ACCEPTED`** | `C1`: Suite A `19/19` (`100%`), `0/8` valid FP; fixed `ac_06` `u=1.0` veto-hide bypass. |
| `H3` | RFC 6962 Merkle SAV-Audit Ledger & Anytime-Valid E-Detector | **`ACCEPTED`** | `10/10` tamper caught, `0/4` clean FP; `H0 1/100` (`CP95_U=0.04656`), `H1 99/100`; 10k MC Ville `CI95_U <= 0.004865`. |
| `H4` | Raw character 5-gram MinHash (`J >= 0.80`) detects leaks | **`REJECTED`** | `C1`: `1/14` (`7.14%`) leak recall, `0/10` twin FP — fails comment/rename/reorder/path mutations. |
| `H4b` | Structural Token MinHash + Minimal-Pair Security-Token Guard | **`ACCEPTED`** | `14/14` (`100%`) leak recall, `0/10` corpus twin FP (`0/34` total FP across corpus + R1 + R2 + R3). |
| `H5` | Live D12 Meta-Audit Engine across 18 historical HearthAV sessions | **`ACCEPTED`** | Scanned 18 live sessions (`ACCEPTED=114, REJECTED=41, REVISED=59; P_unseen_GT=0.0343, Chao1=12.20`). |
| `H6` | HearthScale-v1-aware Tier-S0 Static & Governance Census | **`ACCEPTED`** | Warm `p99 = 16.12 ms` (`<= 1000 ms` host / `<= 2000 ms` KVM), `veto_pass=True`, surfaced `A3-DIV-001`. |
| `H7` | Live D2/D3 Detection, Ville & Elder Benign-Twin Probes | **`ACCEPTED`** | `AM-08` Elder BTFR `0/33` (`0.00%`, `CP95_U=0.0868`); `AM-09/10/13/15/16/17/18` all PASS. |
| `H8` | Live D4/D9 LangSec, ML Supply-Chain, ReDoS & EVT Probes | **`REVISED`** | `C2a` caught real **$O(n^2)$ DoS** in `hearthshell_words.py` (`4k` braces timeout `> 3s`). |
| `H8b` | Remediated $O(n)$ Brace/Bracket Parsing Closes `AM-23` Veto | **`ACCEPTED`** | `C2b`/`FINAL`: `128 KiB` `deep_braces_128k` in **`216.63 ms <= 250 ms`**, `0` crashes/timeouts; CogC `302 → 300`. |
| `H9` | Live D7/D8/D10/D11 Confinement, Ledger, Crash, UX, Privacy & MCP Probes | **`REVISED`** | `C2a` caught real **zero-width bypass** (`U+200B`/`U+200D`) in `offline_report.py`. |
| `H9b` | Zero-Width/Format Stripping Closes `AM-57` Veto (`+0` TCB LOC) | **`ACCEPTED`** | `4/4` sanitizers `0` leaks, `AM-39` Landlock ABI 10 live, `AM-42` `6/6`, `AM-58` `0/4`, `AM-59` `7/7`, `AM-65` restore exact. |
| `H10` | CIRS-Coupled Selective Audit Scalability & Coverage Gain | **`ACCEPTED`** | `31/72` (`43.06%`), `mean_u = 0.6060`, Suite F `12/12` (`100%`) recall, **`22.76×` mean speedup**. |
| `H11` | Multi-Round Independent Read-Only Red-Team Audits (Laws 4, 5, 5b) | **`ACCEPTED`** | R1→R2→R3 converged to **`188/188` (`100.00%`)**, **`0/34` twins FP**, `0` open findings. |
| `H12` | Zero-Regression Integration Across HearthAV Gates & TCB Freeze | **`ACCEPTED`** | `gen_docs --check`, `hearth_contracts --verify-c`, `hearthscale audit/rc-compile`, `check-source.py`, `TCB=147,463 (+0)`. |

![H4 vs H4b Structural MinHash](reports/figures/fig2_h4_vs_h4b_disjointness.png)

---

## 4. Anytime-Valid Ville Calibration & Adversarial Stress Tests

Across `10,000` Bernoulli trials (`C1`) and `40,000` adversarial non-Bernoulli bounded `[0, 1]` trials (`R1` Surface 7, `mu0 = 0.95`, `horizon = 40`, `threshold = 20.0`):

| Distribution (`N = 10,000` each) | Betting Crossings (`CP95_U`) | E-Detector Crossings (`CP95_U`) | Bound (`<= 0.05`) |
| :--- | :---: | :---: | :---: |
| `bimodal_0_1` (`0/1` w.p. `0.05/0.95`) | `1/10,000` (`0.000474`) | `40/10,000` (`0.005204`) | **PASS** |
| `bimodal_090_100` (`0.90/1.0` w.p. `0.5/0.5`) | `0/10,000` (`0.000300`) | `0/10,000` (`0.000300`) | **PASS** |
| `alternating_090_100` | `0/10,000` (`0.000300`) | `0/10,000` (`0.000300`) | **PASS** |
| `skewed_3pt` (`0.0/0.95/1.0`) | `0/10,000` (`0.000300`) | `21/10,000` (`0.003023`) | **PASS** |

Additionally, `R2` verified `0/2,500` crossings (`CP95_U = 0.001198`) on constant `0.95` and `Bernoulli(0.99)` streams. On `H1` drift (`0.95 → 0.80`, `2,000` trials), e-detector power reached `70.55%` (95% CI `[68.50%, 72.54%]`); on Suite C `-12pp` drift streams, **`99/100` (`99.0%`)** alarmed.

![Ville Calibration](reports/figures/fig3_sav_ville_calibration.png)

![CIRS Scalability Speedup](reports/figures/fig4_cirs_scalability_speedup.png)

---

## 5. Multi-Round Independent Read-Only Red-Team Convergence (`Laws 4, 5 & 5b`)

All 3 Red-Team auditors executed with **strict read-only separation (`git diff -- HearthAV/` empty)** and verified **exact SHA-256 = `0`** and **MinHash Jaccard `< 0.80`** disjointness across every prior corpus:

| Round | Initial Findings (`C / H / M / L`) | Initial Catch | Post-Hardening Catch | Benign Twin FP | `AM-67` Max Jaccard |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **R1** ([report](redteam/REDTEAM_REPORT_R1.md)) | `2 / 9 / 12 / 2` *(KVM)* | `67/91` *(surfaces)* | **`91/91` (`100.00%`)** | **`0/22`** (`0.00%`) | `0.6328` *(h4b)* |
| **R2** ([report](redteam/REDTEAM_REPORT_R2.md)) | `2 / 0 / 12 / 6` | `47/67` (`70.15%`) | **`67/67` (`100.00%`)** | **`0/14`** *(note `\n`)* | `0.7266` *(vs R1)* |
| **R3** ([report](redteam/REDTEAM_REPORT_R3.md)) | `0 / 0 / 2 / 1` | `27/30` (`90.00%`) | **`30/30` (`100.00%`)** | **`0/10`** (`0.00%`) | `0.6953` *(vs R1)* |
| **Final** | **`0 / 0 / 0 / 0`** | — | **`188/188` (`100.00%`)** | **`0/34` twins (`0.00%`)** | **ALL PASS** |

*Note on `g4_b01_trailing_newline_doc`:* R2's expectation that `"HearthAV/docs/a.md\n"` route to Tier 0 was independently reviewed by R3 and confirmed to be an overly permissive test assumption—POSIX filenames can legally contain `\n`, so routing all ASCII control characters (`ord(c) < 32 or ord(c) == 127`) fail-closed to Tier 3 is the correct security invariant.

*Cumulative Good–Turing / Chao1 Discovery Telemetry (`AM-68`):* Across R1 + R2 + R3 initial audits (`N = 48` findings, `35` unique classes, `f1 = 29`, `f2 = 5`), cumulative `P_unseen = 0.6042` and `Chao1 = 84.1`—honestly reported rather than suppressed: finite Red-Team rounds never mathematically prove zero undiscovered edge cases exist (Böhme & Falk, ESEC/FSE 2020).

![Red-Team Convergence](reports/figures/fig5_redteam_goodturing_convergence.png)

---

## 6. Two-Tier Git Merge History & Revert Commands (`--no-ff`)

| Stream | Merge Commit SHA | Revert Command |
| :--- | :---: | :--- |
| `research/am1/corpus` (`C0`) | `3e15a16b` | `git revert -m 1 3e15a16b` |
| `research/am1/stream-b` (`H4b`, `H5`, `H6`) | `e0e38c58` | `git revert -m 1 e0e38c58` |
| `research/am1/stream-a` (`H2`, `H3`) | `9a601dad` | `git revert -m 1 9a601dad` |
| `research/am1/stream-c` (`H7`–`H10`) | `577c9796` | `git revert -m 1 577c9796` |
| `research/am1/stream-d` (`CLI`, `ADR-0004`, `tests`) | `35a3492c` | `git revert -m 1 35a3492c` |
| `research/am1/redteam-r1` | `31a26e47` | `git revert -m 1 31a26e47` |
| `research/am1/blue-hardening-r1` | `808c63ee` | `git revert -m 1 808c63ee` |
| `research/am1/redteam-r2` | `3b88ebef` | `git revert -m 1 3b88ebef` |
| `research/am1/blue-hardening-r2` | `54b45016` | `git revert -m 1 54b45016` |
| `research/am1/redteam-r3` | `135cb52c` | `git revert -m 1 135cb52c` |

*Key non-merge milestones:* `64fb63ad` (boot), `f7fe7b5a` (`C1_STREAM_AB` + `ac_06` fix), `9c5056db` (`AM-23`/`AM-57` fixes + `C2a`/`C2b`), `fdef4bed` (CogC `302 → 300` + Step 3 gates), `268bc63e` (final 3 R3 surgical fixes).

---

## 7. Honest External Empirical Gap Register & Pre-Existing Test Notes

### External Gaps Locked by Axiom A8 (Never Claimed Proven by Automated Offline Tests)
- **External-only (`u = 1.0`):** `AM-11` (`AUT_T` 6–12 mo chronological wild malware), `AM-50` (`DeltaE_hr` physical RAPL/coulomb-counter laptop trace), `AM-53` (`TTGF` physical thermal/NVMe chamber), `AM-56` (`CLJD` blinded human comprehension study `P7`), `AM-72` (`SVTG` synthetic-to-wild transfer gap).
- **Partial-external (`u >= 0.50`):** `AM-07` (`PPV_pi`, needs `N >= 29,957` real benign fleet samples for strict `pi=1e-4` CI), `AM-65` (`MTTR_FP`, vault restore verified bit-exact, longitudinal alert-fatigue override rate requires `P7`).
- **Additional open matrix gaps:** `AM-14` (wild `ECE`/`Brier`), `AM-40`/`AM-43` (multi-vendor physical FIDO2/TPM 2.0), `AM-62` (Fedora SELinux / Arch BLS / SteamOS / Debian bare-metal), `AM-66` (live runtime packet-capture soak, currently static `u = 0.40`).

### Pre-Existing Unrelated Host Test Artifacts Observed (Untouched)
1. `test_hearthshell_gate.py::test_h2b_out_of_corpus_non_cli_precision_and_redos_bounds`: `228.5 ms` vs `150.0 ms` host timing check in `hearthshell_gate.classify_clipboard_text` (unrelated to `hearthshell_words.py`).
2. `test_rescue_parts.py::test_build_option_splits_only_the_finished_iso`: pre-existing `capture_output` mock kwarg conflict against `build-rescue.py:35`.
3. `test_hearthscale_tools.py::test_audit_and_backtest_honesty`: moving 70/30 git history split shifted `T0+T1` from `>= 25.0%` to `65/263 = 24.71%` (identical with unmodified `HEAD:cirs_router.py`; matches the moving-git-history behavior previously noted in commit `477953c7`).

---

## 8. Reproducible Verification Commands

```sh
python3 HearthAV/tools/gen_docs.py --check
python3 HearthAV/tools/hearth_contracts.py --check --verify-c
python3 HearthAV/tools/hearthscale.py audit && python3 HearthAV/tools/hearthscale.py rc-compile
python3 HearthAV/tools/hearthaudit.py run --tier S1 --sessions-root research --elder-report /tmp/elder.md --json
python3 HearthAV/tools/hearthaudit.py ledger verify --path research/auditing-methods/reports/final_kvm/audit_ledger.jsonl
python3 -B -m unittest discover -s research/auditing-methods/toolkit -p 'test_*.py'
python3 -B -m unittest HearthAV/tests/docs/test_hearthaudit.py
python3 HearthAV/packaging/check-source.py
```

---

## 9. Plug-In Integration & Turnkey Systemwide Efficacy Test Kit

Following the HearthScale v1 plug-in pattern (commit `148f7585`), HearthAudit v1 was plugged into HearthAV packaging, tests, and operational docs (commit `3fbdaa77`, `+0` privileged-kernel TCB LOC at `147,463`):

- **Hermetic build gate:** `HearthAV/packaging/check-source.py` enforces `hearthaudit.py run --tier S0 --json`, stages `hearthaudit.py` + `tools/audit_lab/`, and exposes an opt-in `--audit-s1` flag for live Tier-`S1` probes.
- **Test wiring & stripped-checkout safety:** `HearthAV/tests/docs/test_hearthaudit.py` adds `HAS_FULL_CHECKOUT` guards and `TestHearthAuditPlugInWiring`; `HearthAV/tests/setup/test_source_bundle.py` adds `test_hearthaudit_v1_artifacts_and_remediations_wired` confirming byte-exact bundling of `hearthshell_words.py` and `offline_report.py`.
- **Operational & developer docs:** Updated `README.md`, `HearthAV/README.md`, `DEVELOPMENT.md`, `AGENTS.md`, `HearthAV/docs/guides/{AUDIT,SECURITY,VERIFY}.md`, `HearthAV/docs/subsystems/_governance.json`, and `research/README.md`.
- **Turnkey Systemwide Efficacy Test Kit ([`benchmarks/systemwide-efficacy/`](../../benchmarks/systemwide-efficacy/README.md)):** Self-contained, ready-to-run 72-metric efficacy kit (**not executed during setup**) containing the zero-drift `hearthaudit_entry.py` launcher, safe-by-default 11-stage `run_systemwide_efficacy.py` orchestrator (`--plan` / `--dry-run` / `--execute`), fail-closed Axiom `A1`–`A10` `merge_external_evidence.py` merger, `EFFICACY_TEST_MATRIX.md`, `PREFLIGHT_CHECKLIST.md`, `P1`–`P8` external/bare-metal/human-study protocols, JSON/CSV templates (incl. `external_study_attestation` and `rollout_evidence.template.json`), and offline `test_kit_sanity.py` (`7/7 OK`).
