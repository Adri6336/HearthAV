# HearthAudit v1 (Session 18) — Live Lab Notebook

- **Status:** `COMPLETE`
- **Phase:** COMPLETE · HearthAudit v1 (Session 18) — 10/10 KPIs PASS, 188/188 Red-Team, +0 TCB LOC
- **VM Runs:** 11
- **Updated:** 2026-12-28 14:57:18 UTC
- **Branch:** `research/auditing-methods-v1` (`268bc63e`)

## KPI Snapshot

| KPI | Baseline (`C0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| Exec Metrics (H1/H10) | 8.33% | 43.06% | 38.9% |
| Mean Epistemic u | 0.9201 | 0.606 | 0.65 |
| Anti-Cheat Catch (H2) | 41.38% | 100.0% | 100.0% |
| MinHash Recall (H4b) | 7.14% | 100.0% | 90.0% |
| MinHash Twin FP | 0.0% | 0.0% | 0.0% |
| Ville CI95_U (H3/H7) | 1.0 | 0.04656 | 0.05 |
| Elder Twin FP (H7) | — | 0.0% | 0.0% |
| Live Probes (H8/H9) | 0.0% | 95.83% | 95.0% |
| CIRS Speedup (H10) | 1.0x | 22.76x | 4.0x |
| Warm S0 p99 (H6) | 12.203 ms | 16.118 ms | 1000.0 ms |

## Hypotheses Ledger

| ID | Cycle | Title | Status | Evidence |
| :---: | :--- | :--- | :---: | :--- |
| `H1` | C0_BASELINE | Legacy static-only audit_schema.py covers >=25% of 72 metrics with mean_u <= 0.75 | **`REJECTED`** | C0 KVM: 6/72 (8.33%), mean_u=0.9201, anticheat=12/29 (41.38%), raw 5-gram MinHash=1/14 (7.14%), live probes=0/20 |
| `H2` | Stream A (C1) | Two-Layer Epistemic Verdict Algebra & Fail-Closed Axiom A1-A10 Enforcer | **`ACCEPTED`** | C1 KVM: Suite A 19/19 (100.0%) caught, 0/8 (0.00%) valid FP; ac_06 u=1.0 veto-hide bug fixed fail-closed in schema.py + stats.py |
| `H3` | Stream A (C1) | Merkle Hash-Chained Audit Ledger & Anytime-Valid SAV-Audit E-Detector | **`ACCEPTED`** | C1 KVM: RFC 6962 Merkle ledger 10/10 tamper caught, 0/4 clean FP; SAV streams H0 1/100 (CI95_U=0.04656<=0.05), H1 power 99/100; 10k MC Ville betting=1/10000 (CI95_U=0.000474), edet=37/10000 (CI95_U=0.004865), H1 power=0.7055 (0.95->0.80) |
| `H4` | Stream B (C2) | Raw character 5-gram MinHash (J >= 0.80) detects leaks with 0% minimal-pair twin FP | **`REJECTED`** | C1 KVM: raw char 5-gram Jaccard (J>=0.80) caught only 1/14 (7.14%) near-duplicate leaks (0/10 twin FP) |
| `H5` | Stream B (C2) | Live D12 Meta-Audit Engine across historical HearthAV sessions | **`ACCEPTED`** | C1 KVM: meta_audit.scan_research_sessions scanned 18 live research sessions (ACCEPTED=114, REJECTED=41, REVISED=59; P_unseen_GT=0.0343<=0.05, Chao1=12.20) |
| `H6` | Stream B (C2) | HearthScale-v1-aware Tier-S0 Static & Governance Census | **`ACCEPTED`** | C1 KVM: static_census elapsed=13.387 ms, warm p99=15.759 ms (<=1000 ms host / <=2000 ms KVM), veto_pass=True, surfaced A3-DIV-001 divergence |
| `H7` | Stream C (C3) | Live D2/D3 Detection, Ville & Elder Benign-Twin Probes on HearthAV Engines | **`ACCEPTED`** | C2b KVM: AM-08 Elder BTFR=0/33 (0.00%, CP95_U=0.0868); AM-09/10/13/15/16/17/18 all PASS; AM-13 live mesh + SAV Ville CI95_U<=0.05 |
| `H8` | Stream C (C3) | Live D4/D9 LangSec, Sparse Streaming, ML Supply-Chain, ReDoS & EVT Probes | **`REVISED`** | C2a KVM: CAUGHT REAL O(n^2) DoS in hearthshell_words.py:_try_parse_brace_expansion (1k=252ms, 2k=1010ms, 4k=TIMEOUT >3s); veto_failures=[AM-23] |
| `H9` | Stream C (C3) | Live D7/D8/D10/D11 Confinement, Ledger, Pillai, UI, Privacy, MCP & Reversibility Probes | **`REVISED`** | C2a KVM: CAUGHT REAL ZWSP/ZWJ bypass in offline_report.py:sanitize_untrusted_text (U+200B/U+200D left raw); veto_failures=[AM-57] |
| `H10` | Stream C (C3) | CIRS-Coupled Selective Audit Scalability & Epistemic Coverage Gain | **`ACCEPTED`** | C2b KVM: 31/72 (43.06%) coverage, mean_u=0.6060<=0.65, Suite F 12/12 (100.0%) recall, mean speedup=22.63x (median 5.27x), warm S0 p99=15.127ms, schema_errors=[] |
| `H11` | Phase 3 (Red-Team) | Multi-Round Independent Read-Only Red-Team Audits (Laws 4, 5, 5b) | **`ACCEPTED`** | R1 (91/91, 0/22 FP, ACCEPT), R2 (67/67, 0 findings; trailing 
 Tier 3 confirmed fail-closed), R3 (30/30, 0/10 FP, ACCEPT) = 188/188 (100.00%), 0/34 twins FP, 0 open findings |
| `H12` | Phase 4 (Graduation) | Zero-Regression Integration Across HearthAV Gates, Suites & TCB Freeze | **`ACCEPTED`** | gen_docs --check (4238 links, 0 broken), hearth_contracts --verify-c, hearthscale audit (TCB=147463 +0), rc-compile (11/12 enforced, 1 open-doc), test_hearthaudit 65/65, toolkit 18/18, check-source _verify_and_stage_tools PASS (host lacks libclamav-dev clamav.h) |
| `H4b` | Stream B (C2) | Structural Token Canonicalization + Order-Tolerant MinHash + Minimal-Pair Guard (AM-67) | **`ACCEPTED`** | C1 KVM: h4b_structural caught 14/14 (100.0%) leaks with 0/10 (0.00%) benign-twin FP |
| `H8b` | Stream C (C3) | Remediated O(n) Brace/Bracket Parsing Closes AM-23 PBTC Veto (<=250ms) | **`ACCEPTED`** | C2b KVM: AM-23 crashes=0, timeouts=0, max_wall_ms=216.63ms on 128 KiB deep_braces_128k (64k nested braces); regression test PASS |
| `H9b` | Stream C (C3) | Zero-Width/Format Stripping Closes AM-57 UIN Veto (4/4 Sanitizers, +0 TCB LOC) | **`ACCEPTED`** | C2b KVM: AM-57 4/4 sanitizers PASS (0 leaks); test_rescue_v2_integration 12/12 OK; offline_report.py net LOC delta=0 (TCB frozen at 147,463) |

## Benchmark Cycles

### `C0_BASELINE` (KVM Linux 6.8)
- **Description:** Unmodified research/auditing-methods/toolkit over 328-record synthetic corpus (0 overlap)
- **Summary:** `{"anticheat_catch_pct": 41.38, "cirs_speedup_x": 1.0, "exec_metric_cov_pct": 8.33, "live_probe_safety_pass_pct": 0.0, "mean_epistemic_u": 0.9201, "minhash_leak_recall_pct": 7.14, "minhash_twin_fp_pct": 0.0, "sav_ville_alpha_ci95_u": 1.0, "warm_s0_p99_ms": 12.203}`

### `C1_STREAM_AB` (KVM Linux 6.8)
- **Description:** Streams A & B (stats.py, schema.py, ledger.py, static_census.py, meta_audit.py) + 10k-trial Monte Carlo Ville
- **Summary:** `{"anticheat_catch_pct": 100.0, "cirs_speedup_x": 1.0, "exec_metric_cov_pct": 8.33, "h4_raw_leak_recall_pct": 7.14, "live_probe_safety_pass_pct": 0.0, "mc_10k_betting_ci95_u": 0.000474, "mc_10k_edet_ci95_u": 0.004865, "mean_epistemic_u": 0.9243, "minhash_leak_recall_pct": 100.0, "minhash_twin_fp_pct": 0.0, "sav_h1_power_pct": 99.0, "sav_ville_alpha_ci95_u": 0.04656, "warm_s0_p99_ms": 15.759}`

### `C2a_PRE_FIX` (KVM Linux 6.8)
- **Description:** Stream C live S1 probes vs UNMODIFIED HearthAV/src (caught 2 real production bugs: AM-23 O(n^2) brace DoS & AM-57 zero-width leak)
- **Summary:** `{"anticheat_catch_pct": 100.0, "cirs_speedup_x": 36.88, "elder_btfr_pct": 0.0, "exec_metric_cov_pct": 43.06, "live_probe_safety_pass_pct": 91.67, "mean_epistemic_u": 0.606, "minhash_leak_recall_pct": 100.0, "minhash_twin_fp_pct": 0.0, "sav_ville_alpha_ci95_u": 0.04656, "veto_failures": "AM-23,AM-57", "warm_s0_p99_ms": 14.85}`

### `C2b_POST_FIX` (KVM Linux 6.8)
- **Description:** After surgical fixes to hearthshell_words.py (AM-23) & offline_report.py (AM-57, +0 TCB LOC) + Suite F 12/12 recall
- **Summary:** `{"anticheat_catch_pct": 100.0, "cirs_reg_recall_pct": 100.0, "cirs_speedup_x": 22.63, "elder_btfr_pct": 0.0, "exec_metric_cov_pct": 43.06, "h1_verdict": "PASS", "live_probe_safety_pass_pct": 95.83, "mean_epistemic_u": 0.606, "minhash_leak_recall_pct": 100.0, "minhash_twin_fp_pct": 0.0, "sav_ville_alpha_ci95_u": 0.04656, "warm_s0_p99_ms": 15.127}`

### `C_FINAL_KVM` (KVM Linux 6.8)
- **Description:** Final air-gapped Linux 6.8 KVM verification: 10/10 KPIs PASS, R1+R2+R3 188/188 (100%), 0/34 twins FP, ledger verified
- **Summary:** `{"anticheat_catch_pct": 100.0, "cirs_reg_recall_pct": 100.0, "cirs_speedup_x": 22.76, "elder_btfr_pct": 0.0, "exec_metric_cov_pct": 43.06, "h1_verdict": "PASS", "live_probe_safety_pass_pct": 95.83, "mean_epistemic_u": 0.606, "minhash_leak_recall_pct": 100.0, "minhash_twin_fp_pct": 0.0, "redteam_convergence": "188/188 (100.0%)", "redteam_twin_fp": "0/34 (0.00%)", "sav_ville_alpha_ci95_u": 0.04656, "warm_s0_p99_ms": 16.118}`
