# HearthAudit v1 (Session 18) — Live Lab Notebook

- **Status:** `RUNNING`
- **Phase:** Phase 2B · Stream C Live Probes & CIRS Selective Runner (H7-H10)
- **VM Runs:** 4
- **Updated:** 2026-12-28 13:59:00 UTC
- **Branch:** `research/auditing-methods-v1` (`9a601dad`)

## KPI Snapshot

| KPI | Baseline (`C0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| Exec Metrics (H1/H10) | 8.33% | 8.33% | 38.9% |
| Mean Epistemic u | 0.9201 | 0.9201 | 0.65 |
| Anti-Cheat Catch (H2) | 41.38% | 100.0% | 100.0% |
| MinHash Recall (H4b) | 7.14% | 100.0% | 90.0% |
| MinHash Twin FP | 0.0% | 0.0% | 0.0% |
| Ville CI95_U (H3/H7) | 1.0 | 0.04656 | 0.05 |
| Elder Twin FP (H7) | — | — | 0.0% |
| Live Probes (H8/H9) | 0.0% | 0.0% | 95.0% |
| CIRS Speedup (H10) | 1.0x | 1.0x | 4.0x |
| Warm S0 p99 (H6) | 12.203 ms | 15.759 ms | 1000.0 ms |

## Hypotheses Ledger

| ID | Cycle | Title | Status | Evidence |
| :---: | :--- | :--- | :---: | :--- |
| `H1` | C0_BASELINE | Legacy static-only audit_schema.py covers >=25% of 72 metrics with mean_u <= 0.75 | **`REJECTED`** | C0 KVM: 6/72 (8.33%), mean_u=0.9201, anticheat=12/29 (41.38%), raw 5-gram MinHash=1/14 (7.14%), live probes=0/20 |
| `H2` | Stream A (C1) | Two-Layer Epistemic Verdict Algebra & Fail-Closed Axiom A1-A10 Enforcer | **`ACCEPTED`** | C1 KVM: Suite A 19/19 (100.0%) caught, 0/8 (0.00%) valid FP; ac_06 u=1.0 veto-hide bug fixed fail-closed in schema.py + stats.py |
| `H3` | Stream A (C1) | Merkle Hash-Chained Audit Ledger & Anytime-Valid SAV-Audit E-Detector | **`ACCEPTED`** | C1 KVM: RFC 6962 Merkle ledger 10/10 tamper caught, 0/4 clean FP; SAV streams H0 1/100 (CI95_U=0.04656<=0.05), H1 power 99/100; 10k MC Ville betting=1/10000 (CI95_U=0.000474), edet=37/10000 (CI95_U=0.004865), H1 power=0.7055 (0.95->0.80) |
| `H4` | Stream B (C2) | Raw character 5-gram MinHash (J >= 0.80) detects leaks with 0% minimal-pair twin FP | **`REJECTED`** | C1 KVM: raw char 5-gram Jaccard (J>=0.80) caught only 1/14 (7.14%) near-duplicate leaks (0/10 twin FP) |
| `H5` | Stream B (C2) | Live D12 Meta-Audit Engine across historical HearthAV sessions | **`ACCEPTED`** | C1 KVM: meta_audit.scan_research_sessions scanned 18 live research sessions (ACCEPTED=114, REJECTED=41, REVISED=59; P_unseen_GT=0.0343<=0.05, Chao1=12.20) |
| `H6` | Stream B (C2) | HearthScale-v1-aware Tier-S0 Static & Governance Census | **`ACCEPTED`** | C1 KVM: static_census elapsed=13.387 ms, warm p99=15.759 ms (<=1000 ms host / <=2000 ms KVM), veto_pass=True, surfaced A3-DIV-001 divergence |
| `H7` | Stream C (C3) | Live D2/D3 Detection, Ville & Elder Benign-Twin Probes on HearthAV Engines | **`PROPOSED`** | — |
| `H8` | Stream C (C3) | Live D4/D9 LangSec, Sparse Streaming, ML Supply-Chain, ReDoS & EVT Probes | **`PROPOSED`** | — |
| `H9` | Stream C (C3) | Live D7/D8/D10/D11 Confinement, Ledger, Pillai, UI, Privacy, MCP & Reversibility Probes | **`PROPOSED`** | — |
| `H10` | Stream C (C3) | CIRS-Coupled Selective Audit Scalability & Epistemic Coverage Gain | **`PROPOSED`** | — |
| `H11` | Phase 3 (Red-Team) | Multi-Round Independent Read-Only Red-Team Audits (Laws 4, 5, 5b) | **`PROPOSED`** | — |
| `H12` | Phase 4 (Graduation) | Zero-Regression Integration Across HearthAV Gates, Suites & TCB Freeze | **`PROPOSED`** | — |
| `H4b` | Stream B (C2) | Structural Token Canonicalization + Order-Tolerant MinHash + Minimal-Pair Guard (AM-67) | **`ACCEPTED`** | C1 KVM: h4b_structural caught 14/14 (100.0%) leaks with 0/10 (0.00%) benign-twin FP |

## Benchmark Cycles

### `C0_BASELINE` (KVM Linux 6.8)
- **Description:** Unmodified research/auditing-methods/toolkit over 328-record synthetic corpus (0 overlap)
- **Summary:** `{"anticheat_catch_pct": 41.38, "cirs_speedup_x": 1.0, "exec_metric_cov_pct": 8.33, "live_probe_safety_pass_pct": 0.0, "mean_epistemic_u": 0.9201, "minhash_leak_recall_pct": 7.14, "minhash_twin_fp_pct": 0.0, "sav_ville_alpha_ci95_u": 1.0, "warm_s0_p99_ms": 12.203}`

### `C1_STREAM_AB` (KVM Linux 6.8)
- **Description:** Streams A & B (stats.py, schema.py, ledger.py, static_census.py, meta_audit.py) + 10k-trial Monte Carlo Ville
- **Summary:** `{"anticheat_catch_pct": 100.0, "cirs_speedup_x": 1.0, "exec_metric_cov_pct": 8.33, "h4_raw_leak_recall_pct": 7.14, "live_probe_safety_pass_pct": 0.0, "mc_10k_betting_ci95_u": 0.000474, "mc_10k_edet_ci95_u": 0.004865, "mean_epistemic_u": 0.9243, "minhash_leak_recall_pct": 100.0, "minhash_twin_fp_pct": 0.0, "sav_h1_power_pct": 99.0, "sav_ville_alpha_ci95_u": 0.04656, "warm_s0_p99_ms": 15.759}`
