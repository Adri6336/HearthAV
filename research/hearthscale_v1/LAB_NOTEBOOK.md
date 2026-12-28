# HearthScale v1 (Session 17) — Live Lab Notebook

- **Status:** `RUNNING`
- **Phase:** Phase 0 · Booting Scientific Methodology & Toolkit
- **VM Runs:** 1
- **Updated:** 2026-12-28 05:03:35 UTC
- **Branch:** `research/hearthscale-v1` (`fcc12b4`)

## KPI Snapshot

| KPI | Baseline (`C0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| PC_sub (H1/H5) | — | — | 37.5% |
| Max SCC (H1/H5) | — | — | 1.0 |
| DL_DRH (H6b) | — | — | 0.4 |
| CogC>50 FNR (H2) | — | — | 0.0% |
| Polyglot Ratchets | — | — | 100.0% |
| Inv Sites (H4) | — | — | 1.0 |
| ABI Cov (H7) | — | — | 50.0% |
| TCB/BPF Freeze | — | — | 100.0% |
| Warm p99 (H9b) | — | — | 500.0 ms |

## Hypotheses Ledger

| ID | Cycle | Title | Status | Evidence |
| :---: | :--- | :--- | :---: | :--- |
| `H1` | C0/C4 · Stream D | Existing 10-subsystem graph is weakly coupled (baseline falsification) | **`PROPOSED`** | — |
| `H2` | C0/C1 · Stream A | Exact Campbell CogC + nesting ratchets close the LOC-gate Goodhart blind spot | **`PROPOSED`** | — |
| `H3` | C1 · Stream A | Polyglot ratchets cover Rust, C11, Bash, and static-orphan Python modules | **`PROPOSED`** | — |
| `H4` | C2 · Stream B | Decentralized manifests + static closure reduce manual registration from 11 to 1 | **`PROPOSED`** | — |
| `H5` | C4 · Stream D | Refined H5c 12-unit 4-stratum DAG eliminates all subsystem cycles with <= 7 edge inversions | **`PROPOSED`** | — |
| `H6` | C4 · Diagnostic | Unmodified exp1 undirected V\DR Decoupling Level (DL_undir) crosses >= 0.25 after O1 | **`PROPOSED`** | — |
| `H6b` | C4 · Stream D | Directed Design Rule Hierarchy DL (DL_DRH, Mo et al. ICSE 2016 / Wong et al. 2009) exceeds >= 0.40 post-O1 | **`PROPOSED`** | — |
| `H7` | C3 · Stream C | Single-source contract compiler raises cross-language ABI coverage from 5.26% to >= 50% (100% active core) | **`PROPOSED`** | — |
| `H8` | C4 · Stream D | TCB freeze and legacy BPF sunset gate prevent privileged-kernel drift with 0 false blocks | **`PROPOSED`** | — |
| `H9` | C1 · Security Diagnostic | An mtime+size-only incremental cache resists same-mtime/same-size tamper attacks | **`PROPOSED`** | — |
| `H9b` | C1 · Stream A | Content-SHA-256 incremental cache achieves <= 500 ms warm p99, 100% determinism, and defeats tamper/symlink attacks | **`PROPOSED`** | — |
| `H10` | C5 · Stream E | AI Context-Pack Slicer achieves >= 30x compression vs Py+Rust at 100% direct contract coverage | **`PROPOSED`** | — |
| `H11` | C5 · Stream E | 70/30 chronological CIRS Risk-Router achieves >= 90% high-risk and 100% cross-language recall | **`PROPOSED`** | — |
| `H12` | C5 · Diagnostic | Temporal-Coupling Sentinel achieves blocking-grade precision@3 >= 60% | **`PROPOSED`** | — |
| `H12b` | C5 · Stream E | Advisory-only Temporal-Coupling Sentinel provides non-zero recall with 0% false CI blocks | **`PROPOSED`** | — |
| `H13` | C6/C7 · Red-Team | Independent Read-Only Red-Team Wargame & Law 5 Generalization Audit achieve UNCONDITIONAL ACCEPT | **`PROPOSED`** | — |
| `H14` | C8 · Integration | Zero regressions across Python, Rust, C11 ABI, KVM VM, and auditing-methods suites | **`PROPOSED`** | — |

## Benchmark Cycles
