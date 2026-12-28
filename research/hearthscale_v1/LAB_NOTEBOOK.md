# HearthScale v1 (Session 17) — Live Lab Notebook

- **Status:** `RUNNING`
- **Phase:** C6 · Law 4 Independent Read-Only Red-Team Wargame (Round 1 in KVM VM)
- **VM Runs:** 2
- **Updated:** 2026-12-28 06:24:29 UTC
- **Branch:** `research/hearthscale-v1` (`3e0e370c`)

## KPI Snapshot

| KPI | Baseline (`C0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| PC_sub (H1/H5) | 91.0% | 91.0% | 37.5% |
| Max SCC (H1/H5) | 9 | 9 | 1.0 |
| DL_DRH (H6b) | 0.8857 | 0.8857 | 0.4 |
| CogC>50 FNR (H2) | 98.24% | 98.24% | 0.0% |
| Polyglot Ratchets | 25.0% | 25.0% | 100.0% |
| Inv Sites (H4) | 11 | 11 | 1.0 |
| ABI Cov (H7) | 5.26% | 5.26% | 50.0% |
| TCB/BPF Freeze | 0.0% | 0.0% | 100.0% |
| Warm p99 (H9b) | 17311.6 ms | 17311.6 ms | 500.0 ms |

## Hypotheses Ledger

| ID | Cycle | Title | Status | Evidence |
| :---: | :--- | :--- | :---: | :--- |
| `H1` | C0/C4 · Stream D | Existing 10-subsystem graph is weakly coupled (baseline falsification) | **`REJECTED`** | C0 KVM fcc12b4: max_SCC=9/10 (>2), PC_sub=91.0% (>50%), 29 upward stratum edges |
| `H2` | C0/C1 · Stream A | Exact Campbell CogC + nesting ratchets close the LOC-gate Goodhart blind spot | **`ACCEPTED`** | Stream A+B: max_py_cog_c=50 (284 legacy caps) + max_py_nesting=5 (60 legacy caps) live & enforced; 0% FNR on new CogC>50 |
| `H3` | C1 · Stream A | Polyglot ratchets cover Rust, C11, Bash, and static-orphan Python modules | **`ACCEPTED`** | Stream A+B: 100% live polyglot ratchets across Py (CogC/nest/orphan/untested), Rust (42 fn>=300, 165 unsafe, 249 unwrap), C11 (2>1500), Bash (4>500 incl lib_seal_lease.sh) |
| `H4` | C2 · Stream B | Decentralized manifests + static closure reduce manual registration from 11 to 1 | **`ACCEPTED`** | Stream B e5799a9: decentralized docs/subsystems/*.json + static_closure U dynamic_roots shipping_manifest.json, 100% 5-edition parity (139/140/162/34/39), 37/37 worker preloads, guard.py 0 local imports, 11->1 registration, warm gen_docs --check 444.6ms med |
| `H5` | C4 · Stream D | Refined H5c 12-unit 4-stratum DAG eliminates all subsystem cycles with <= 7 edge inversions | **`ACCEPTED`** | Stream D 249070b2: 12-unit H5c 4-stratum DAG achieves max_SCC=1, 0 upward edges, PC_sub=37.50% (down from 91.00%, -53.50 pp), py_root PC 12.24->9.22%, guard.py 1,995 LOC untouched |
| `H6` | C4 · Diagnostic | Unmodified exp1 undirected V\DR Decoupling Level (DL_undir) crosses >= 0.25 after O1 | **`REJECTED`** | Stream D 249070b2: unmodified exp1 undirected V\DR DL_undir=0.1348 (down -0.0011 from 0.1359, fails >=0.25) despite pure 12-unit acyclic DAG! |
| `H6b` | C4 · Stream D | Directed Design Rule Hierarchy DL (DL_DRH, Mo et al. ICSE 2016 / Wong et al. 2009) exceeds >= 0.40 post-O1 | **`ACCEPTED`** | Stream D 249070b2: directed DRH DL jumped 0.1001 -> 0.6231 (6.22x!) on python_root and 0.0000 -> 0.4583 on subsystem_python; AHI_DRH 19.17 -> 66.07 (+46.90) |
| `H7` | C3 · Stream C | Single-source contract compiler raises cross-language ABI coverage from 5.26% to >= 50% (100% active core) | **`ACCEPTED`** | Stream C c975c03 (merged f482740): 32/32 active-core ABI (32/38=84.2% overall), 100% live BPF clang -Werror parity, gcc/clang abi_check.c OK, hearth-abi 11/11 tests + 0 rustdoc warnings, caught real mesh-obs IPC drift |
| `H8` | C4 · Stream D | TCB freeze and legacy BPF sunset gate prevent privileged-kernel drift with 0 false blocks | **`ACCEPTED`** | Stream D 249070b2: max_privileged_kernel_loc=147355 (-175 LOC), legacy BPF frozen (gate=1110, sensor=724), O3 parity regimes declared, 0 privilege-tier mismatches |
| `H9` | C1 · Security Diagnostic | An mtime+size-only incremental cache resists same-mtime/same-size tamper attacks | **`REJECTED`** | C0 E-G5-03: mtime+size-only mock cache served stale hit on same-byte-length tampered file |
| `H9b` | C1 · Stream A | Content-SHA-256 incremental cache achieves <= 500 ms warm p99, 100% determinism, and defeats tamper/symlink attacks | **`ACCEPTED`** | Stream A 40e8776 + cached A3: warm gen_docs.py --check median=461.0 ms (max 484.2 ms <= 500 ms), cold==warm SHA-256 bit-exact, same-mtime/same-size tamper & symlink cache rejected |
| `H10` | C5 · Stream E | AI Context-Pack Slicer achieves >= 30x compression vs Py+Rust at 100% direct contract coverage | **`ACCEPTED`** | Stream E e8f7a8fe: 36.0x compression vs Py+Rust (mean 8,521.4 LOC, 97.22% reduction), 100.0% direct contract coverage across all 12 units/23 modules |
| `H11` | C5 · Stream E | 70/30 chronological CIRS Risk-Router achieves >= 90% high-risk and 100% cross-language recall | **`REVISED`** | Stream E e8f7a8fe: 70/30 leak-free backtest hr_recall=88.89% (128/144, 1.11pp below 90% gate!), xlang_recall=100.0% (57/57), T0+T1=32.81%. Root cause: 16 single-unit single-lang bulk commits >=6 files. |
| `H12` | C5 · Diagnostic | Temporal-Coupling Sentinel achieves blocking-grade precision@3 >= 60% | **`REJECTED`** | Stream E e8f7a8fe: 70/30 Sentinel prec@3=24.44% (22/90, well below 60% blocking gate) |
| `H12b` | C5 · Stream E | Advisory-only Temporal-Coupling Sentinel provides non-zero recall with 0% false CI blocks | **`ACCEPTED`** | Stream E e8f7a8fe: Sentinel hit@3=38.30% (18/47 >= 25%), always exits 0, emits Regime-3 parity warnings (efuse.rs->hearth_mesh.py) |
| `H13` | C6/C7 · Red-Team | Independent Read-Only Red-Team Wargame & Law 5 Generalization Audit achieve UNCONDITIONAL ACCEPT | **`REVISED`** | Law 5 R2 (ab0a1891, KVM): R1 recheck 70/76 (92.11%), 0/19 FP. R2 unseen (0 overlap vs dev+R1): 20/32 (62.50%), 1/8 FP (BT2-01 cfg(all(test,unix))). Verdict REVISE: RC2-01..RC2-11 (1 CRIT, 4 HIGH, 5 MED, 1 LOW). |
| `H14` | C8 · Integration | Zero regressions across Python, Rust, C11 ABI, KVM VM, and auditing-methods suites | **`PROPOSED`** | — |

## Benchmark Cycles

### `C0_BASELINE` (KVM)
- **Description:** Live HEAD fcc12b4 measured in air-gapped KVM VM (61 probes/twins, 0 dupes)
- **Summary:** `{"crosslang_abi_cov_pct": 5.26, "manual_inventory_sites": 11, "max_subsystem_scc": 9, "new_cogc50_fnr_pct": 98.24, "polyglot_ratchet_cov_pct": 25.0, "py_dl_drh": 0.8857, "subsystem_pc_pct": 91.0, "tcb_frozen_pass_pct": 0.0, "warm_fitness_p99_ms": 17311.6}`
