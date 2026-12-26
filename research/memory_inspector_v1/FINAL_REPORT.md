# HearthMem v1 (Session 5) — Final Research & Graduation Report

- **Branch:** `research/memory-inspector-v1` (`main` untouched at `ae2a431`)
- **Date:** December 25–26, 2026
- **Final Graduated Architecture:** **`HearthMem v1` (`H9c★`, commit `df7b02b`)** — 3-Tier Dual-Plane Zero-`smaps` Binary PTE Live Process Memory Inspector (`Tier-00` Nanosecond `/proc/<pid>/schedstat` Zero-Execution Pre-Gate + `Tier-0` Contiguous Binary `/proc/<pid>/pagemap` Bit-61 CoW-Scar Oracle & Cached `/proc/<pid>/exe` HearthProbe Scanner + `Tier-1` Resident-Only Zero-`SIGSTOP` Batched `process_vm_readv` + `Tier-2` Disk-vs-RAM `.text` Diff, Live GOT/PLT Audit, Anti-Masquerade JIT-vs-Shellcode Discriminator & Privacy-Safe AI-APT Interpreter Inspector; pure Python 3.10+ stdlib + `libc` `ctypes`, zero third-party dependencies)
- **Independent Read-Only QA Audit Verdict:** **UNCONDITIONAL `ACCEPT`** (Law 5c Final Sign-Off — **`44 / 44` cumulative probes PASSED (`100.0%`)** across 4 independent read-only rounds: `18/18` Law 4 + `12/12` Law 5 + `8/8` Law 5b + `6/6` Law 5c, **`0` SHA-256 overlap** against `339` prior digests, all `19` root causes `RC-1`–`RC-19` closed, `0.0%` benign-twin FPR, `0` privacy canary leaks, `0` `SIGSTOP`, `0` swap-ins)
- **Formal Research Monograph:** [`../papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md`](../papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md)

---

## 1. Headline Air-Gapped Linux 6.8 KVM Results (`S5_C0_BASELINE` → `S5_C7_H9C_PROD`)

| Metric | Production Baseline (`M0`, `behavior.py`) | Brute-Force Full-VMA (`M1`, `H2` REJECTED) | Initial `smaps` 3-Tier (`M3`, `H4` REVISED) | Final Graduated (`PROD H9c★`, `H9c` ACCEPTED) | Improvement vs. Baseline (`M0`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **8-Metric Composite Score** | `62.18%` | `67.04%` | `90.99%` | **`99.72%`** | **`+37.54 pp`** |
| **Live In-Memory Threat Recall (`IMTR`)** | `27.27%` (`3/11`) | `81.82%` (`9/11`) | `100.00%` (`11/11`) | **`100.00%` (`11/11`)** | **`+72.73 pp`** |
| **Benign-Twin False-Positive Rate (`BTFR`)** | `0.00%` (`0/9`) | `33.33%` (`3/9`) | `33.33%` (`3/9`) | **`0.00%` (`0/9`)** | **Zero regression (`0%` FPR)** |
| **Dual-Plane Stealth & Evasion (`EVSR`)** | `50.00%` (`4/8`) | `75.00%` (`6/8`) | `100.00%` (`8/8`) | **`100.00%` (`8/8`)** | **`+50.00 pp`** |
| **Code Integrity & Attribution (`CIFA`)** | `0.00%` (`0/6`) | `16.67%` (`1/6`) | `100.00%` (`6/6`) | **`100.00%` (`6/6`)** | **`+100.00 pp`** |
| **Battery & Energy Efficiency (`BEEP`)** | `60.20%` | `16.20%` | `81.27%` | **`97.70%`** | **`+37.50 pp`** |
| **Estimated Hourly Energy (Horowitz 2014)** | `30.95 J/hr` | `2,546.66 J/hr` | `79.22 J/hr` | **`14.63 J/hr`** | **`2.12×` LOWER than `M0` (`174.1×` vs `M1`)** |
| **Quiescent Tick Skip Rate** | `0.0%` | `0.0%` | `73.9%` | **`100.0%`** | **`+100.0 pp`** |
| **Measured CPU Duty Cycle (100-proc load)** | `0.242%` | `20.067%` | `0.624%` | **`0.113%`** | **`2.14×` lower (`177.6×` vs `M1`)** |
| **Privacy, Zero-Stop & Zero-Swap (`NDPS`)** | `100.00%` (`6/6`) | `100.00%` (`6/6`) | `100.00%` (`6/6`) | **`100.00%` (`6/6`)** | **`0` leaks, `0` `SIGSTOP`, `0` swap-ins** |
| **Memory-Bomb Fuzz & `p99` SLA (`FRLA`)** | `60.00%` (`0.56 ms`) | `80.00%` (`30.52 ms`) | `80.00%` (`30.44 ms`) | **`100.00%` (`9.92 ms`)** | **`2.5×` under `25.0 ms` SLA** |
| **Engineering & Regression Gate (`ZREG`)** | `100.00%` | `100.00%` | `100.00%` | **`100.00%`** | **`gen_docs --check` EXIT 0; all unit tests OK** |

![Security–Energy Pareto Frontier & 8-Metric Breakdown](reports/figures/s5_pareto_and_ablation.png)

---

## 2. Complete Hypothesis & Scientific Falsification Ledger (`H1`–`H9c`)

Every hypothesis carried an explicit falsifiable null hypothesis (`H0`) and was tested on real compiled C/ELF and Python live processes inside an air-gapped Linux `6.8.0-163-generic` hardware KVM guest (`yama/ptrace_scope=1`, `-nic none`).

| ID | Cycle | Verdict | Summary & Verified KVM Evidence |
| :--- | :---: | :---: | :--- |
| **`H1`** | `S5-C0` | **ACCEPTED** | Quantified unmodified `behavior.py` (`M0`) blindness: `27.27%` `IMTR` (`3/11`), `50.0%` `EVSR`, `0.0%` `CIFA`, `60.7%–62.2%` overall (`30.95–39.64 J/hr`). |
| **`H2`** | `S5-C1` | **REJECTED** | Brute-force periodic full-VMA scanning (`M1`) burned **`2,546.7 J/hr`** (`20.07%` CPU duty, `116.5 GiB/hr` DRAM, `5.21M` syscalls/hr, `BEEP=16.2%`, `p99=30.52–38.04 ms`) while missing CoW `.text` patches and rogue `.so` (`CIFA=16.7%`). Establishes empirical `E_ref_bruteforce`. |
| **`H3`** | `S5-C1` | **REVISED** | Industry-standard `rwxp`/`memfd`/deleted-only filtering (`M2`) hit `BEEP=96.9%` (`19.99 J/hr`) but failed detection catastrophically: `27.27%` `IMTR`, `0.0%` `CIFA`, and `11.1%` benign FPR (`libffi`). |
| **`H4`** | `S5-C2` | **REVISED** | Initial `smaps` 3-tier architecture (`M3`) reached `100%` `IMTR`/`EVSR`/`CIFA`, but KVM testing exposed 3 concrete flaws: (1) a **real production `HearthProbe` bug** on Ubuntu 24.04 `/usr/bin/python3.12` (`0x20` ASCII case-flip XOR key on `"MEMFD_CREATE"` + 4 MiB truncation -> `33.3%` FPR), (2) `smaps` `25.2 ms` blowup on 1,500-VMA bomb (`p99=30.44 ms`), (3) `73.9%` skip (`0.624%` CPU). |
| **`H5`** | `S5-C2` | **ACCEPTED** | Controlled active `clear_refs(4)` soft-dirty PTE ablation (`M4a` blanket / `M4b` selective) **proved active resets are strictly dominated by passive PTE tracking**: `+31.4%` syscalls (`384.8k → 505.5k/hr`), `+21.3%` extra target minor page faults (`160 → 194`), higher energy (`82.8 → 85.0 J/hr`), and CRIU interference risk. |
| **`H6`** | `S5-C2` | **ACCEPTED** | Zero-`smaps` binary 8-byte `/proc/<pid>/pagemap` `pread()` + executable-projection epoch hashing + `{0x00, 0x20}` XOR case-flip fix (`M3b`): **`99.51%`** overall, `100%` `IMTR`/`EVSR`/`CIFA`, **`0.0%` FPR**, `25.19 J/hr` (`101.2×` vs `M1`), `100%` skip, `p99 = 3.89 ms`. |
| **`H7`** | `S5-C3` | **ACCEPTED** | Added Tier-00 nanosecond `/proc/<pid>/schedstat` single-thread zero-execution pre-gate + 1-in-8 anti-external-injection sweep (`M3c`): **`99.64%`** overall, **`18.67 J/hr`** (`136.5×` vs `M1`, `1.81×` lower than `M0`!), `0.145%` CPU, `5.82 ms` p99. |
| **`H8`** | `S5-C4` | **REVISED** | Graduated `HearthMem v1` into `HearthAV/` (`67263df`, `99.56%` internal KVM). Independent Read-Only **Law 4 Wargame** (`18` SHA-256-disjoint probes) returned `REVISE` (`6/18`), exposing `RC-1`–`RC-12`. |
| **`H9`** | `S5-C5` | **REVISED** | Closed all 12 Law 4 root causes (`f72fe59`, `18/18` Law 4 PASS, `99.61%` KVM, `0%` FPR). Independent **Law 5 Unseen Generalization Audit** (`12` new disjoint probes) passed `4/4` benign twins (`0%` FPR) and `18/18` Law 4, returning `REVISE` (`8/12`) on `RC-13`–`RC-16`. |
| **`H9b`** | `S5-C6` | **REVISED** | Closed `RC-13`–`RC-16` (`c956c67`, `30/30` Law 4+5 PASS, `99.67%` KVM, `17.03 J/hr`). Independent **Law 5b Audit** (`8` new disjoint probes) passed `30/30` prior + `1 MiB` LFSR & `512 KiB` Python arena tests, returning `REVISE` (`5/8`) on `RC-17` (benign JIT `munmap+malloc` VA-reuse FP), `RC-18` (`PROT_NONE` downward merge), and `RC-19` (`behavior.py` deleted+`rmdir` fail-open). |
| **`H9c★`** | `S5-C7` | **ACCEPTED** | **Closed `RC-17`–`RC-19` (`df7b02b`): `99.72%` KVM overall, `100%` `IMTR`/`EVSR`/`CIFA`/`NDPS`/`FRLA`, `0.0%` FPR, `14.63 J/hr` (`174.1×` vs `M1`, `2.12×` below `M0`, `0.113%` CPU, `9.92 ms` p99), and UNCONDITIONAL Law 5c `ACCEPT` (`44/44` cumulative probes, `0` SHA-256 overlap across `339` prior digests)!** |

![Per-Process KVM p99 Latency & Four-Round Independent Audit Progression](reports/figures/s5_redteam_and_latency.png)

---

## 3. Production Changes & Revertibility Map

All graduated production files honor every `DEVELOPMENT.md` and `AGENTS.md` contract (`<= 2,000` LOC Python modules, `< 300` LOC functions, `100%` module docstrings, flat runtime directory layout, zero import cycles, zero third-party dependencies, zero unallowlisted production→research references, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0):

- **New Flat Production Modules (registered in `HearthAV/docs/subsystems.json` under `monitoring_response` and `HearthAV/src/audit_policy/guard.py` under `SOURCES`):**
  - [`HearthAV/src/monitoring/mem_inspector_rules.py`](../../HearthAV/src/monitoring/mem_inspector_rules.py) (`715` LOC) — Pure Layer-1 leaf rules, bounded `/proc/<pid>/{maps,stat}` & ELF64 `PT_DYNAMIC` parsers, `1 MiB` uniform-filler compaction, anti-masquerade JIT-vs-shellcode discriminator, privacy-safe multi-pillar AI-APT interpreter analyzer, and `HearthImmune` telemetry projection. Zero I/O, zero GTK, zero raw memory retention.
  - [`HearthAV/src/monitoring/mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py) (`1,285` LOC) — Layer-2/3 `LiveMemoryInspector` implementing Tier-00 (`schedstat`), Tier-0 (contiguous zero-gap `16 MiB` binary `pagemap` CoW-scar, cached `/proc/<pid>/exe` & rogue `.so` HearthProbe scanning, mountinfo-verified `/tmp/.mount_*`, permission-aware 4-topology `vma_merge` & `mremap` sleep tracking with benign allocator VA-reuse guard), Tier-1 (zero-`SIGSTOP` resident-only batched `process_vm_readv`), and Tier-2 (`.text` byte-diff, live GOT/PLT provenance, and fair-stratified interpreter RAM inspection).
- **Updated Production Modules:**
  - [`HearthAV/src/monitoring/behavior.py`](../../HearthAV/src/monitoring/behavior.py) (`1,109` LOC) — Wired `Processes.mem_inspector`, `_inspect_live_memory()`, memory inspection counters, and fail-closed `st_dev` + `/proc/self/mountinfo` read-only FUSE verification (`_verified_ro_fuse_tmp_mount`) in `_suspicious_temp()`, `process_rules()`, `risky_origin()`, and `mapping_rules()`.
  - [`HearthAV/src/scanning/hearthprobe_binary_cpu.py`](../../HearthAV/src/scanning/hearthprobe_binary_cpu.py) (`1,902` LOC) — Fixed real-world `{0x00, 0x20}` ASCII case-flip multi-byte XOR false positive (exposed on Ubuntu 24.04 `/usr/bin/python3.12`) and added `low8_regs` tracking in `_X64SliceState` for `mov al, imm8; movzx eax, al; syscall`.
  - [`HearthAV/tests/monitoring/test_mem_inspector.py`](../../HearthAV/tests/monitoring/test_mem_inspector.py) (`253` LOC) — `15` deterministic offline & live regression unit tests covering pure rules, live child quiescent skipping, `libffi` zero-FP, and `RC-1..RC-19`.
- **Atomic Revert Command (if ever needed):** `git checkout main -- HearthAV/` (leaves `main` completely untouched at `ae2a431`).

---

## 4. Artifact Inventory (`research/memory_inspector_v1/`)

- **Specs, Survey & Notebook:** `LITERATURE_REVIEW.md` (18 verified peer-reviewed citations + 4 Linux 6.8 empirical discoveries), `DEFENSE_METRICS_SPEC.md`, `LAB_NOTEBOOK.md`, `FINAL_REPORT.md`
- **Live-Process KVM Corpus & Ablation Harness:** `corpus/{energy_model.py, live_process_fixtures.py, mem_architectures.py, mem_benchmark_runner.py}`
- **KVM Benchmark Reports & Figures:** `reports/{s5_ablation_raw, s5_c2_ablation, s5_c3_m3c_ablation, s5_c4_prod, s5_c5_h9_prod, s5_c6_h9b_prod, s5_c7_h9c_prod}.json`, `reports/figures/{s5_pareto_and_ablation.png, s5_redteam_and_latency.png}`
- **Preserved 4-Round Independent Read-Only QA Audit Trail (`44` Total Disjoint Probes):**
  - Round 1 (Law 4, `6/18` REVISE → `RC-1..12`): `redteam/{h8_redteam_wargame.py, h8_wargame_report.json, H8_REDTEAM_AUDIT.md}`
  - Round 2 (Law 5, `8/12` REVISE → `RC-13..16`): `redteam/{h9_law5_generalization.py, h9_law5_report.json, H9_LAW5_AUDIT.md, h8_wargame_report_f72fe59.json}`
  - Round 3 (Law 5b, `5/8` REVISE → `RC-17..19`): `redteam/{h9b_law5b_generalization.py, h9b_law5b_report.json, H9B_LAW5B_AUDIT.md, h8_wargame_report_c956c67.json, h9_law5_report_c956c67.json}`
  - Round 4 (Law 5c, **`6/6` + `44/44` UNCONDITIONAL `ACCEPT`**): `redteam/{h9c_law5c_signoff.py, h9c_law5c_report.json, H9C_LAW5C_AUDIT.md, h8_wargame_report_df7b02b.json, h9_law5_report_df7b02b.json, h9b_law5b_report_df7b02b.json}`
- **Live Scientific Tracker, Plotting & GTK 3 Viewer:** `scripts/{research_tracker_mem.py, register_hypotheses.py, record_c1_verdicts.py, plot_results.py}`, `gui/research_viewer_mem.py`, `state/{STATE,hypotheses,benchmarks}.json`, `state/events.jsonl`
