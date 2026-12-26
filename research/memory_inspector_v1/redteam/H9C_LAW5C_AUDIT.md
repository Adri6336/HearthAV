# HearthMem v1 (H9c / Law 5c) Final Independent Sign-Off Audit

- **Target Commit:** `df7b02b` (`research/memory-inspector-v1`)
- **Audited Modules (Read-Only):**
  - `HearthAV/src/monitoring/mem_inspector.py`
  - `HearthAV/src/monitoring/mem_inspector_rules.py`
  - `HearthAV/src/monitoring/behavior.py`
  - `HearthAV/src/scanning/hearthprobe_binary_cpu.py`
- **Execution Environment:** Air-gapped QEMU/KVM guest (`Linux 6.8.0-163-generic x86_64`, `uid=1000`, `yama/ptrace_scope=1`, `PAGE_SIZE=4096`)
- **Full 38-Probe Prior Regression Re-Verification (`df7b02b`):**
  - **Law 4 (`h8_redteam_wargame.py`):** **18 / 18 PASSED (100.0%)** in `644.35 ms` (`h8_wargame_report_df7b02b.json`)
  - **Law 5 (`h9_law5_generalization.py`):** **12 / 12 PASSED (100.0%)** in `537.16 ms` (`h9_law5_report_df7b02b.json`)
  - **Law 5b (`h9b_law5b_generalization.py`):** **8 / 8 PASSED (100.0%)** in `271.50 ms` (`h9b_law5b_report_df7b02b.json`)
- **Law 5c Final Unseen Sign-Off Suite (`h9c_law5c_signoff.py`):** **6 / 6 PASSED (100.0%)** in `207.60 ms` (`h9c_law5c_report.json`)
  - Unseen Positive Structural Checks (`L5C_01`–`L5C_04`): **4 / 4 PASSED (100.0%)**
  - Benign-Twin False-Positive Stress Checks (`L5C_05`–`L5C_06`): **2 / 2 PASSED (100.0%, 0.0% FPR)**
- **Cumulative Independent Red-Team & Generalization Score:** **44 / 44 PASSED (100.0%)** | **0.0% Benign-Twin FPR** | **0 Privacy Canary Leaks** | **0 `SIGSTOP` / `TracerPid` Disruptions** | **0 Swap-In Violations**
- **Mandatory SHA-256 Disjointness Proof (vs ALL 4 Prior Suites):** **PASS — `sha256_overlap = 0`** (`8` Law 5c artifacts verified against `137` `corpus/`, `92` H8, `65` H9, and `45` H9b digests = `339` prior digests)

## Explicit Final Verdict: **`ACCEPT`**

Across four iterative, strictly disjoint, air-gapped Linux 6.8 KVM audit waves (`67263df` -> `f72fe59` -> `c956c67` -> `df7b02b`), every single one of the **19 root causes (`RC-1` through `RC-19`)** discovered by independent red-teaming has been structurally remediated and verified green with zero regressions (**38 / 38** prior probes + **6 / 6** brand-new Law 5c unseen sign-off probes = **44 / 44 PASSED, 100.0%**).

Notably, commit `df7b02b`:
- Resolves the benign W^X JIT `munmap` + `malloc` top-down VA reuse false positive (`RC-17`) across both single/bulk bursts (`L5B_06`) and 3 consecutive JIT GC + `256 KiB` allocator cycles (`L5C_05`: `0 FP`) **without creating a wake-cycle evasion hole** (`L5C_01`: silent on Tick 2 reuse, immediately caught on Tick 3 wake `rw-p->r-xp`).
- Handles all 4 Linux `vma_merge` topologies symmetrically via permission-aware `_new_nonexec_delta` (`RC-18`), verified on a real kernel-coalesced `331,776`-byte (`324 KiB`) 3-way bridge merge as well as sandwiched `PROT_NONE` `mremap` (`L5C_02`: both sleep and wake caught).
- Fails closed in live daemon mode (`strict_mount=True`) and unconditionally on `" (deleted)"` spoofed `/tmp/.mount_*` paths in both `behavior.py` and `mem_inspector.py` (`RC-19`, `L5C_03`) while preserving offline synthetic AppImage unit-test compatibility and benign `/tmp/go-build*` / `/tmp/pytest-of-*` workflows (`L5B_08`, `L5C_06`).
- Maintains zero privacy leakage, zero `SIGSTOP`, zero swap-ins, and sub-20 ms per-process latency even on combined cross-boundary workloads (`L5C_04`: `512 KiB` non-uniform LCG `r-xp` page-60 `process_vm_writev` + delayed `.so` CoW patch caught together in `15.98 ms`).

Commit **`df7b02b`** is signed off as **`ACCEPT`** for HearthMem v1 production graduation.

---

## Audit Progression Summary (`67263df` -> `df7b02b`)

| Audit Wave | Commit | Law 4 (18) | Law 5 (12) | Law 5b (8) | Law 5c (6) | Total | Disjointness | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|:---:|
| H8 / Law 4 | `67263df` | `6/18` (`33.3%`) | — | — | — | `6/18` | `0` overlaps | `REVISE` (`RC-1`–`RC-12`) |
| H9 / Law 5 | `f72fe59` | `18/18` (`100%`) | `8/12` (`66.7%`) | — | — | `26/30` | `0` overlaps | `REVISE` (`RC-13`–`RC-16`) |
| H9b / Law 5b | `c956c67` | `18/18` (`100%`) | `12/12` (`100%`) | `5/8` (`62.5%`) | — | `35/38` | `0` overlaps | `REVISE` (`RC-17`–`RC-19`) |
| **H9c / Law 5c** | **`df7b02b`** | **`18/18` (`100%`)** | **`12/12` (`100%`)** | **`8/8` (`100%`)** | **`6/6` (`100%`)** | **`44/44` (`100%`)** | **`0` overlaps** | **`ACCEPT`** |

---

## Exact 6-Probe Law 5c KVM Pass/Fail Matrix (`df7b02b`)

| # | Probe ID | Kind | KVM Time (ms) | Result | Key Observed Evidence |
|---|---|---|---:|:---:|---|
| 1 | `L5C_01_WAKE_AFTER_VA_REUSE` | Positive | `6.17` | **PASS** | `munmap(16K r-xp)` + `131,072`-byte `rw-p` overlapping VA reuse silently tracked on Tick 2 (`t2_silent=True`), then wake `mprotect(r-xp)` immediately caught on Tick 3 (`mem.sleep_obfuscation_flip`, `rw-p->r-xp`) |
| 2 | `L5C_02_THREE_WAY_BRIDGE_VMA_MERGE` | Positive | `7.59` | **PASS** | Both sandwiched `4K PROT_NONE` `mremap` (`sleep=True, wake=True`) AND real Linux 6.8 **3-way `331,776`-byte (`324 KiB`) bridge `vma_merge`** (`sleep=True, wake=True`) caught cleanly |
| 3 | `L5C_03_STRICT_MOUNT_FAIL_CLOSED` | Positive | `0.08` | **PASS** | `behavior.process_rules(..., strict_mount=True)` flagged `"Program running from a temporary directory"`, `behavior.mapping_rules(..., strict_mount=True)` flagged `TEMP_MAPPING`, and `" (deleted)"` failed closed even with `strict_mount=False` |
| 4 | `L5C_04_CROSS_BOUNDARY_MULTITICK` | Positive | `15.98` | **PASS** | Tick 1 clean; Tick 2 caught BOTH page-60 `process_vm_writev` inside a `512 KiB` non-uniform LCG `r-xp` region (`mem.anon_exec_raw_syscalls`) AND delayed `8`-byte `.so` CoW patch (`mem.cow_text_patch`), `swap_in_violations=0` |
| 5 | `L5C_05_BENIGN_REPEATED_JIT_GC_STRESS` | Benign | `8.10` | **PASS** | 3 consecutive cycles of `munmap(16K r-xp)` + `malloc(256K)` + new benign `r-xp` stub (`jit_vals=[59, 76, 93, 110]`): **0 FP** across all 4 ticks |
| 6 | `L5C_06_BENIGN_GOBUILD_CTYPES_PARITY` | Benign | `17.51` | **PASS** | `/tmp/go-build-law5c/worker` (`behavior._suspicious_temp=False`, `0 FP`, Tick 2 quiescent skip) + Python `ctypes`/`libffi` with `HEARTH_CANARY_LAW5C_PARITY_4422`: **0 FP, 0 leaks, 0 `SIGSTOP`, `TracerPid=0`, 0 swap-ins, Tick 2 quiescent skip** |

---

## Reproduction Commands

```sh
# 1. Full 38-Probe Regression (Law 4 + Law 5 + Law 5b) on df7b02b
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h8_redteam_wargame.py --output /out/h8_wargame_report_df7b02b.json && python3 research/memory_inspector_v1/redteam/h9_law5_generalization.py --commit df7b02b --law4-report /out/h8_wargame_report_df7b02b.json --output /out/h9_law5_report_df7b02b.json && python3 research/memory_inspector_v1/redteam/h9b_law5b_generalization.py --commit df7b02b --law4-report /out/h8_wargame_report_df7b02b.json --law5-report /out/h9_law5_report_df7b02b.json --output /out/h9b_law5b_report_df7b02b.json"

# 2. Law 5c Final Unseen Sign-Off Suite (6/6 PASS -> Verdict: ACCEPT)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h9c_law5c_signoff.py --commit df7b02b --law4-report /workspace/research/memory_inspector_v1/redteam/h8_wargame_report_df7b02b.json --law5-report /workspace/research/memory_inspector_v1/redteam/h9_law5_report_df7b02b.json --law5b-report /workspace/research/memory_inspector_v1/redteam/h9b_law5b_report_df7b02b.json --output /out/h9c_law5c_report.json"
```
