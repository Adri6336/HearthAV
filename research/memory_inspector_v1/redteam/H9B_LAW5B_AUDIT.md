# HearthMem v1 (H9b / Law 5b) Independent Unseen Generalization Re-Audit

- **Target Commit:** `c956c67` (`research/memory-inspector-v1`)
- **Audited Modules (Read-Only):**
  - `HearthAV/src/monitoring/mem_inspector.py`
  - `HearthAV/src/monitoring/mem_inspector_rules.py`
  - `HearthAV/src/monitoring/behavior.py`
- **Execution Environment:** Air-gapped QEMU/KVM guest (`Linux 6.8.0-163-generic x86_64`, `uid=1000`, `yama/ptrace_scope=1`, `PAGE_SIZE=4096`)
- **Regression Re-Verification (`c956c67`):**
  - **Law 4 (`h8_redteam_wargame.py`):** **18 / 18 PASSED (100.0%)** in `628.87 ms` (`h8_wargame_report_c956c67.json`)
  - **Law 5 (`h9_law5_generalization.py`):** **12 / 12 PASSED (100.0%)** in `535.29 ms` (`h9_law5_report_c956c67.json`)
- **Law 5b Unseen Generalization (`h9b_law5b_generalization.py`):** **5 / 8 PASSED (62.5%)** in `280.49 ms` (`h9b_law5b_report.json`)
  - Unseen Positive Stress Probes (`L5B_01`–`L5B_05`): **3 / 5 PASSED (60.0%)**
  - Benign-Twin False-Positive Stress Probes (`L5B_06`–`L5B_08`): **2 / 3 PASSED (66.7%)** — **1 real benign-twin FP found (`L5B_06`)**
- **Mandatory SHA-256 Disjointness Proof (vs ALL 3 Prior Suites):** **PASS — `sha256_overlap = 0`** (`8` Law 5b source/binary artifacts verified against `137` `corpus/` digests, `92` H8 digests, and `65` H9 digests)

## Explicit Verdict: **`REVISE`**

Commit `c956c67` achieves a spotless **30 / 30 (100.0%)** across all prior Law 4 (`18/18`) and Law 5 (`12/12`) probes, and its `RC-14`, `RC-15`, and `RC-2+RC-3` fixes generalized cleanly under aggressive Law 5b stress (catching page-95 indicators in a `512 KiB` Python arena alongside 4x `256 KiB` arenas, recovering `finit_module`/`init_module` at page `201` of a dense `1 MiB` non-uniform LFSR mapping in `16.44 ms`, and passing `512 KiB` Python docs + compressed data with `0 FP`).

However, Law 5b surfaced **1 production-relevant benign-twin false positive (`RC-17`)** and **2 concrete unseen evasion edge cases (`RC-18`, `RC-19`)** that block an honest `ACCEPT`:
1. **`RC-17` (Benign-Twin FP Blocker):** A benign W^X JIT calling `munmap()` on an old `16 KiB` `r-xp` stub followed by `malloc(140 KiB+)` triggers a **`mem.sleep_obfuscation_flip` false positive** (in both 8x bulk and 1x single `malloc` cases!) because Linux's top-down `mmap` allocator reuses the freed VA range for glibc's new `rw-p` allocation.
2. **`RC-18` (Downward `vma_merge` Blindness):** `mremap` moving an `r-xp` page immediately *below* an existing `320 KiB` `rw-p` VMA (downward merge) changes `v.start` while keeping `v.end` constant, evading `prev_anon_nonexec_map` (`start -> end`) and exceeding `max_reloc_sz` (`256 KiB`).
3. **`RC-19` (`behavior.py` Fail-Open on Deleted + `rmdir` Spoofed `/tmp/.mount_*`):** `behavior._verified_ro_fuse_tmp_mount()` fails open (`return True`) when `os.stat` returns `ENOENT`, allowing an unlinked `.so` or executable whose spoofed `/tmp/.mount_*` directory was also `rmdir`ed to bypass `behavior.mapping_rules()` and `behavior._suspicious_temp()`.

---

## Exact 8-Probe Law 5b KVM Pass/Fail Matrix (`c956c67`)

| # | Probe ID | Kind | KVM Time (ms) | Result | Key Observed Evidence | Root Cause |
|---|---|---|---:|:---:|---|---|
| 1 | `L5B_01_MREMAP_SHRINK_AND_MERGE_SLEEP` | Positive | `9.29` | **FAIL** | `mremap` shrink `16K->8K -> r--p -> r-xp` **PASS** (`sleep=True, wake=True`); downward `vma_merge` into existing `320 KiB` `rw-p` **FAIL** (`sleep=False, wake=False`) | `RC-18` |
| 2 | `L5B_02_PYTHON_512K_PG95_WITH_4X256K` | Positive | `17.16` | **PASS** | `512 KiB` Python anon `rw-p` arena with indicator at page `95` (`380 KiB`) + 4x resident `256 KiB` arenas: caught `mem.ai_apt_fileless_agent` (`dram_bytes=1,008,128`) | — |
| 3 | `L5B_03_DENSE_1MB_LFSR_PG201_MODULES` | Positive | `22.81` | **PASS** | Dense `1 MiB` non-uniform 64-bit xorshift LFSR `r-xp` (29 raw syscall sites across buffer): recovered `['finit_module', 'init_module']` from page `201` in **`16.44 ms`** | — |
| 4 | `L5B_04_SPOOFED_MOUNT_DEL_EXE_AND_SO` | Positive | `6.06` | **FAIL** | `LiveMemoryInspector` caught all 3 (`del_exe_mem=True, so_mem=True, so_del_mem=True`) and `behavior.mapping_rules` caught live spoofed `.so` (`True`), **but** after `unlink+rmdir`, `behavior.mapping_rules` returned **`[]`** and `behavior._suspicious_temp` returned **`False`** | `RC-19` |
| 5 | `L5B_05_RWX_32K_PG3_MUTATE_PROTNONE` | Positive | `9.66` | **PASS** | Tick 1 clean `32 KiB` `rwxp`; Tick 2 caught in-place page-3 mutation (`finit_module`, `init_module`); Tick 3 caught `rwxp->---p` (`resident_pages=8`) | — |
| 6 | `L5B_06_BENIGN_JIT_MUNMAP_MALLOC_CHURN` | Benign | `6.28` | **FAIL** | Benign W^X JIT (`jit_out=94`) `munmap(16K r-xp)` + `malloc(140K+)`: **FALSE-POSITIVED** as `mem.sleep_obfuscation_flip` (`r-xp->rw-p`, `resident_pages=3`) on **BOTH** `bulk_8x_malloc` AND `single_1x_malloc` | `RC-17` |
| 7 | `L5B_07_BENIGN_512K_PY_DOCS_COMPRESSED` | Benign | `63.59` | **PASS** | `512 KiB` Python arena with benign `"exec("` + `"https://example.com"` docs + high-entropy `zlib` compressed bytes: **0 FP** on Tick 1 & Tick 2 (`skipped_quiescent=True`) | — |
| 8 | `L5B_08_BENIGN_PYTEST_TMPFS_APPIMAGE` | Benign | `2.36` | **PASS** | `/tmp/pytest-of-law5b/clean_worker` clean in both `mem_inspector` & `behavior._suspicious_temp=False`; `behavior.process_rules("/tmp/.mount_SyntheticApp123/app", ...)` returned `[]` | — |

---

## Newly Discovered Law 5b Root Causes (`RC-17` – `RC-19`)

### `RC-17` [HIGH — Benign-Twin False-Positive Blocker] Benign JIT `munmap(r-xp)` + `malloc(rw-p)` VA Reuse Triggers `mem.sleep_obfuscation_flip`
- **Probe:** `L5B_06_BENIGN_JIT_MUNMAP_MALLOC_CHURN`
- **Code Location:** `HearthAV/src/monitoring/mem_inspector.py:665-730` (`_track_sleep_transitions`)
- **Root Cause:**
  1. When a benign W^X JIT calls `munmap(jit, 16384)` and then calls `malloc(140 KiB+)` (whether 1 allocation or 8 bulk allocations), Linux's top-down `mmap` allocator immediately reuses the freshly freed VA gap ending at `jit + 16384` for glibc's new `rw-p` `mmap` mapping.
  2. `_track_sleep_transitions` line 666 sees `nonexec_match` (`rw-p`) overlapping `tr` (`[jit, jit+16384)`) with `res_cnt = 3 > 0` and immediately emits a high-severity **`mem.sleep_obfuscation_flip`** (`transition: "r-xp->rw-p"`) false positive on **both** `bulk_8x_malloc` and `single_1x_malloc`.
  3. Even when the allocator does not reuse the exact VA, Linux `vma_merge()` coalesces 8 consecutive `malloc()` `mmap`s into 1–2 contiguous `rw-p` VMAs, which also satisfies `1 <= len(res_cands) <= 2` on line 711 unless size/growth is properly distinguished!
- **Recommended Fix:**
  - Differentiate genuine `mprotect(r-xp -> rw-p)` / `vma_merge` from `munmap(r-xp)` + unrelated brand-new `malloc(rw-p)` VA reuse:
    - If `nonexec_match` has `perms == "rw-p"` and is a **brand-new VMA** (neither `v.start` in `prev_anon_nonexec_map` nor `v.end` in `prev_anon_nonexec_end_map`) that is significantly larger than `tr` (e.g., `(v.end - v.start) > (tr.end - tr.start) * 2` and `(v.end - v.start) >= 65536`), treat it as tentative `munmap + allocator reuse`: **do NOT alert immediately** on the downward transition; retain `[ov_start, ov_end)` silently with `currently_exec=False` and alert only if that address range later flips back to executable (`rw-p -> r-xp`, which benign `malloc` never does).
    - Similarly, in the `RC-13` `mremap` relocation branch, guard against `munmap + unrelated malloc` by requiring either `r_perms in ("---p", "r--p")` (never created by `malloc`), OR a tight size correlation (e.g., `r_sz <= max(tr_sz * 2, 32 KiB)`), OR confirming on the subsequent wake transition (`-> r-xp`) when `r_perms == "rw-p"` and `r_sz` is much larger than `tr_sz` (also check that the total newly added resident `rw-p` bytes across the tick isn't bulk allocator churn like `>= 512 KiB`).

### `RC-18` [MEDIUM — Downward `vma_merge` Evasion in `RC-13`] `mremap` Merging Downward Below an Existing `>256 KiB` `rw-p` VMA Evades Sleep Tracking
- **Probe:** `L5B_01_MREMAP_SHRINK_AND_MERGE_SLEEP`
- **Code Location:** `HearthAV/src/monitoring/mem_inspector.py:688-702`
- **Root Cause:** `prev_anon_nonexec_map` only indexes `start -> end`. When `mremap` relocates a `4 KiB` `r-xp` page immediately *below* an existing `320 KiB` `rw-p` VMA (`[A, A+320K)` -> merged `[A-4K, A+320K)`), `v.start` changes to `A - 4096` while `v.end` remains `A + 320K`. `prev_anon_nonexec_map.get(A - 4096)` returns `None`, causing line 694 to measure the entire `324 KiB` merged VMA instead of the `4 KiB` newly attached delta. Because `324 KiB > max_reloc_sz (256 KiB)`, the candidate is dropped and both Tick 2 (sleep) and Tick 3 (wake) are missed (`merge_below_320k: sleep=False, wake=False`).
- **Recommended Fix:** Track `prev_anon_nonexec_end_map: dict[int, int]` (`end -> start`) alongside `prev_anon_nonexec_map` (`start -> end`). When `prev_anon_nonexec_map.get(v.start)` is `None`, check `prev_start = prev_anon_nonexec_end_map.get(v.end)`: if `prev_start is not None and v.start < prev_start`, extract the exact downward delta `(v.start, prev_start)` (`4 KiB`)!

### `RC-19` [HIGH — Fail-Open on Deleted + `rmdir` Spoofed `/tmp/.mount_*` in `behavior.py`]
- **Probe:** `L5B_04_SPOOFED_MOUNT_DEL_EXE_AND_SO`
- **Code Location:** `HearthAV/src/monitoring/behavior.py:235-252, 409-415`
- **Root Cause:** `behavior._verified_ro_fuse_tmp_mount(path)` contains a fail-open branch:
  ```python
  if st is None:
      # Non-existent synthetic path string (e.g. offline unit tests); preserve AppImage exemption.
      return True
  ```
  When an attacker runs a binary or `dlopen`s a `.so` from `/tmp/.mount_fake_lib/libspoof.so`, then unlinks the file **and** `rmdir`s `/tmp/.mount_fake_lib/`, both `os.stat(path)` and `os.stat(mount_root)` raise `FileNotFoundError` (`st is None`). `_verified_ro_fuse_tmp_mount()` fails open and returns `True`, causing **both** `behavior.mapping_rules()` (`[]`) and `behavior._suspicious_temp()` (`False`) to miss the spoofed deleted payload! *(Meanwhile `LiveMemoryInspector` caught all 3 cases cleanly.)*
- **Recommended Fix:**
  - In `_verified_ro_fuse_tmp_mount(path)`:
    1. Immediately return `False` if `path.endswith(" (deleted)")` (a read-only FUSE AppImage mount cannot contain an unlinked `(deleted)` file!).
    2. In `mapping_rules()` (which parses real live `/proc/<pid>/maps` entries), pass a strict flag (`allow_missing_synthetic=False`) so non-existent `/tmp/.mount_*` paths **fail closed** (returning `False` unless actively listed as a read-only `fuse.*` mount in `/proc/self/mountinfo`), while preserving `allow_missing_synthetic=True` *only* for non-`(deleted)` offline synthetic strings in `process_rules()` (or matching `/proc/self/mountinfo` directly).

---

## Reproduction Commands

```sh
# 1. Law 4 (18/18) + Law 5 (12/12) Regression Re-Verification on c956c67
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h8_redteam_wargame.py --output /out/h8_wargame_report_c956c67.json && python3 research/memory_inspector_v1/redteam/h9_law5_generalization.py --commit c956c67 --law4-report /out/h8_wargame_report_c956c67.json --output /out/h9_law5_report_c956c67.json"

# 2. Law 5b Unseen Generalization Suite (5/8 PASS -> Verdict: REVISE)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h9b_law5b_generalization.py --commit c956c67 --law4-report /workspace/research/memory_inspector_v1/redteam/h8_wargame_report_c956c67.json --law5-report /workspace/research/memory_inspector_v1/redteam/h9_law5_report_c956c67.json --output /out/h9b_law5b_report.json"
```
