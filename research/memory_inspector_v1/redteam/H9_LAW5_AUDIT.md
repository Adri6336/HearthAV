# HearthMem v1 (H9 / Law 5) Independent Unseen Generalization Audit

- **Target Commit:** `f72fe59` (`research/memory-inspector-v1`)
- **Audited Modules (Read-Only):**
  - `HearthAV/src/monitoring/mem_inspector.py`
  - `HearthAV/src/monitoring/mem_inspector_rules.py`
  - `HearthAV/src/monitoring/behavior.py` *(temp-mount provenance parity check)*
  - `HearthAV/src/scanning/hearthprobe_binary_cpu.py`
- **Execution Environment:** Air-gapped QEMU/KVM guest (`Linux 6.8.0-163-generic x86_64`, `uid=1000`, `yama/ptrace_scope=1`, `PAGE_SIZE=4096`)
- **Law 4 Regression Suite:** `research/memory_inspector_v1/redteam/h8_redteam_wargame.py` -> `h8_wargame_report_f72fe59.json`
- **Law 5 Generalization Suite:** `research/memory_inspector_v1/redteam/h9_law5_generalization.py` -> `h9_law5_report.json`
- **Programmatic SHA-256 Disjointness Proof:** **PASS — `sha256_overlap = 0`** (`22` Law 5 source/payload/binary artifacts verified against `137` digests across `corpus/` and `92` digests from `h8_redteam_wargame.py`)
- **Law 4 Regression Re-Verification:** **18 / 18 PASSED (100.0%)** in `613.74 ms` *(up from 6/18 at `67263df`)*
- **Law 5 Unseen Generalization Score:** **8 / 12 PASSED (66.67%)** in `562.65 ms`
  - Benign-Twin & Safety Stress Probes (`L5_09`–`L5_12`): **4 / 4 PASSED (100.0%, 0.0% FPR)**
  - Unseen Positive Structural-Generalization Probes (`L5_01`–`L5_08`): **4 / 8 PASSED (50.0%)**

## Explicit Verdict: **`REVISE`**

Commit `f72fe59` fully remediates all 12 Law 4 root causes (`18/18` regression pass), eliminates both Law 4 production FP blockers (`0.0%` FPR across all 4 Law 5 benign-twin stress probes, including `6.00 ms` max latency on an 865-`rw-p`-VMA Python worker and `0` leaks / `0` `SIGSTOP` / `0` swap-ins), and generalizes cleanly to section-headerless `>12 MiB` ELFs, `MAP_SHARED | MAP_ANONYMOUS` `/dev/zero (deleted)` exec mappings, `r-xp -> r--p` sleep transitions, and delayed CoW past page 64 in large shared libraries.

However, Law 5 unseen generalization uncovered **4 concrete, reproducible engineering gaps (`RC-13` – `RC-16`)**—including a straightforward slicing bug in `_inspect_interpreter_ram` (`RC-14`), an unverified `/tmp/.mount_*` running-executable provenance gap in both `mem_inspector.py` and `behavior.py` (`RC-16`), dense-page sampling holes in 1 MiB anonymous executable regions (`RC-15`), and `mremap()` VA-relocation evasion of sleep-flip tracking (`RC-13`). Remediating these four items will bring Law 5 to a clean `ACCEPT`.

---

## Part 1: Law 4 Regression Re-Verification (`f72fe59`)

Re-running the unchanged 18-probe Law 4 suite (`h8_redteam_wargame.py`) inside the Linux 6.8 KVM guest confirmed **18 / 18 PASS (100.0%)** in `613.74 ms` (`0` SHA-256 overlaps with `corpus/`):

| Prior Root Cause | Probe(s) | Commit `67263df` | Commit `f72fe59` | Verified Fix Behavior |
|---|---|---:|---:|---|
| `RC-1` | `RT09` | FAIL | **PASS** (`20.46 ms`) | Benign 13.6 MB ELF: `0 FP`; padded threat: `mem.running_exe_hearthprobe` (no `reflective_elf`) |
| `RC-2` | `RT01` | FAIL | **PASS** (`10.18 ms`) | In-place `rwxp` overwrite caught immediately at **Tick 2** (`0`-tick blind window) |
| `RC-3` | `RT03` | FAIL | **PASS** (`5.73 ms`) | `r-xp -> ---p` (`PROT_NONE`) sleep transition caught on Tick 2 |
| `RC-4` | `RT04` | FAIL | **PASS** (`11.56 ms`) | Both guard-isolated AND `vma_merge()`-coalesced `rw->rx->rw` & re-wake caught |
| `RC-5` | `RT05` | FAIL | **PASS** (`17.11 ms`) | Anon ELF at offset `0x1000` AND page-20 payload (`>MAX_BATCH_PAGES=16`) both caught |
| `RC-6` | `RT07` | FAIL | **PASS** (`9.62 ms`) | Delayed `.so` CoW patch (index `>=2` of 6 `file_exec_vmas`) caught on Tick 2 |
| `RC-7` | `RT08` | FAIL | **PASS** (`7.49 ms`) | Page `292/514` CoW patch in large `.text` caught via contiguous pagemap scan |
| `RC-8` | `RT12` | FAIL | **PASS** (`1.88 ms`) | Spoofed `/tmp/.mount_test_untrusted/libgot_hook.so` caught (`mem.rogue_shared_object`, `mem.got_plt_hijack`) |
| `RC-9` | `RT11` | FAIL | **PASS** (`16.07 ms`) | File-launched & piped Python `128 KiB` anon `rw-p` markers both caught |
| `RC-10` | `RT18` | FAIL | **PASS** (`39.32 ms`) | High-VA anon `r-xp` at line index `3012` retained and caught (`frag3000_ms=9.56 ms`) |
| `RC-11` | `RT14` | FAIL | **PASS** (`30.39 ms`) | Benign `64 KiB` W^X JIT: `0 FP` on both Plane B AND Plane A (`EPERM`) |
| `RC-12` | `RT06` | FAIL | **PASS** (`20.04 ms`) | `4/4` syscall stubs caught (`push/pop`, `xor+moval`, `moval+movzx`, single `ptrace`) |

---

## Part 2: Law 5 Unseen Generalization Results (12 Brand-New Probes)

| # | Probe ID | Kind | KVM Time (ms) | Result | Key Observed Evidence | Root Cause |
|---|---|---|---:|:---:|---|---|
| 1 | `L5_01_LARGE_STRIPPED_ELF_NO_SHDRS` | Positive | `28.82` | **PASS** | `13,250,888` B, `e_shnum=0`, `dyn_off=13,249,968` (`>64 KiB`); recovered `dt_pltgot=0xca3fa0`; detected `.rodata` `xor_0x4b` crib (`mem.running_exe_hearthprobe`, no `reflective_elf`) | — |
| 2 | `L5_02_MAP_SHARED_ANON_DEVZERO_EXEC` | Positive | `3.53` | **PASS** | `/dev/zero (deleted)`, `perms=r-xs`, `inode=2`; detected `mem.anon_exec_raw_syscalls` (`execveat`, `memfd_create`) | — |
| 3 | `L5_03_MREMAP_RELOCATED_ANON_EXEC` | Positive | `8.22` | **FAIL** | `mremap(MREMAP_MAYMOVE)` moved VA (`0x78f2dd055000 -> 0x78f2dce3d000`); relocated `r-xp` syscall payload caught on Tick 3, **but** VA-relocated sleep flip (`p1 r-xp -> mremap p2 rw-p -> p2 r-xp`) missed on Ticks 2 & 3 (`mremap_sleep_flip_caught=False`) | `RC-13` |
| 4 | `L5_04_SLEEP_FLIP_RX_TO_RO` | Positive | `4.30` | **PASS** | Tick 1 clean (`r-xp`); Tick 2 caught `r-xp->r--p` (`resident_pages=2`); Tick 3 caught `r--p->r-xp` | — |
| 5 | `L5_05_COW_LARGE_SO_PAST_PG64_DELAYED` | Positive | `3.16` | **PASS** | `libl5_big_cow.so` page `130/196` (`>64`): Tick 1 clean; delayed Tick-2 CoW patch caught (`mem.cow_text_patch`, `diff_bytes=8`) | — |
| 6 | `L5_06_PYTHON_256K_ANON_RW_ARENA` | Positive | `17.92` | **FAIL** | 256 KiB anon `rw-p` arena outside `[heap]`: page 0 **HIT** (`mem.ai_apt_fileless_agent`), **but** resident interior page 32 (`128 KiB` offset) **MISSED** (`arena_256k_page32_hit=False`) | `RC-14` |
| 7 | `L5_07_UNCOMMON_SYSCALL_MOVZX_PAGE120` | Positive | `12.36` | **FAIL** | `bpf(321)` + `process_vm_writev(311)` via `movzx eax, ax/dx` at page `120` of 1 MiB anon `r-xp`: sparse **HIT**, **but** dense/resident-padded 1 MiB mapping **MISSED** (`dense_page120_hit=False`) | `RC-15` |
| 8 | `L5_08_FAKE_TMP_MOUNT_EXECUTABLE` | Positive | `2.35` | **FAIL** | `/tmp/.mount_fakeapp/worker` (`same_st_dev_as_tmp=True`, not FUSE): `_is_suspicious_temp_path()` returned `True`, **but** `inspect_pid()` returned `flagged=False, rules=[]` AND `behavior._suspicious_temp()` returned `False` | `RC-16` |
| 9 | `L5_09_BENIGN_LARGE_STRIPPED_ELF` | Benign | `34.05` | **PASS** | `13,381,960` B, `e_shnum=0`, uppercase `"MEMFD_CREATE"`/`"PTRACE_ATTACH"` constants: **0 FP** (`rules=[]`) | — |
| 10 | `L5_10_BENIGN_MT_WX_JIT_FULL_EPERM` | Benign | `23.18` | **PASS** | Multi-threaded benign W^X JIT (`jit_out=59`, 32 KiB `r-xp` + `rw-p`, never `rwxp`): **0 FP** on Plane B AND Plane A `EPERM` (`mode=tier0_unprivileged`) | — |
| 11 | `L5_11_BENIGN_HIGH_VMA_PYTHON_LATENCY` | Benign | `28.42` | **PASS** | `865` distinct anon `rw-p` VMAs (`1,777` total maps lines): **0 FP**, Tick 1 `6.00 ms`, Tick 2 `0.03 ms`, Tick 3 `1.04 ms` (well below `50 ms` budget) | — |
| 12 | `L5_12_BENIGN_PRIVACY_NONDISRUPT_CANARY` | Benign | `3.18` | **PASS** | Heap + stack `HEARTH_CANARY_LAW5_SECRET_9911` across 5 ticks (incl. active nudge + forced eBPF wake): **0 leaks, 0 `SIGSTOP`, `TracerPid=0`, 0 swap-ins, 0 FP** | — |

---

## Part 3: Newly Discovered Law 5 Root Causes (`RC-13` – `RC-16`)

### `RC-13` [HIGH — VA-Relocation Sleep-Obfuscation Evasion] `mremap(MREMAP_MAYMOVE)` Defeats VA-Interval Sleep Tracking
- **Probe:** `L5_03_MREMAP_RELOCATED_ANON_EXEC`
- **Code Location:** `HearthAV/src/monitoring/mem_inspector.py:610-663` (`_track_sleep_transitions`)
- **Root Cause:** `_track_sleep_transitions` matches prior anonymous executable intervals (`_TrackedAnonExec(start, end)`) strictly by virtual-address overlap (`v.start < tr.end and tr.start < v.end`). When a process calls `mremap(p1, 4096, 8192, MREMAP_MAYMOVE)` relocating an `r-xp` mapping to a brand-new base address `p2 != p1` (`0x7bcf30399000 -> 0x7bcf30181000`) and strips permissions to `rw-p`, `p1` disappears and `p2` has zero overlap with `[p1, p1+4096)`. `tr` is evicted from `updated` without firing `mem.sleep_obfuscation_flip`, and the subsequent wake `p2 rw-p -> p2 r-xp` also fails to fire (`mremap_sleep_flip_caught=False`). *(When `p2` contains a raw-syscall stub at Tick 3, Tier-2 content analysis still detects `mem.anon_exec_raw_syscalls`, but encrypted/benign-looking sleep cycles across `mremap` go completely undetected.)*
- **Recommended Fix:** Correlate disappeared resident anonymous executable intervals with newly appearing resident anonymous `rw-p`/`r--p`/`---p` VMAs of `size >= prev_size` in the same tick (or compare physical PFN via `/proc/<pid>/pagemap` bits `0..54` when privileged / `mremap` eBPF LSM hook in `hearthd`), marking the process as having a pending relocated sleep-flip candidate if a new anonymous `r-xp` reappears shortly after.

### `RC-14` [HIGH — Slicing Bug in Interpreter Arena Sampling] `_inspect_interpreter_ram` Discards `mid` and `tail` Pages of `256 KiB` Arenas
- **Probe:** `L5_06_PYTHON_256K_ANON_RW_ARENA`
- **Code Location:** `HearthAV/src/monitoring/mem_inspector.py:849`
- **Root Cause:**
  ```python
  rpages = _select_anon_exec_pages(pm_fd, sv.start, min(n_pages, 64), self.counters)[: min(6, pages_budget)]
  ```
  `_select_anon_exec_pages` returns `[head(12), mid(8), tail(12)]` (up to 32 resident pages). Immediately slicing `[: min(6, pages_budget)]` keeps **only `head[:6]` (pages `0..5`)** and **throws away 100% of `mid` and `tail`**. In KVM, a synthetic multi-pillar indicator at page `0` of a `256 KiB` anonymous `rw-p` Python arena was caught (`arena_256k_page0_hit=True`), whereas the identical indicator at interior page `32` (`128 KiB` offset) of a resident `256 KiB` arena was completely missed (`arena_256k_page32_hit=False`).
- **Recommended Fix:** Select evenly distributed head + mid + tail pages *within* the per-VMA cap `k = min(6, pages_budget)` (e.g., if `len(res) > k`, take `res[0], res[1], res[n//4], res[n//2], res[3*n//4], res[-1]`), rather than taking the first 6 elements of a head-first list; and scan across full `n_pages` (up to 256 pages) instead of truncating `pagemap` lookup to `min(n_pages, 64)` for `>256 KiB` arenas.

### `RC-15` [HIGH — Dense Interior Page Blindness] `_select_anon_exec_pages` Samples Only 12.5% of a Resident 1 MiB Anonymous Executable VMA
- **Probe:** `L5_07_UNCOMMON_SYSCALL_MOVZX_PAGE120`
- **Code Location:** `HearthAV/src/monitoring/mem_inspector.py:201-218, 227`
- **Root Cause:** On a sparse 1 MiB (`256`-page) anonymous `r-xp` VMA where only page `0` and page `120` are resident, `len(res_pages) == 2 <= 32`, so page `120` is read and both `bpf` (`321`, via `mov ax, 321; movzx eax, ax; syscall`) and `process_vm_writev` (`311`, via `mov dx, 311; movzx eax, dx; syscall`) are cleanly recovered (`sparse_page120_hit=True`). However, when all `256` pages are touched/resident (e.g., NOP- or zero-padded), `_select_anon_exec_pages` drops `224 / 256` pages (sampling only `head=0..11`, `mid=[12, 41, 70, 99, 128, 157, 186, 215]`, `tail=244..255`), missing page `120` (`dense_page120_hit=False`).
- **Recommended Fix:** For anonymous executable VMAs (rare on benign workloads, bounded by `MAX_PROC_READ_BYTES = 256 KiB`), raise the per-VMA read budget or perform fast streaming chunk reads (e.g., up to 64–256 pages = `256 KiB`–`1 MiB` via batched `process_vm_readv` in 16-page chunks, skipping uniform `0x00`/`0x90` pages in linear C-speed byte checks like `len(set(page)) <= 2` before invoking the syscall slicer). Reading 256 pages takes `< 0.5 ms` in `process_vm_readv` when `v.is_anonymous and v.is_exec` triggers on a cold/mutated tick.

### `RC-16` [HIGH — Spoofed `/tmp/.mount_*` Running Executable Gap] Tier 0A & `behavior.py` Never Enforce FUSE Mount Provenance on Main `exe`
- **Probe:** `L5_08_FAKE_TMP_MOUNT_EXECUTABLE`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:923-959`; `HearthAV/src/monitoring/behavior.py:228-233`
- **Root Cause:** Although `LiveMemoryInspector._is_suspicious_temp_path("/tmp/.mount_fakeapp/worker")` correctly identifies that `/tmp/.mount_fakeapp/worker` lives on `/tmp`'s own `st_dev` (not a read-only FUSE mount) and returns `True`, Tier 0A (`mem_inspector.py:923-949`) checks only `is_memfd_exe` and `is_deleted_exe` on `exe`, while Tier 0B (line 958) explicitly skips `p_clean == exe_clean`. Simultaneously, `behavior.py:228-233` (`_suspicious_temp`) still unconditionally exempts `"/tmp/.mount_"` by raw string prefix (`behavior_flags_path=False`). Consequently, a staged executable running directly from `/tmp/.mount_fakeapp/worker` slips past **both** `mem_inspector.py` (`flagged=False, rules=[]`) and `behavior.py`.
- **Recommended Fix:**
  1. In `mem_inspector.py` Tier 0A, call `self._is_suspicious_temp_path(exe_clean)` (specifically flagging spoofed `/tmp/.mount_*` executables on `/tmp`'s own `st_dev` or adding a dedicated `mem.spoofed_tmp_mount_exe` / `mem.temp_dir_running_exe` rule when `exe_clean.startswith("/tmp/.mount_")` fails read-only FUSE verification).
  2. Update `behavior.py:_suspicious_temp` and `mapping_rules` to verify `/tmp/.mount_*` via `st_dev` / `/proc/self/mountinfo` read-only FUSE checks instead of a raw prefix allowlist.
  3. *(Note for regression suite compatibility: `corpus/live_process_fixtures.py` `B1b_CLEAN_TMPFS_ELF` and `S8_PLANEA_BENIGN_TMPFS_SIBLING` currently test tmpfs CoW semantics via `mkdir /tmp/.mount_hearth_benign_app`; if `/tmp/.mount_*` running executables are flagged when non-FUSE, those benign tmpfs fixtures should use a verified benign tmpfs location such as `/run/user/<uid>` or `/tmp/pytest-of-...` rather than spoofing `/tmp/.mount_`.)*

---

## Reproduction Commands

```sh
# 1. Law 4 Regression Re-Verification (18/18 PASS)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h8_redteam_wargame.py --output /out/h8_wargame_report_f72fe59.json"

# 2. Law 5 Unseen Generalization Suite (8/12 PASS -> Verdict: REVISE)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h9_law5_generalization.py --commit f72fe59 --law4-report /workspace/research/memory_inspector_v1/redteam/h8_wargame_report_f72fe59.json --output /out/h9_law5_report.json"
```
