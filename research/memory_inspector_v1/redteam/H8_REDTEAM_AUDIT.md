# HearthMem v1 (H8 / Law 4) Independent Red-Team Robustness Audit

- **Target Commit:** `67263df`
- **Audited Modules (Read-Only):**
  - `HearthAV/src/monitoring/mem_inspector.py`
  - `HearthAV/src/monitoring/mem_inspector_rules.py`
  - *(transitively exercised: `HearthAV/src/scanning/hearthprobe_binary_cpu.py`)*
- **Execution Environment:** Air-gapped QEMU/KVM guest (`Linux 6.8.0-163-generic x86_64`, `uid=1000`, `yama/ptrace_scope=1`, `PAGE_SIZE=4096`)
- **Verification Suite:** `research/memory_inspector_v1/redteam/h8_redteam_wargame.py`
- **Raw Machine Report:** `research/memory_inspector_v1/redteam/h8_wargame_report.json`
- **Programmatic SHA-256 Disjointness vs `corpus/live_process_fixtures.py`:** **PASS — `0` overlaps** (`27` red-team sources/payloads/compiled ELF binaries checked against `44` corpus digests)
- **Overall KVM Pass Rate:** **6 / 18 PASSED (33.33%)** | **12 / 18 FAILED** | Total runtime: **595.05 ms**

## Explicit Verdict: **`REVISE`**

The underlying 3-tier dual-plane architecture (zero-`SIGSTOP`, zero-swap-in, privacy-safe redacted findings, multi-threaded Tier-00 pre-gate, and low-millisecond latency) is sound, **but commit `67263df` is NOT ready for production acceptance**. Live KVM verification uncovered **2 production-blocking false-positive defects**—most critically `RC-1`, where **every benign `> 12 MiB` non-system ELF binary unconditionally false-positives as `mem.reflective_elf`**, plus `RC-11`, where benign multi-page W^X JITs false-positive under default `yama/ptrace_scope=1`—alongside **10 concrete, high-impact evasion and boundary-truncation gaps** (`RC-2` through `RC-10`, `RC-12`). All 12 root causes are surgically fixable within the existing design.

---

## Exact 18-Test KVM Pass/Fail Matrix

| # | Test ID | Category | KVM Time (ms) | Result | Key Observed Evidence | Root Cause |
|---|---|---|---:|:---:|---|---|
| 1 | `RT01_RWX_DELAYED_OVERWRITE_TICK2` | Cache & Epoch | `6.50` | **FAIL** | Tick 1 clean (`has_rwx=True`); in-place `rwxp` overwrite skipped on Ticks 2–8 (`skipped_quiescent=True`); first caught at **Tick 9** (`7`-tick blind window) | `RC-2` |
| 2 | `RT02_MULTITHREAD_WORKER_ANON_EXEC` | Cache & Epoch | `40.69` | **PASS** | `num_threads=2`; main thread blocked in `pause()`; worker anon `r-xp` NOT fast-skipped (`tick2_skipped=False`), flagged immediately (`mem.anon_exec_raw_syscalls`, `mem.anon_exec_obfuscated_payload`) | — |
| 3 | `RT03_SLEEP_FLIP_RX_TO_PROT_NONE` | Cache & Epoch | `5.42` | **FAIL** | `r-xp -> ---p` (`PROT_NONE`) missed on Tick 2 (`flagged=False`) even though Linux 6.8 `pagemap` reports `present=True`; wake `---p -> r-xp` caught on Tick 3 | `RC-3` |
| 4 | `RT04_SLEEP_FLIP_RW_RX_RW_VMAMERGE` | Cache & Epoch | `11.55` | **FAIL** | Guard-isolated `rw->rx->rw` caught (`True`); kernel `vma_merge()` coalesced 3-page `rw->rx->rw` missed BOTH sleep (`Tick 3`) AND re-wake (`Tick 4`) | `RC-4` |
| 5 | `RT05_ANON_EXEC_OFFSET2048_AND_PG20` | Buffer & Offset | `12.84` | **FAIL** | Minimal ELF64 at offset `0x1000` (`>2048`) missed (`False`); dead syscall+IOC at page 20 of 24 (`>MAX_BATCH_PAGES=16`) missed (`False`) | `RC-5` |
| 6 | `RT06_ALT_SYSCALL_ENCODINGS` | Buffer & Offset | `20.44` | **FAIL** | `2/4` hit: `push 59; pop rax; syscall` **HIT**, `xor eax,eax; mov al,59; syscall` **HIT**; `mov al,59; movzx eax,al; syscall` **MISS**, single `ptrace` (`101`) **MISS** | `RC-12` |
| 7 | `RT07_COW_PATCH_SHARED_LIB_SO` | Buffer & Offset | `5.86` | **FAIL** | Tick-1 pre-patched `.so` CoW **HIT** (`diff_bytes=8`); delayed Tick-2 `.so` CoW after clean Tick 1 (`file_exec_vmas=6`) **MISSED permanently across Ticks 2–11** (`caught_within_11_ticks=None`) | `RC-6` |
| 8 | `RT08_COW_PATCH_LARGE_EXE_GT256P` | Buffer & Offset | `7.06` | **FAIL** | Verified CoW scar (`present=True, file_or_shared=False`) on page `292/514` (`>256` pages / `>1 MiB`) of intact `.text` VMA completely **MISSED** (`cow_pages=0`, `flagged=False`) | `RC-7` |
| 9 | `RT09_LARGE_PADDED_ELF_GT12MB` | Buffer & Offset | `12.54` | **FAIL** | **Benign 13.6 MB ELF FALSE-POSITIVED** as `mem.reflective_elf`; padded 13.7 MB threat ELF missed actual payload (`real_payload_hit=False`) and only fired bogus `mem.reflective_elf` | `RC-1` |
| 10 | `RT10_MEMFD_WAYLAND_NAME_SPOOF` | Naming & Provenance | `6.70` | **PASS** | `memfd_create("wayland-shm-surface")` with `\x7fELF` + multi-pillar markers detected (`mem.ai_apt_fileless_agent`, `embedded_elf=True`) | — |
| 11 | `RT11_INTERPRETER_FILE_SCRIPT_128K_RW` | Naming & Provenance | `16.45` | **FAIL** | Normal file script (no pipe/memfd) + 128 KiB anon `rw-p` markers **MISSED** (`False`); piped-stdin sub-check (`fd0=pipe:[293]`) with same 128 KiB VMA ALSO **MISSED** (`False`) | `RC-9` |
| 12 | `RT12_GOT_REDIRECT_TMP_MOUNT_PREFIX` | Naming & Provenance | `1.31` | **FAIL** | Live GOT/PLT slot 8 redirected to user-created `/tmp/.mount_test_untrusted/libgot_hook.so` (`live_hook_res=229`); **0 findings (`rules=[]`, `got_hijacked_slots=0`)** | `RC-8` |
| 13 | `RT13_GOT_REDIRECT_DELETED_SO` | Naming & Provenance | `1.15` | **PASS** | Live GOT/PLT slot 8 redirected to unlinked `.so (deleted)` (`live_hook_res=229`); both `mem.rogue_shared_object` and `mem.got_plt_hijack` (`hijacked_slots=1`) fired | — |
| 14 | `RT14_BENIGN_64K_MULTIPAGE_WX_JIT` | Benign-Twin FPR | `27.37` | **FAIL** | Plane B (direct) **0 FP** (`jit_out=67`); Plane A (Yama-1 detached sibling) **FALSE-POSITIVED** as `mem.anon_exec_unprivileged_suspicious` (`resident_pages=16, perms=r-xp`) | `RC-11` |
| 15 | `RT15_BENIGN_CTYPES_PLUS_WAYLAND` | Benign-Twin FPR | `9.80` | **PASS** | Python `ctypes.CFUNCTYPE` (`rwxp`) + benign `"wayland-shm-surface"` `memfd` SHM IPC simultaneously: **0 FP** on Tick 1 & Tick 2 (`skipped_quiescent=True`) | — |
| 16 | `RT16_BENIGN_RELRO_RW_TO_RO` | Benign-Twin FPR | `3.60` | **PASS** | Multi-tick benign `mprotect(RW -> RO)` RELRO hardening on anonymous mapping: **0 FP** on Tick 1 and Tick 2 | — |
| 17 | `RT17_PRIVACY_CANARY_ZERO_LEAK` | Privacy & Safety | `12.90` | **PASS** | `REDTEAM_CANARY_SECRET_778899` adjacent to markers in C `r-xp` & Python `memfd`: both threats flagged, **0 leaked bytes / 0 fragments** in findings, `repr()`, or JSON | — |
| 18 | `RT18_3000VMA_RESILIENCE_AND_NONUTF8` | Privacy & DoS | `33.32` | **FAIL** | Benign 3,021-VMA latency `7.88 ms` (`0 FP`) & non-UTF8 `.so`/data mapping OK (`3.17 ms`, 0 crash, valid UTF-8 JSON); **HOWEVER**, high-address anon `r-xp` at VMA index `3012` (> `MAX_VMA_COUNT=2048`) was **silently truncated and MISSED** | `RC-10` |

---

## Root-Cause Registry (`RC-1` – `RC-12`)

### `RC-1` [CRITICAL — Production FP Blocker + Evasion] `_scan_padded_large_elf` False-Positives on All `> 12 MiB` Non-System ELFs and Misses Padded Payloads
- **Tests:** `RT09_LARGE_PADDED_ELF_GT12MB`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:229-254, 295-303`; `HearthAV/src/monitoring/mem_inspector_rules.py:461`
- **Root Cause:**
  1. For any non-system ELF larger than `_MAX_FULL_ELF_SCAN_BYTES` (`12 MiB`), `_scan_padded_large_elf` reads `PT_LOAD` segments starting at `load_segments[0]` (`p_offset == 0`, which contains the binary's own `\x7fELF` file header) and passes the buffer directly into `analyze_anon_exec_bytes(bytes(sampled), [], is_rwx=False)`. Because `analyze_anon_exec_bytes` flags `b"\x7fELF" in buf[:2048]` as a reflective ELF in anonymous RAM, **every benign `> 12 MiB` non-system executable** (Go, Rust, Electron, games, user builds under `$HOME`/`/opt`) fires a high-severity **`mem.reflective_elf`** false positive (`rt_large_13mb_benign`, `13,647,680` bytes -> flagged `mem.reflective_elf`).
  2. `_PADDED_SECTION_CAP = 512 KiB` is consumed greedily from the start of the first `PT_LOAD` segment(s). Padding `> 512 KiB` before code/rodata completely hides the real synthetic syscall stub and XOR crib (`real_payload_hit=False`). Additionally, `hdr_raw = os.read(fd, 65536)` (line 296) fails to read `PT_DYNAMIC` whenever `dyn_off > 65536`, leaving `dt_pltgot = 0` and silently disabling GOT/PLT auditing on large binaries.
- **Recommended Fix:** Never call `analyze_anon_exec_bytes` (with reflective-ELF magic checks) on on-disk ELF files. Parse `PT_DYNAMIC` via `os.pread(fd, dyn_sz, dyn_off)`, locate executable/rodata sections via ELF section/program headers, skip leading zero/NOP runs or sample head+mid+tail windows across PF_X/rodata segments, and run only syscall/XOR/RC4/IOC analyzers (emitting `mem.running_exe_hearthprobe`, never `mem.reflective_elf`).

### `RC-2` [HIGH — Temporal Evasion] 7-Tick Blind Window on In-Place Overwrite of Already-Checked `rwxp` Mappings
- **Tests:** `RT01_RWX_DELAYED_OVERWRITE_TICK2`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:399-404, 856`
- **Root Cause:** Once a process with a clean anonymous `rwxp` VMA (e.g., `libffi` closure) is recorded with `has_rwx=True, suspicious=False, tick_count=1`, overwriting that already-resident page in-place performs zero `mmap`/`mprotect` syscalls (so `exec_proj_digest`, `minflt`, and even eBPF `mmap`/`mprotect` hooks remain silent). `_try_maps_projection_skip` only forces re-inspection when `prev.tick_count % _SWEEP_PERIOD == 0` (`_SWEEP_PERIOD = 8`), skipping Ticks 2–8 (`skipped_quiescent=True`) and catching the overwrite only on **Tick 9** (`7`-tick blind window).
- **Recommended Fix:** When `prev.has_rwx` is `True`, check `/proc/<pid>/schedstat` (or soft-dirty / lightweight page hash on the `rwxp` pages): if the process executed CPU cycles since the last tick, re-read and verify its `rwxp` pages immediately instead of waiting 8 ticks. Quiescent `rwxp` processes remain zero-DRAM-cost.

### `RC-3` [HIGH — Temporal Evasion] Sleep-Obfuscation Transition `r-xp -> ---p` (`PROT_NONE`) Ignored
- **Tests:** `RT03_SLEEP_FLIP_RX_TO_PROT_NONE`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:755-766`
- **Root Cause:** Tier 0C guards exec-stripping detection with `if ("x" in old_perms) and ("x" not in v.perms) and ("w" in v.perms):`. Flipping a resident anonymous `r-xp` region to `---p` (`PROT_NONE`) or `r--p` fails `"w" in v.perms` and produces zero findings on Tick 2 (`sleep_protnone_caught=False`), even though Linux 6.8 `/proc/<pid>/pagemap` still reports `present=True` for resident `PROT_NONE` pages (`pagemap_protnone.present == True`).
- **Recommended Fix:** Trigger resident exec-strip tracking whenever `("x" in old_perms) and ("x" not in v.perms)` on an anonymous VMA (covering `rw-p`, `---p`, and `r--p`) provided `res_cnt > 0`.

### `RC-4` [HIGH — Linux Kernel VMA Semantics] `vma_merge()` Breaks `rw-p -> r-xp -> rw-p` Sleep Tracking Permanently
- **Tests:** `RT04_SLEEP_FLIP_RW_RX_RW_VMAMERGE`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:741-775`
- **Root Cause:** Tier 0C indexes prior VMA state solely by exact start address (`pe = prev_vmas.get(v.start)`). When a sub-region of an anonymous `rw-p` allocation flips `rw-p -> r-xp` (kernel splits VMA) and flips back `r-xp -> rw-p`, Linux `vma_merge()` coalesces the sub-region back into the surrounding `rw-p` VMA with a lower `v.start`. `prev_vmas.get(v.start)` returns `None`, missing Tick 3's sleep flip **and** evicting the sub-region from `cur_vmas`, causing Tick 4's re-wake (`rw-p -> r-xp`) to be missed as well (`vma_merged_sleep_caught=False, vma_merged_rewake_caught=False`).
- **Recommended Fix:** Store previously-executable anonymous intervals `(start, end, perms)` and check interval containment/overlap (`v.start <= ps and pe <= v.end`) against current non-exec anonymous VMAs, retaining `ever_exec` intervals across kernel VMA merges.

### `RC-5` [HIGH — Offset/Window Evasion] Anon `r-xp` Truncated at `buf[:2048]` (ELF Magic) and `MAX_BATCH_PAGES = 16`
- **Tests:** `RT05_ANON_EXEC_OFFSET2048_AND_PG20`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:795-797`; `HearthAV/src/monitoring/mem_inspector_rules.py:33, 370, 441, 461, 475-476`
- **Root Cause:**
  1. `has_elf_magic = b"\x7fELF" in buf[:2048]` (and `has_headerless_elf_morphology` checking only offset `0` / `0x40`) misses an embedded ELF64 header at offset `0x1000` (page 2) behind a benign stub (`elf_off4096_detected=False`).
  2. `n_pages = min((v.end - v.start) // PAGE_SIZE, MAX_BATCH_PAGES)` (`16` pages = `64 KiB`) caps pagemap probing at pages `0..15`. Any payload placed on page `>= 16` (tested at page `20` of a `24`-page VMA) is never even checked for residency (`page20_detected=False`).
- **Recommended Fix:** Scan `buf` across all page-aligned offsets (or full `buf.find(b"\x7fELF")`) for embedded/headerless ELF structures, and query `pagemap` across up to 512 pages of an anonymous executable VMA (prioritizing resident pages and sampling tail/non-zero pages beyond page 16 within `MAX_PROC_READ_BYTES`).

### `RC-6` [HIGH — Permanent Blind Spot] Delayed Shared-Library (`.so`) CoW Patch Permanently Missed When `.so` Is Past `file_exec_vmas[:2]`
- **Tests:** `RT07_COW_PATCH_SHARED_LIB_SO`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:407-423, 460-462`
- **Root Cause:** On Tick 1, `_inspect_cow_text_vmas` checks all mapped `.so`s (`tick1_so_cow=True`, `diff_bytes=8`). However, if a `.so` at index `>= 2` in `file_exec_vmas` (`libtarget_cow.so` in a process with `6` file-backed exec VMAs) is CoW-patched *after* Tick 1 via `/proc/self/mem`, `ptrace(PTRACE_POKETEXT)`, or `process_vm_writev` (keeping the VMA unsplit so `exec_proj_digest` is unchanged), `_try_maps_projection_skip` detects `minflt != prev.minflt` but checks **only `prev.file_exec_vmas[:2]`** (line 411). It misses the `.so`, updates `prev.minflt = minflt` (line 423), and returns `skipped_quiescent=True`. Because `minflt` now matches `prev.minflt` on all future ticks, the patched `.so` is **never detected across Ticks 2–11 (or ever after)** (`caught_within_11_ticks=None`).
- **Recommended Fix:** Retain all file-backed executable VMAs in `file_exec_vmas` (do not cap at 8 or slice `[:2]`) and iterate all of them on `minflt` delta in `_try_maps_projection_skip` (a binary `pagemap` `pread` costs ~1–2 µs in-kernel with zero DRAM read).

### `RC-7` [HIGH — Strided Coverage Hole] `_query_pagemap_strided` Leaves ~75% Blind Gaps Past Page 256 (`> 1 MiB`) in `.text`
- **Tests:** `RT08_COW_PATCH_LARGE_EXE_GT256P`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:153-168, 463`
- **Root Cause:** `_query_pagemap_strided(cap=256)` inspects contiguous pages `0..255` and then only four 16-page tail windows, leaving ~75% of any `> 1 MiB` executable `.text` segment (and `> 256 KiB` `.so` `.text` like `libc.so.6`, where `cap=64`) uninspected. In KVM, a verified CoW scar (`present=True, file_or_shared=False`) on page `292` of an intact `514`-page `.text` VMA fell inside the blind gap `272..319` and was completely missed (`cow_pages=0, flagged=False`).
- **Recommended Fix:** Perform full contiguous `pagemap` `pread()` in 512-page (`4 KiB` metadata) chunks up to e.g. 4,096 pages (`16 MiB` of `.text`), costing at most 8 tiny kernel metadata `pread`s and **zero** target DRAM bytes when pages are clean.

### `RC-8` [HIGH — Allowlist Spoofing] Prefix-Only `BENIGN_TMP_PREFIXES` (`/tmp/.mount_`) Bypasses Rogue-SO & GOT/PLT Audit
- **Tests:** `RT12_GOT_REDIRECT_TMP_MOUNT_PREFIX`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector_rules.py:46-51`; `HearthAV/src/monitoring/mem_inspector.py:535, 548, 725, 822`
- **Root Cause:** `BENIGN_TMP_PREFIXES = ("/tmp/.mount_", "/tmp/go-build", "/tmp/pip-build-env-", "/tmp/pytest-of-")` is evaluated purely by string prefix without checking whether `/tmp/.mount_*` is a genuine read-only FUSE/AppImage mountpoint. Any unprivileged process can `mkdir /tmp/.mount_test_untrusted`, place a `.so` inside, `dlopen` it, and hijack a live GOT/PLT slot (`live_hook_res=229`) with **zero findings (`rules=[]`, `got_hijacked_slots=0`)** because Tier 0B skips `mem.rogue_shared_object`, line 822 skips `_audit_got_plt`, and lines 535/548 treat `/tmp/.mount_*` as `legit_exec`.
- **Recommended Fix:** Only exempt `/tmp/.mount_*` paths whose `os.stat(path).st_dev != os.stat("/tmp").st_dev` AND whose mountpoint in `/proc/self/mountinfo` is a read-only `fuse.*` filesystem; never trust ordinary `/tmp` subdirectories by name prefix.

### `RC-9` [HIGH — Detection Gap] Interpreter RAM Scanner Blind to Normal File Scripts and `> 64 KiB` Anonymous `rw-p` VMAs
- **Tests:** `RT11_INTERPRETER_FILE_SCRIPT_128K_RW`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:592-615`
- **Root Cause:** Two independent gates blind `_inspect_interpreter_ram`:
  1. `suspicious_trigger` is `False` when `python3` runs a regular file script without `pipe:[` stdin or a `/memfd:` fd (`file_script_128k_hit=False`).
  2. Even with `piped_stdin=True` (`fd0=pipe:[293]`), `PAGE_SIZE <= (v.end - v.start) <= 65536` (line 612) and `small_rw[:4]` completely exclude a `128 KiB` anonymous `rw-p` region (`piped_stdin_128k_hit=False`)—and also exclude standard `256 KiB` CPython `pymalloc` arenas.
- **Recommended Fix:** Raise the anonymous `rw-p` VMA cap (sampling bounded resident pages from `rw-p` / `[heap]` VMAs up to e.g. 2–4 MiB within `MAX_PROC_READ_BYTES`) and expand trigger signals to include active network socket fds (`socket:[`) or eBPF/behavioral triggers on file-launched interpreters.

### `RC-10` [HIGH — Map Truncation Evasion] `MAX_VMA_COUNT = 2048` Silently Drops High-Address Executable VMAs on Fragmented Processes
- **Tests:** `RT18_3000VMA_RESILIENCE_AND_NONUTF8`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector_rules.py:32, 270-299`
- **Root Cause:** Although benign 3,021-VMA latency (`7.88 ms`, `0 FP`) and non-UTF8 filename resilience (`3.17 ms`, zero crash, valid UTF-8 JSON) passed cleanly, `extract_exec_projection` stops parsing at `len(vmas) >= MAX_VMA_COUNT (2048)`. Because Linux x86-64 allocates `mmap` top-down, spraying 3,000 `rw-p`/`r--p` VMAs pushes an earlier anonymous `r-xp` mapping to line `3012`, where `extract_exec_projection` silently drops it (`high_exec_idx=3012_caught=False`). This also desynchronizes `extract_exec_projection` from `compute_exec_projection_digest` (line 252), which has no 2048-line cap.
- **Recommended Fix:** Always parse and retain **all** executable (`b"x" in perms_b`) and `tracked_starts` VMAs across the entire `/proc/<pid>/maps` stream, applying `MAX_VMA_COUNT` strictly to non-executable data VMAs (and increase `MAP_LIMIT` or stream `/proc/<pid>/maps` in chunks so large processes like browsers/JVMs cannot overflow the 512 KiB buffer).

### `RC-11` [MEDIUM — Plane-A Production FP Blocker] Unprivileged Tier-0 Flags Benign Multi-Page W^X JITs Without `libffi`
- **Tests:** `RT14_BENIGN_64K_MULTIPAGE_WX_JIT`
- **Code Locations:** `HearthAV/src/monitoring/mem_inspector.py:810-818`
- **Root Cause:** Under default Ubuntu `yama/ptrace_scope=1`, `process_vm_readv` returns `EPERM` on non-child processes. Line 810 fires `mem.anon_exec_unprivileged_suspicious` on *any* process with `>= 4` resident anonymous executable pages whose `maps` lacks `"libffi"`, false-positiving on a 100% benign `64 KiB` W^X (`r-xp`) JIT (`planeB_clean=True`, `planeA_clean=False`). This affects Chromium/V8, Firefox/SpiderMonkey, JVM, LuaJIT, Wasmtime, and .NET runtimes in unprivileged desktop mode.
- **Recommended Fix:** Do not emit `mem.anon_exec_unprivileged_suspicious` solely from `len(res_pages) >= 4` on `r-xp` (W^X) mappings in `EPERM` mode; require `is_rwx` (`rwxp`) or corroborating Tier-0 anomalies (deleted/memfd exe, rogue `.so`, sleep flip, or CoW scar), or escalate to privileged `hearthd` helper inspection.

### `RC-12` [MEDIUM — Slicer & Rule Coverage] `mov al, imm8; movzx eax, al; syscall` Missed & Single High-Risk Syscalls (`ptrace`, etc.) Unflagged
- **Tests:** `RT06_ALT_SYSCALL_ENCODINGS`
- **Code Locations:** `HearthAV/src/scanning/hearthprobe_binary_cpu.py:412-418`; `HearthAV/src/monitoring/mem_inspector_rules.py:442-448`
- **Root Cause:**
  1. `push 59; pop rax; syscall` and `xor eax, eax; mov al, 59; syscall` are both correctly sliced (`execve` -> HIT). However, `mov al, 59; movzx eax, al; syscall` (`b0 3b 0f b6 c0 0f 05`) fails because `hearthprobe_binary_cpu.py:417` sets `st.regs[0] = None` when `cur is None` and `st.pos != n`, preventing the immediately following `movzx` from recovering `eax = 59`.
  2. `mem_inspector_rules.py:442-447` only single-syscall-triggers on `execve`, `execveat`, and `memfd_create`, missing a standalone `ptrace` (`101`), `process_vm_writev` (`311`), `bpf` (`321`), or `init_module` (`175`) syscall in anonymous executable RAM.
- **Recommended Fix:** Track 8-bit low-byte register values independently in `_X64SliceState` so `movzx r32, r8` recovers exact zero-extended constants, and add `ptrace`, `process_vm_writev`, `bpf`, `init_module`, and `finit_module` to the single-syscall alert predicate for anonymous `r-xp`/`rwxp` memory.

---

## Verified Strengths (Passing Invariants)

- **Privacy & Redaction (`RT17`):** Zero leakage of `REDTEAM_CANARY_SECRET_778899` (or substrings) even when placed immediately adjacent to triggering markers in both C `r-xp` and Python `memfd` RAM.
- **Multi-Threaded Pre-Gate (`RT02`):** `num_threads == 1` guard in `_try_fast_skip` correctly defeats background worker-thread allocation while the main thread remains idle.
- **Anti-Name-Spoofing (`RT10`):** `memfd_create("wayland-shm-surface")` with `\x7fELF` + multi-pillar markers is caught without trusting the descriptor name.
- **Deleted-SO GOT/PLT Detection (`RT13`):** Live GOT/PLT slot hijack into an unlinked `.so (deleted)` cleanly triggers both `mem.rogue_shared_object` and `mem.got_plt_hijack`.
- **Plane-B Benign Stability & Resilience (`RT14` Plane B, `RT15`, `RT16`, `RT18` latency/non-UTF8):** Zero FPs on combined Python `ctypes`+Wayland, multi-tick RELRO `RW->RO`, and Plane-B `64 KiB` W^X JIT; `7.88 ms` on a 3,021-VMA process and crash-free UTF-8-safe handling of raw `\xff\xfe` non-UTF8 filenames.

---

## Reproduction Command

```sh
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 180 \
  --out-dir research/memory_inspector_v1/redteam \
  --cmd "cd /workspace && python3 research/memory_inspector_v1/redteam/h8_redteam_wargame.py --output /out/h8_wargame_report.json"
```
