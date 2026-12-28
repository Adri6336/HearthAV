# Kernel, eBPF, IPC, and I/O Compute Multipliers (Stages 1, 3, 5, and 6)

> **Scope & Provenance**: All static citations come directly from live code under `HearthAV/` (strictly read-only; zero edits made inside `HearthAV/`). All empirical numbers come verbatim from [`../reports/exp2_results.json`](../reports/exp2_results.json), produced by [`../experiments/exp2_kernel_ipc_io_multipliers.py`](../experiments/exp2_kernel_ipc_io_multipliers.py) on Linux `7.2.15-76070215-generic` x86_64 (Intel Core i5-11600K, 6C/12T, L1d 48 KiB/core, L2 512 KiB/core, L3 12 MiB, `sha_ni` present), Python `3.10.12`, and GCC `11.4.0`. Rust crates were audited statically (no `rustc` installed in this environment). All fixtures are 100% benign synthetic files or read-only system metadata (`/var/lib/dpkg/info/*.md5sums`, `/proc/self/*`).

---

## 1. Executive Summary & Hypothesis Verdicts

| Hypothesis | Falsifiable Acceptance Gate | Primary Measured Result (`exp2_results.json`) | Verdict |
|---|---|---|---|
| **H3** (`H0`: speedup `< 5x`, eviction `< 90%`, or divergence `> 0.00%`) | `>= 5x` latency speedup, `>= 90%` `mincore` page-cache eviction, `0.00%` classification divergence | Provenance `mmap` + `XorFilter8` cold-open: **`4,346.2x`** (`0.099 ms` vs `429.64 ms`), end-to-end load+10k queries: **`9.69x`**, `mincore` eviction: **`100.0%`** (`4096 -> 0` pages), divergence: **`0.00%`** (`0` FN, `0` FP after bsearch). *However*, warm-cache read-once `mmap` fan-out was **`0.97x`** in Python and **`1.63x`** in fused C11 (below `5x` when pages are already resident in RAM). | **REVISED** |
| **H4** (`H0`: sync reduction `< 10x`, wakeup energy reduction `< 15x`, or broken hash-chain/durability) | `>= 10x` SSD sync reduction, `>= 15x` idle wakeup energy reduction, intact hash-chain tamper detection + synchronous `R3+` durability | Mixed 95%/5% `R3+` workload (`25 ms` group-commit): **`17.86x`** sync reduction (`250 -> 14` commits; **`250.0x`** for pure routine bursts), chain valid (`true`), 1-byte tamper detected (`true`). Analytical PC10->C0 wakeup reduction (`5.5 Hz` coalesced -> `0.01667 Hz` 60s watchdog): **`330.0x`** (`59.4 -> 0.18 J/hr` at `3.0 mJ/wake`). | **ACCEPTED** |
| **H5** (`H0`: speedup `< 4x` or `< 100%` dirty-region recall) | `>= 4x` per-process memory/procfs inspection speedup vs text `smaps`/full-`/proc`, exact dirty-region recall parity | `PAGEMAP_SCAN` ioctl vs `/proc/self/smaps` on 16 MiB (4,096-page) sparse-dirty VMA: **`18.4x`** (`22.91 µs` vs `421.66 µs`), **`1.0`** recall (`32/32` exact, `0` extra). All 21 exec VMAs: **`14.68x`** (`46.42 µs` vs `681.66 µs`). Delta `/proc` vs full sweep (2 visible sandbox PIDs): **`28.79x`** (`81.53 µs` vs `2,347.2 µs`). *Key caveat*: pure-Python linear `pagemap` was **`0.66x`** vs `smaps` (`638.48 µs`), proving `PAGEMAP_SCAN` is the true multiplier. | **ACCEPTED** |

> **Bonus Empirical Finding (Negative Result Guardrail)**: On this Rocket Lake host with `sha_ni`, OpenSSL-backed `hashlib.sha256` runs at **`1.465 GB/s`** (`10.668 ms` / 16 MiB, `3.405 µs` / 4 KiB) — **`2.11x` faster than `blake2b-256`** (`0.695 GB/s`, `22.492 ms`) and **`2.17x` faster than `sha512`** (`0.675 GB/s`). Do **not** blindly swap `SHA-256` for `BLAKE2b` in `guard.py` on `sha_ni`-capable x86_64 hosts.

---

## 2. Live Code Audit Across Stages 1, 3, 5, and 6

### 2.1 Stage 1 — eBPF Fast Path & `hearthd` Reactor

| Finding | Live File & Line Reference | Current Cost / Bottleneck | Zero-Loss Multiplier |
|---|---|---|---|
| **Zero `TASK_STORAGE` maps** | `HearthAV/core/bpf/include/hearth_maps.h:41-42,85,91`; `include/wall.h:37` | `proc_lineage_map` (`LRU_HASH`, 65,536), `inputs` (`LRU_HASH`, 8,192), `task_cred_epoch` (`LRU_HASH`, 8,192), `telemetry_rate` (`LRU_HASH`, 16,384), and `hw_taints` (`LRU_HASH`, 8,192) all hash `struct process_key` on hot paths and risk LRU eviction under fork storms. (`SK_STORAGE` is already used for `sk_verdict_storage`, `dns_origins`, and `hw_identity`.) | Migrate task-scoped state to `BPF_MAP_TYPE_TASK_STORAGE` (O(1) pointer dereference on `task_struct`, zero hash computation, zero LRU eviction, automatic free on task exit — eliminates explicit `bpf_map_delete_elem` in `sensor.bpf.c:263,674-675`). |
| **Zero `INODE_STORAGE` maps** | `HearthAV/core/bpf/include/hearth_maps.h:40`; `self.bpf.c:12,133-137` | `origins` (`LRU_HASH`, 16,384) and `protected_disk` (`HASH`, 512) hash `(ino, dev[, gen])` and trigger `inode_dev_id()` Btrfs superblock reads (`hearth_maps.h:56-74`) on every file-open/mutation check. | Migrate LSM-accessible inode hints to `BPF_MAP_TYPE_INODE_STORAGE` (Linux 5.10+); retain `origins` hash only as fallback for `tp_btf` hooks if needed. |
| **Duplicate LSM hook attachments** | `sensor.bpf.c:681,761,768,776,783,813,819`; `gate.bpf.c:921,938,946,954,1046,1079,1086,1093,1100,1111`; `self.bpf.c:147,154,159,166,171,176,181,211,217`; `wall_identity.bpf.c:20,32,204,210` | `file_open`, `path_unlink`, `path_rename`, `path_truncate`, `file_truncate`, `inode_setattr`, `mmap_file`, `file_mprotect`, `ptrace_access_check`, `socket_connect`, and `socket_sendmsg` attach **2–3 separate BPF programs** per kernel transition, repeating `monitored_cfg()`, `bpf_get_current_uid_gid()`, `bpf_get_current_task_btf()`, and dentry walks. | Consolidate into a single trampoline-dispatched dispatcher per hook (preserving `self.bpf.c` `ret != 0` short-circuit semantics and optional `hw_` isolation when HearthWall is disabled). |
| **`BPF_RB_NO_WAKEUP` disabled on AC** | `sensor.bpf.c:227-251`; `wall_packets.bpf.c:165-179`; `wall_xdp.bpf.c:238` | `rb_wake_state` (`16 KiB` / `25 ms`) is already implemented, **but** gated strictly on `if (bat && *bat && routine)` — on AC power, every routine telemetry event emits `BPF_RB_FORCE_WAKEUP`. `wall_xdp.bpf.c:238` calls `bpf_ringbuf_submit(ev, 0)` with no watermark coalescing and copies payload byte-by-byte (`lines 225-236`). | Enable watermark batching (`16 KiB` / `25 ms`) for routine non-tainted events across AC **and** battery (keeping `BPF_RB_FORCE_WAKEUP` strictly for `rb_priority`, denials, `TELEMETRY_SATURATION`, and tainted `MEMFD`/`AGENT`/`DOWNLOAD` actors). Replace byte-loop copy in `hw_xdp_emit` with word-aligned copy helpers. |
| **Cache-line splits & false sharing** | `include/hearth_abi.h:29-44`; `include/hearth_maps.h:89-92`; `include/wall.h:45-54,168-174` | `struct proc_lineage` = **72 B** (spills 8 B across 2 cache lines); `struct sk_policy_cache` = **72 B** (spills 8 B); `struct hw_identity` = **80 B** (spills 16 B); `struct hw_flow` = **88 B** (spills 24 B); `struct rate_bucket` = **24 B** in shared `LRU_HASH` `uid_telemetry_rate` using `__sync_fetch_and_add` (`sensor.bpf.c:126,133`), causing cross-core cache-line bouncing / false sharing. | Split hot/cold fields so hot lookup prefix fits inside a single **64 B** cache line (e.g., `hw_flow` hot TX/RX counters + `revision` + `next_send` in first 64 B, cold `uid`/`owner_start` metadata in second line). Move `uid_telemetry_rate` counters to `PERCPU_HASH` (or `alignas(64)` padded slots) with periodic aggregation. |
| **Unconditional 4 Hz daemon wake** | `HearthAV/core/bins/hearthd/src/analysis.rs:172`; `readiness.rs:10,39`; `service.rs:1627,1676,1781-1804` | `analysis.until_poll()` forces a **`250 ms` (4.0 Hz)** timeout even when completely idle. `readiness.rs:10` sets `FAST = 20 ms` (50 Hz) during repeated local wakes; `service.rs` caps watchdog/checkpoint at `10 s`. | Replace `analysis.rs` fixed 250 ms timer with event-driven signaling (`eventfd` / `inotify` on journal dir) + adaptive backoff; raise idle `poll()` timeout to `60 s` (matching `WatchdogSec=120s+` headroom) while keeping `0 ms` instant wakeup on BPF ringbuf and control fds. |

### 2.2 Stage 3 — Process/Memory Inspection & Pre-Write Shadowing

| Finding | Live File & Line Reference | Current Cost / Bottleneck | Zero-Loss Multiplier |
|---|---|---|---|
| **Linear Python `pagemap` preads** | `HearthAV/src/monitoring/mem_inspector.py:64,145-201` | Already avoids `smaps` in hot path, **but** `_scan_pagemap_cow_contiguous()` executes 8× `os.pread(512*8)` syscalls per 16 MiB VMA (`32 KiB` kernel→user) and runs `4,096` Python `struct.unpack_from("<Q", ...)` iterations. | Replace with Linux 6.7+ **`PAGEMAP_SCAN` ioctl** (`category_mask = PRESENT|FILE|SWAPPED`, `category_inverted = FILE|SWAPPED`): kernel filters in-place and returns only sparse `page_region` extents (**`18.4x`** faster than `smaps`, **`27.87x`** faster than Python linear `pagemap`, **`768 B`** output vs `32,768 B`). Retain linear `pagemap` fallback for kernels `< 6.7`. |
| **Full `/proc` sweeps & 4 Hz PID polling** | `HearthAV/src/monitoring/proc_inspect.py:412-507`; `behavior.py:689,936-984`; `monitor.py:360,604,1739-1742,1909` | `behavior.py:689` polls `/proc/sys/kernel/ns_last_pid` at **`4.0 Hz`** (`RAPID_INTERVAL = 0.25 s`). `monitor.py:1739` forces **`2.5 Hz`** (`0.4 s`) idle wakeup on AC when `watch_processes` + `deep_review` are on; `EarlyReview` wakes at `1.0 Hz` (`monitor.py:604`); `Queue.next()` at `0.5 Hz` (`monitor.py:360`); `publish_at` at `0.5 Hz` (`monitor.py:1909`). | Drive process launch/exec tracking from `hearthd` `rb_telemetry`/`rb_priority` (`tp_btf/sched_process_exec`) via `mesh_wake` fd instead of `ns_last_pid` polling. For on-request `proc_inspect.py`, gate full `maps`/`status`/`cmdline`/`environ` reads behind Tier-00 `(starttime, minflt, majflt, schedstat)` delta tracking (**`28.79x`** in microbench). |
| **Shadow journal `FICLONE` fallback** | `HearthAV/src/immune/hearth_immune_shadow.py:186-207,345-366`; `HearthAV/native/immune/hi_core.c:847-880,976-985` | Correctly prefers `FICLONE` (O(1) CoW reflink on Btrfs/XFS) and falls back to `copy_file_range()` then read/write. However, `HI_COPY_FSYNC` issues two `fsync()` calls per protected baseline file (`dst_fd` + `dst_dir_fd`), and `copy_file_range()` on warm ext4 was measured slower than userspace `read/write` (Section 3.2). | Batch `dst_dir_fd` `fsync()` once per `preserve_clean_directory()` sweep (`monitor.py:1231`) instead of per file, while keeping `fsync(dst_fd)` before updating `_clean_baselines` and preserving `O_NOFOLLOW` + SHA-256 integrity. |

### 2.3 Stages 5 & 6 — Audit Ledger, Integrity Verification & Offline Rescue

| Finding | Live File & Line Reference | Current Cost / Bottleneck | Zero-Loss Multiplier |
|---|---|---|---|
| **Per-record `SQLITE_SYNC_FULL` fsync** | `HearthAV/core/crates/hearth-ledger/src/lib.rs:145,198-236`; `service.rs:267-269,763-790` | Every `ledger.add()` opens an `IMMEDIATE` transaction, re-reads `activity_meta`, hashes `leaf`+`node`, writes 1 row, and commits with `PRAGMA synchronous=FULL` (1 NVMe sync per event). Under bursts, `LedgerLimiter` throttles writes to avoid blowing `WatchdogSec`. | Implement a **`25 ms` group-commit** ring buffer for routine/advisory events (1 transaction + 1 `fsync` per batch), while **immediately flushing synchronously** for critical `R3`/`R4` containment, policy-change, and tamper events (`mesh.r3_*`, `mesh.r4_*`, `protect.self_tamper`, `fw.revision`). Preserves exact SHA-256 hash chain and crash durability (`Pillai et al., OSDI 2014`). |
| **Raw `dpkg` text/regex loading** | `HearthAV/src/offline_rescue/rescue_provenance.py:446-464,510-519` | `DpkgProvenanceOracle.load()` sequentially opens, decodes UTF-8, and regex-parses every `/var/lib/dpkg/info/*.md5sums` file (2,952 files on this host) into a Python `dict` (~77 MiB RSS, ~430 ms cold load). | Compile once (invalidated on `/var/lib/dpkg/status` `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` or `fs-verity`/LSM dirty-bit) into an `mmap`-backed **`8-bit Xor-Filter`** + sorted 24 B `(blake2b64, md5_16)` binary table (**`4,346.2x`** cold open, **`1,287x`** lower RSS, **`0.00%`** divergence). |
| **Multi-pass reads & `lseek` handoff** | `HearthAV/src/offline_rescue/rescue_pipeline.py:816-855`; `guard.py:256-274,302-319` | `TieredSinglePassWalker.walk()` already calls `POSIX_FADV_SEQUENTIAL` and `POSIX_FADV_DONTNEED`, **but** reads the whole file in Python `65536`-byte chunks to hash, then calls `os.lseek(fd, 0, SEEK_SET)` so `consumer(wf, fd)` must re-read the file. `guard.py` reads every file in `SOURCES` serially via `O_PATH` -> `/proc/self/fd/{fd}`. | Pass a single read-only `mmap`/shared `memfd` buffer to hash + entropy + pattern/YARA consumers before `POSIX_FADV_DONTNEED` eviction. Key repeat-scan caches by **`(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)`** (never `mtime` alone!) + `fs-verity`/LSM write dirty-bit invalidation. |
| **Offline RawFS & DVFS EDP hooks** | `HearthAV/src/offline_rescue/rescue_pipeline.py:791`; `rescue_power_therm.py:50,542-570` | `TieredSinglePassWalker` sorts bulk files by `(st_dev, st_ino)` (a good ext4 heuristic, not physical LBA on fragmented disks or Btrfs/XFS). `TriDomainGovernor` controls `workers`/`io_mb_s`/`sleep_ms` but does not pin background Stage-7 threads to E-cores/low-EPP P-states. | Use `FS_IOC_FIEMAP` physical-extent LBA sorting for HDDs/fragmented volumes (no-op fast path on NVMe where queue depth beats seek sort). On hybrid Intel/AMD endpoints, bind background rescue/sweep workers to E-cores (`cpuset`/affinity) + `energy_performance_preference=balance_power` to minimize Energy-Delay Product (EDP). |

---

## 3. Empirical Results (`exp2_results.json`)

### 3.1 Experiment A — `smaps` vs Linear `pagemap` vs `PAGEMAP_SCAN` vs Delta `/proc` (**H5**)

Controlled 16 MiB (`4,096`-page) anonymous `mmap` matching `mem_inspector.py:64` (`_COW_MAX_PAGES_PER_VMA = 4096`) with **32 scattered touched pages** (ground truth):

| Interface | Syscalls | Bytes Kernel -> User | Median Latency (µs) | p95 Latency (µs) | Speedup vs `smaps` | Dirty-Page Recall | Exact Match |
|---|---:|---:|---:|---:|---:|---:|---|
| `/proc/self/smaps` text parse | 1 open+read | `94,030 B` | `421.66` | `475.85` | `1.00x` | N/A (`128 kB` aggregate) | Aggregate only |
| Linear `/proc/self/pagemap` (Python `struct.unpack_from`, 512-pg chunks) | `8` `pread`s | `32,768 B` | `638.48` | `693.13` | **`0.66x`** *(slower!)* | `1.0000` (`32/32`) | `true` |
| **`PAGEMAP_SCAN` ioctl** (`Linux 7.2.15`, `PRESENT=1 & !FILE & !SWAPPED`) | **`1` `ioctl`** | **`768 B`** (`32` extents) | **`22.91`** | **`24.97`** | **`18.40x`** (`27.87x` vs linear) | **`1.0000` (`32/32`)** | **`true` (`0` extra)** |

Across **all 21 executable VMAs** of the Python process:
- `/proc/self/smaps`: **`681.66 µs`**
- Linear `pagemap`: **`374.71 µs`** (`1.82x` vs `smaps`)
- **`PAGEMAP_SCAN` ioctl**: **`46.42 µs`** (**`14.68x`** vs `smaps`, **`8.07x`** vs linear `pagemap`)

Delta `/proc` sweep vs full sweep (`stat` + `status` + `cmdline` + `maps` + `smaps`):
- Full sweep: **`2,347.2 µs`**
- Tier-00 delta (`stat` + `schedstat` equality gate): **`81.53 µs`** (**`28.79x`** speedup)
- *Honest sandbox caveat*: PID namespace exposed only **`2` accessible PIDs** (`accessible_pids_sampled: 2`). On a typical 250-PID desktop session, absolute latencies scale linearly while the per-PID syscall ratio remains strongly favorable.

### 3.2 Experiment B — Read-Once Zero-Copy Fan-Out, `mincore` Eviction & `FICLONE` (**H3** part 1)

16 MiB (`4,096`-page) benign synthetic file on ext4 `/tmp`:
- Ground-truth outputs: `sha256_prefix = 4616a84af15ca626`, `entropy = 7.950912 bits/byte`, `pattern_hits = 12,288` — **`parity_exact = true`** across all 3 paths (`3x read`, `mmap` once, `memfd` once).
- **Page-cache eviction (`mincore` proof)**:
  - Before `POSIX_FADV_DONTNEED`: **`4,096.0 / 4,096` pages resident** (`100.0%`)
  - After `POSIX_FADV_DONTNEED`: **`0.0 / 4,096` pages resident** (**`100.0%` evicted**!)
- **Warm-cache throughput** (page cache already populated in RAM):
  - Python 3× `open()+read(65536)`: **`1,352.31 ms`**
  - Python 1× `mmap` fan-out: **`1,390.38 ms`** (**`0.97x`** — CPU-bound by Python `bytes.count` loop, not I/O!)
  - Python 1× `memfd` copy + fan-out: **`1,431.08 ms`** (note: `copy_file_range` across ext4 -> tmpfs `memfd` returns `EXDEV` (`errno 18`), requiring `read/write` fallback)
  - Fused C11 (`gcc -O3 -march=native`): 3× `open()+read()` **`30.52 ms`** vs 1× `mmap` L1d-blocked (`32 KiB`) fused loop **`18.689 ms`** (**`1.63x`**, `parity = true`).
- **`FICLONE` & `copy_file_range` probe on `/tmp` (ext4)**:
  - `FICLONE` returned `errno 95 (ENOTSUP)` (expected on ext4; requires Btrfs/XFS reflink).
  - Same-FS `copy_file_range` (16 MiB warm): **`10.32 ms`** vs userspace `read/write`: **`3.53 ms`** (2.92× slower than cached `read/write` on ext4; `hi_core.c` should not assume `copy_file_range` beats `read/write` on non-reflink warm ext4 files!).

### 3.3 Experiment C — `mmap` Binary Provenance Oracle + `XorFilter8` (**H3** part 2)

Built from **real read-only `/var/lib/dpkg/info/*.md5sums`** (**`2,952` files**, **`337,683` unique entries**):

| Metric | Raw `dpkg` Text + Regex `dict` (current `rescue_provenance.py`) | `mmap` Binary Index + `XorFilter8` (proposed) | Multiplier / Delta |
|---|---:|---:|---:|
| Cold load / open time | `429.64 ms` | **`0.099 ms`** | **`4,346.2x` faster** |
| Python RSS delta | `77.23 MiB` | **`0.06 MiB`** | **`1,287x` lower RSS** |
| Index artifact on disk | N/A (re-parsed every run) | `8.13 MiB` (one-time build: `2,282.41 ms`) | Reused across scans |
| `XorFilter8` size / overhead | N/A | **`405.66 KiB`** (`9.84 bits/key`) | Rejects `99.56%` misses O(1) |
| 10,000-query batch (5k pos + 5k neg) | ~`2 ms` (after `429.64 ms` parse) | `44.44 ms` (`4.44 µs/lookup` in pure Python) | Even faster in C/Rust |
| **End-to-end (cold open + 10k queries)** | `~431.64 ms` | **`44.54 ms`** | **`9.69x` faster** |
| `XorFilter8` pre-bsearch neg FP rate | N/A | `0.44%` (theoretical ~`0.39%`) | Exact bsearch filters 100% |
| **Final FN / FP / Divergence** | `0 / 0 / 0.00%` | **`0 / 0 / 0.00%`** | **Exact zero-loss parity** |

### 3.4 Experiment D — 25 ms Group-Commit Hash-Chained WAL & `guard.py` Hashing (**H4** part 1)

SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=256;`), matching `hearth-ledger/src/lib.rs:145`, `250` events (`95%` routine / `5%` critical `R3+` immediate sync):

| Mode | Total Time (ms) | Throughput (ops/s) | Commit/Sync Ops | Sync Reduction | Commit p50 / p99 (ms) | Chain Valid / Tamper Detected |
|---|---:|---:|---:|---:|---:|---|
| Per-record `fsync` (current) | `1,081.96` | `231.1` | `250` | `1.00x` | `3.602 / 7.291` | `true` / N/A |
| **`25 ms` group-commit (mixed 95/5 `R3+`)** | **`93.91`** | **`2,662.2`** | **`14`** | **`17.86x`** | `6.604` / batch | **`true` / `true`** |
| Pure routine burst (250 routine, 0 `R3+`) | `7.40` | `33,783.8` | **`1`** | **`250.0x`** | `7.40` / batch | **`true`** |

**Hashing Throughput (`openssl`/Python `hashlib`, `sha_ni = true`)**:
- `sha256`: **`1.465 GB/s`** (`10.668 ms` / 16 MiB, **`3.405 µs` / 4 KiB**)
- `blake2b` (32 B): **`0.695 GB/s`** (`22.492 ms` / 16 MiB, **`6.014 µs` / 4 KiB**)
- `sha512`: **`0.675 GB/s`** (`23.140 ms` / 16 MiB, **`6.682 µs` / 4 KiB**)

### 3.5 Experiment E — Analytical C-State `PC10 -> C0` Wakeup Energy Model (**H4** part 2)

> **Methodology note**: Analytical Le Sueur & Heiser (2011) package-wakeup energy model (`E_hr = f_wake * 3600 * E_wake`). Although `/sys/class/powercap/intel-rapl` is present on the host, this script models package wakeups parametrically (`1.5 / 3.0 / 5.0 mJ/wake`) to cover ultrabook, laptop, and desktop envelopes independently of host-specific background noise.

**Verified live idle polling timers**:
- `hearthd/src/analysis.rs:172` — `0.25 s` (`4.0 Hz`)
- `src/monitoring/behavior.py:689` — `0.25 s` (`4.0 Hz`)
- `src/monitoring/monitor.py:1739` — `0.40 s` (`2.5 Hz`, AC active watch)
- `src/monitoring/monitor.py:604` — `1.00 s` (`1.0 Hz`, `EarlyReview` timeout)
- `src/monitoring/monitor.py:360` — `2.00 s` (`0.5 Hz`, `Queue.next` timeout)
- `src/monitoring/monitor.py:1909` — `2.00 s` (`0.5 Hz`, AC `publish_at`)
- `hearthd/src/service.rs:1627` — `10.0 s` (`0.1 Hz`, watchdog/checkpoint)
- Aggregate: **`12.6 Hz` uncoalesced**, **`5.5 Hz` kernel-coalesced** (distinct ticks per 10 s), **`4.133 Hz` current economy mode** (because `analysis.rs:172` keeps waking `hearthd` at 4 Hz!).
- Target: **`0.01667 Hz`** (60 s watchdog heartbeat) or **`0.0 Hz`** pure event-driven idle.

| Energy Profile (`E_wake`) | Uncoalesced (`12.6 Hz`) | Coalesced (`5.5 Hz`) | Current Economy (`4.133 Hz`) | Proposed 60s Watchdog (`0.01667 Hz`) | Pure `0 Hz` | Reduction (Coalesced -> 60s) |
|---|---:|---:|---:|---:|---:|---:|
| Ultrabook (`1.5 mJ`) | `68.04 J/hr` | `29.70 J/hr` | `22.32 J/hr` | **`0.09 J/hr`** | `0.0 J/hr` | **`330.0x`** |
| Laptop (`3.0 mJ`) | `136.08 J/hr` | `59.40 J/hr` | `44.64 J/hr` | **`0.18 J/hr`** | `0.0 J/hr` | **`330.0x`** |
| Desktop (`5.0 mJ`) | `226.80 J/hr` | `99.00 J/hr` | `74.40 J/hr` | **`0.30 J/hr`** | `0.0 J/hr` | **`330.0x`** |

### 3.6 Experiment F — `64 B` Cache-Line Isolation (`rate_bucket` False Sharing)

Compiled C11 (`gcc -O3 -pthread`), `4` threads × `5,000,000` atomic `__sync_fetch_and_add` increments each:
- Single shared `24 B` `rate_bucket` (models `uid_telemetry_rate` contention): **`207.38 ms`**
- Adjacent packed `24 B` `rate_bucket[4]` (false sharing across 64 B lines): **`153.73 ms`**
- **`64 B` aligned/padded `rate_bucket[4]`**: **`26.12 ms`** (**`7.94x`** faster than shared single bucket, **`5.89x`** faster than packed false sharing).

---

## 4. Prioritized Implementation Roadmap & Pitfalls

1. **Immediate High-ROI Wins (Zero ABI Break)**
   - Enable `BPF_RB_NO_WAKEUP` (`16 KiB` / `25 ms`) for routine non-tainted events on AC power in `sensor.bpf.c:240` and `wall_packets.bpf.c:169` (keep `rb_priority` forced wakeup).
   - Remove the unconditional `250 ms` `analysis.rs:172` poll in `hearthd` and `0.25 s` `RAPID_INTERVAL` polling in `behavior.py:689` when `hearthd` push-wake is active; lift `monitor.py:1739` AC idle cap to `30–60 s`.
   - Add `25 ms` group-commit batching to `hearth-ledger` (`lib.rs:198`) with immediate sync flush bypass for `R3+`, policy changes, and tamper events (**`17.86x–250x`** fewer SSD syncs).
   - Adopt `PAGEMAP_SCAN` ioctl in `mem_inspector.py` with automatic fallback to `_scan_pagemap_cow_contiguous()` on kernels `< 6.7` (**`18.4x`** faster CoW-scar scan, `1.0000` recall).
2. **Medium-Term Structural Multipliers**
   - Migrate `proc_lineage_map`, `inputs`, `task_cred_epoch`, `telemetry_rate`, `hw_taints` to `BPF_MAP_TYPE_TASK_STORAGE`, and `origins`/`protected_disk` to `BPF_MAP_TYPE_INODE_STORAGE`; split hot/cold `hw_flow` / `proc_lineage` structs on `64 B` boundaries and move `uid_telemetry_rate` to `PERCPU_HASH`.
   - Pre-compile `DpkgProvenanceOracle` into a `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)`-keyed `mmap` binary table + `XorFilter8` (`4,346x` cold open, `1,287x` less RSS, `0.00%` divergence).
   - Consolidate duplicate `file_open` / `path_*` / `socket_*` LSM hook attachments into one trampoline dispatcher per hook.
3. **Documented Pitfalls to Avoid**
   - **Pure-Python linear `pagemap` ≠ fast**: `struct.unpack_from` over 4,096 entries (`638.48 µs`) was slower than `/proc/self/smaps` (`421.66 µs`). Use `PAGEMAP_SCAN` or C-level parsing.
   - **Warm-cache `mmap` alone doesn't give `5x`**: With resident pages, CPU work dominates (`0.97x` Python, `1.63x` fused C11). Real `3x–10x` I/O multipliers require cold NVMe/HDD avoidance + single-pass fused C/Rust kernels + `POSIX_FADV_DONTNEED`.
   - **Don't replace `SHA-256` with `BLAKE2b` on `sha_ni` CPUs**: `SHA-256` beat `BLAKE2b` by **`2.11x`** on i5-11600K.
   - **`copy_file_range` across ext4 -> `memfd` returns `EXDEV`**, and same-FS warm ext4 `copy_file_range` (`10.32 ms`) was slower than `read/write` (`3.53 ms`). Always test backend assumptions per filesystem.
   - **Never cache provenance on `mtime` alone**: Include `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` plus `fs-verity` / LSM dirty-bit invalidation to eliminate TOCTOU/timestomp bypasses.
