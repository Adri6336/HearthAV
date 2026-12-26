# HearthMem v1: Zero-Stop, Battery-Optimized, Dual-Plane Live Process Memory Inspection for Linux Endpoint Defense

**Program:** HearthAV Security Research — Session 5 (`HearthMem v1`)  
**Date:** December 25, 2026  
**Git Branch:** `research/memory-inspector-v1` (base `main` untouched at `ae2a431`; Law 5c sign-off commit `df7b02b`)  
**Graduated Production Modules:** [`HearthAV/src/monitoring/mem_inspector_rules.py`](../../HearthAV/src/monitoring/mem_inspector_rules.py) (`715` LOC), [`HearthAV/src/monitoring/mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py) (`1,285` LOC), wired into [`HearthAV/src/monitoring/behavior.py`](../../HearthAV/src/monitoring/behavior.py) and [`HearthAV/src/scanning/hearthprobe_binary_cpu.py`](../../HearthAV/src/scanning/hearthprobe_binary_cpu.py) (pure Python 3.10+ stdlib + `libc` `ctypes`, zero third-party dependencies)  
**Independent Read-Only QA Audit Verdict:** **UNCONDITIONAL `ACCEPT`** (Law 5c Final Sign-Off — **`44 / 44` cumulative adversarial probes PASSED (`100.0%`)** across four independent read-only rounds, `0` SHA-256 overlap across `339` prior digests, all `19` root causes `RC-1`–`RC-19` resolved, `0.0%` benign-twin FPR, `0` privacy canary leaks, `0` `SIGSTOP`, `0` swap-ins)

---

## Abstract

Modern Linux malware and autonomous AI-operated Advanced Persistent Threats (AI APTs) increasingly evade static filesystem scanners by executing directly from RAM (`memfd_create`), unlinking binaries post-launch (`(deleted)`), patching file-backed `.text` segments in place via Copy-on-Write (`do_wp_page()`), staging W^X-compliant two-step shellcode (`mmap(RW) → write → mprotect(RX)`), reflectively mapping headerless ELF images (`SHELF`), hijacking live `.got.plt` entries, obfuscating sleeping payloads (`r-xp ↔ rw-p/r--p/---p` or `mremap`), or running multi-stage fileless agent implants inside interpreter arenas. While HearthAV's on-disk `HearthProbe` ELF engine is comprehensive, direct inspection of production `behavior.py` revealed a severe blind spot: running executables and live process memory were never scanned, leaving unmodified HearthAV at only **`27.27%` In-Memory Threat Recall (`IMTR`)** and **`0.00%` Code Integrity Fidelity (`CIFA`)** on real compiled Linux 6.8 processes.

Closing this gap on consumer Linux laptops presents a sharp systems-engineering trilemma: *(i)* **battery & DRAM energy physics** — periodic brute-force full-VMA scanning (`M1`) burns **`2,546.7 J/hr`** (`20.07%` CPU duty, `116.5 GiB/hr` DRAM traffic, `5.21M` syscalls/hr, `30.52 ms` p99) and risks catastrophic NVMe swap-in wakeups (`~50 mJ` per swap fault); *(ii)* **Linux `kernel.yama.ptrace_scope = 1` confinement**, which blocks unprivileged cross-process `process_vm_readv` on non-child siblings; and *(iii)* **false-positive resilience and non-disruptiveness** against legitimate `tmpfs` binaries, `libffi`/`ctypes` RWX closures, W^X JITs undergoing `munmap`+`malloc` churn, and sensitive secrets residing in user heaps.

We present a falsification-driven experimental investigation (`H1`–`H9c`) comparing **11 architectures** (`M0`, `M1`, `M2`, `M3`, `M4a`, `M4b`, `M3b`, `M3c`, and production iterations `H8`–`H9c`) on real compiled C/ELF and Python live processes inside an air-gapped Linux `6.8.0-163-generic` hardware KVM guest (`yama/ptrace_scope = 1`). Our study contributes four empirical Linux kernel findings—including the **`/proc/<pid>/pagemap` bit-61 (`file=0`, `present=1`, `swapped=0`) CoW-scar invariant** (immune to the `tmpfs` `Private_Dirty > 0` trap and readable unprivileged on detached siblings), empirical proof that **active `/proc/<pid>/clear_refs` (`4`) soft-dirty resets are strictly dominated by passive PTE tracking** (`+31.4%` syscalls, `+21.3%` extra target minor page faults, higher energy), **zero-`smaps` binary PTE introspection** paired with a **Tier-00 nanosecond `/proc/<pid>/schedstat` single-thread pre-gate**, and **permission-aware 4-topology Linux `vma_merge()` / `mremap` sleep correlation** with allocator VA-reuse discrimination.

Our final graduated system—**`HearthMem v1` (`H9c★`, `df7b02b`)**—lifts HearthAV's 8-metric KVM composite defense score from **`62.18%` (`M0`) to `99.72%`** (`100.0%` `IMTR`, `0.00%` `BTFR`, `100.0%` `EVSR`, `100.0%` `CIFA`, `100.0%` `NDPS`, `100.0%` `FRLA` at `9.92 ms` p99), while **cutting estimated hourly laptop energy to `14.63 J/hr` (`0.113%` CPU duty, `100.0%` quiescent skip)—`174.1×` lower energy than brute-force scanning (`M1`) and `2.12×` LOWER energy than HearthAV's existing metadata-only `behavior.py` (`M0`, `30.95 J/hr`)**—and earned **unconditional `ACCEPT`** after four independent read-only adversarial audits (`44 / 44` probes, `19` structural root causes remediated).

> **Honest Scope & Privilege Boundary Statement:** All metrics reported here are measured on deterministic, reproducible, benign-synthetic compiled C/ELF and Python live processes inside an air-gapped Linux `6.8.0-163-generic` KVM guest (`yama/ptrace_scope = 1`) and 44 independent read-only adversarial probes. Under default unprivileged desktop execution (`yama/ptrace_scope = 1`, Plane A), `HearthMem v1` achieves universal coverage of running `/proc/<pid>/exe` ELF scanning (including deleted & `memfd:` detached siblings), rogue `.so` provenance, permanent `pagemap` bit-61 CoW `.text` tampering detection, and sleep-obfuscation permission-flip detection—while cross-sibling byte-level content reads (`process_vm_readv`, Plane B) strictly require descendant ancestry, `ptrace_scope = 0`, or HearthAV's privileged read-only `hearthd` helper (`CAP_SYS_PTRACE` with seccomp denying `process_vm_writev` and `PTRACE_ATTACH`). These results do **not** claim universal immunity against arbitrary unseen wild Linux malware or kernel-mode rootkits (which belong to HearthAV's `HearthBoot` offline cross-view defense).

---

## 1. Motivation & Production Blind Spots in HearthAV

Auditing HearthAV's live production monitoring pipeline (`HearthAV/src/monitoring/behavior.py`, `monitor.py`, and `HearthAV/src/scanning/hearthprobe*.py`) revealed five structural gaps separating HearthAV's strong on-disk ELF analysis from live runtime memory defense:

1. **Running Executables Are Never Scanned (`behavior.py:487–527`):** `HearthProbe-Py v5` and Rust `hearth-probe` perform deep Stage 0–4B ELF/syscall/XOR/entropy inspection on disk, yet `behavior.py` only hashes `/proc/<pid>/exe` for alert context and explicitly returns `""` on `exe.endswith(" (deleted)")` or `exe.startswith("/memfd:")`. Any binary already executing—or launched via `memfd_create()` + `fexecve()` or unlinked right after `execve()`—was never inspected by `HearthProbe`.
2. **Metadata-Only `/proc/<pid>/maps` Parsing (`behavior.py:322–359`):** `ExecutableAreas` examines only coarse text attributes (`rwxp`, anonymous flag, `/tmp/` path). It cannot inspect bytes inside anonymous executable mappings, unpacked crypter payloads, reflective ELF images, or interpreter RAM.
3. **Blindness to W^X-Compliant Code Injection & Copy-on-Write `.text` Patching:** Attackers avoiding simultaneous `rwxp` via two-step `mmap(RW) → write → mprotect(RX)` or in-place `.text` patching (`mprotect(RWX) → patch → mprotect(RX)`, `PTRACE_POKETEXT`, or `process_vm_writev`) leave normal `r-xp` VMA flags invisible to `ExecutableAreas`.
4. **Blindness to Sleep Obfuscation, GOT/PLT Hijacking, & Fileless AI-APT Agents:** Linux ports of Gargoyle/Ekko sleep obfuscation toggle anonymous executable regions to `rw-p`, `r--p`, or `---p` (`PROT_NONE`)—or relocate them with `mremap()`—between beacons; GOT/PLT hooks overwrite `rw-p` function pointers without creating `rwxp` mappings; and fileless LLM-operated agent scripts execute inside `python3` / `node` / `bash` RAM without touching disk.
5. **The Unprivileged Desktop & Laptop Battery Tension:** Default Ubuntu, Debian, Fedora, and Pop!_OS kernels enforce `kernel.yama.ptrace_scope = 1`, denying unprivileged `process_vm_readv` on non-child siblings (`EPERM`). Meanwhile, naïve periodic memory scanning destroys laptop battery life via continuous DRAM fetches and potential SSD swap-in wakeups.

---

## 2. External Peer-Reviewed Literature & Theoretical Foundations

`HearthMem v1` synthesizes **18 verified peer-reviewed and landmark security works** spanning Linux malware behavior, dynamic unpacking, hardware Page Table Entry (PTE) memory forensics, temporal consistency, sleep obfuscation, eBPF/hardware telemetry, and silicon energy physics:

- **Linux Malware, Fileless Execution & Reflective Shared Objects:** Cozzi et al. (*IEEE S&P 2018*, DOI `10.1109/SP.2018.00054`) analyzed 10,548 Linux ELF malware samples and documented ubiquitous custom packing, self-deletion, `LD_PRELOAD`/GOT hooking, and raw syscall stubs. Hsu et al. (*Electronics* 2024, 13(17):3569) analyzed `memfd_create()` fileless execution via kernel Check-on-Execution, while Jary (*Virus Bulletin VB2024*) systematized Linux `.so` injection and headerless reflective ELF (`SHELF`) detection via VMA-to-ELF cross-referencing.
- **In-Memory Unpacking & Coarse `W → X` Execution Monitoring:** Royal et al. (*PolyUnpack*, ACSAC 2006), Kang et al. (*Renovo*, ACM WORM 2007), Martignoni et al. (*OmniUnpack*, ACSAC 2007), Cheng et al. (*BinUnpack*, ACM CCS 2018), and Li et al. (*PackGenome*, ACM CCS 2023) established the principle of comparing live executed code against disk models and tracking page-level `W → X` transitions instead of costly instruction emulation or fragile global entropy thresholds.
- **Page-Table Forensics, Anti-Forensics, & Temporal Non-Atomicity:** Case & Richard (*Digital Investigation* 2017) framed volatile introspection and anti-evasion challenges. Block & Dewald (*DFRWS USA 2017*; *DFRWS USA 2019 Best Paper*, DOI `10.1016/j.diin.2019.04.008`) proved that inspecting hardware **Page Table Entries (PTEs)** exposes hidden/injected executable code masked from high-level VMA/VAD views while warning of user-heap privacy hazards. Palutke et al. (*DFRWS USA 2020*) demonstrated anti-forensic memory hiding via shared-memory/remapping transitions. Pagani & Balzarotti (*USENIX Security 2019*; *ACM TOPS 2019*) formalized temporal non-atomicity ("memory smearing") during zero-stop live inspection, proving the necessity of pre/post identity pinning and crash-safe parsing. Song et al. (*DeepMem*, ACM CCS 2018) motivated structural pointer-graph validation (applied here to live `.got.plt` target provenance).
- **Sleep Obfuscation, eBPF/Hardware Confinement, & Autonomous AI APTs:** Lospinoso (*Gargoyle*, 2017) and `@C5pider` (*Ekko*, 2022) demonstrated `RX ↔ RW` timer-based sleep obfuscation. Ge et al. (*GRIFFIN*, ASPLOS 2017), Schrammel et al. (*Jenny*, USENIX Security 2022), and He et al. (*USENIX Security 2023*) established hardware/eBPF event-driven introspection alongside strict read-only helper isolation. Recent analyses of autonomous Linux AI-APT implants (*VoidLink* 2025/2026) and agentic memory security (*A-MemGuard* 2025/2026) confirm that zero-hash polymorphic implants require MMU structural invariants plus ISA/cryptanalytic and capability-graph semantics.
- **Hardware Energy Physics & Event-Driven Skipping:** Horowitz (*IEEE ISSCC 2014*, pp. 10–14) quantified the silicon energy hierarchy: a 64-bit off-chip DRAM read costs **`640 pJ`** (`80 pJ/byte`, **`327.68 nJ`** per `4 KiB` page)—**`128×`** more than an `8 KiB` L1d SRAM access (`5 pJ`)—while a single NVMe/SSD swap-in page fault wakes storage hardware costing **`~50 mJ`** (**`>150,000×`** a RAM page read). Combined with Neil et al.'s (*Delta Networks*, ICML 2017) event-driven skipping principle, this dictates that battery-optimized memory inspection must achieve near-100% quiescent skipping in L1d SRAM metadata and mathematically guarantee zero swap-ins.

---

## 3. Four Empirical Linux 6.8 Kernel Discoveries

Before designing the detector, direct probing inside our air-gapped Ubuntu 24.04 (`Linux 6.8.0-163-generic`, `uid=1000`, `yama/ptrace_scope=1`) KVM guest uncovered four concrete kernel invariants that directly shaped `HearthMem v1`:

### Discovery 1 — The `/proc/<pid>/pagemap` Bit-61 (`file=0`) CoW-Scar Invariant (Defeating the `tmpfs` `Private_Dirty` Trap)
Naïve memory scanners assume `Private_Dirty > 0` on a file-backed `r-xp` VMA implies `.text` patching. KVM probing **immediately falsified that assumption**: a 100% unmodified clean ELF executed from `tmpfs` or `memfd` reports `Private_Dirty: 12 kB` (because `tmpfs` pages reside dirty in shmem page cache), yet reports **`Anonymous: 0 kB`** in `smaps` and `/proc/<pid>/pagemap` bit 61 **`file == 1`**.

Conversely, the instant an attacker modifies even a single byte of a file-backed `r-xp` mapping (`mprotect(RWX) → patch → mprotect(RX)`, `PTRACE_POKETEXT`, or `process_vm_writev`)—**even if the attacker immediately restores the original byte and restores `r-xp` permissions!**—Linux `do_wp_page()` breaks Copy-on-Write and allocates a private anonymous page. Permanently thereafter, `/proc/<pid>/pagemap` on that exact `4 KiB` virtual page satisfies:

$$(\text{PTE}_{64} \mathbin{\&} \texttt{0xE000\_0000\_0000\_0000}) \equiv \texttt{0x8000\_0000\_0000\_0000}$$

meaning **`present = 1` (bit 63), `swapped = 0` (bit 62), and `file-page/shared-anon = 0` (bit 61)**. Crucially, `/proc/<pid>/pagemap` is readable by an **unprivileged same-UID monitor even on detached non-child siblings (`ppid = 1`) under `yama/ptrace_scope = 1`**, and across every clean Ubuntu 24.04 system binary (`python3`, `bash`, `openssl`, `systemd`, `tmpfs` ELFs without `DT_TEXTREL`), the count of bit-61 CoW scars in file-backed `r-xp` VMAs is identically **`0`**.

### Discovery 2 — Unprivileged `/proc/<pid>/exe` Access Covers Deleted & `memfd_create` Detached Siblings
Under default `yama/ptrace_scope = 1` as unprivileged `uid = 1000`, `open("/proc/<pid>/exe", O_RDONLY | O_CLOEXEC)` succeeds on detached non-child sibling processes (`ppid = 1`) even when the executable was unlinked (`(deleted)`) or launched purely from RAM via `memfd_create()`. Pairing this kernel capability with a `(st_dev, st_ino, st_size, st_mtime_ns)` / SHA-256 LRU verdict cache enables 100% live coverage of all running executables at zero steady-state re-scan cost.

### Discovery 3 — Zero-`smaps` Binary PTE Introspection + Tier-00 Nanosecond `/proc/<pid>/schedstat` Pre-Gate
Parsing ASCII `/proc/<pid>/smaps` forces the kernel to walk every PTE of every VMA and format kilobytes of text per process (`25.2 ms` on a `1,500`-VMA fragmentation bomb, pushing `M3` to `30.44 ms` p99 and `0.624%` CPU). Replacing `smaps` completely with compact `/proc/<pid>/maps` + contiguous binary 8-byte `os.pread()` on `/proc/<pid>/pagemap` **exclusively over file-backed executable VMAs** (`O(exec_VMAs)` instead of `O(total_VMAs)`) cut `1,500`-VMA latency to `< 2 ms` and cut `M3b` p99 from `30.44 ms` to `3.89 ms`.

Layering a **Tier-00 Nanosecond Zero-Execution Pre-Gate** above `M3b`—checking `/proc/<pid>/stat` (`num_threads == 1` and unchanged `(starttime, minflt, majflt, vsize, rss)`) plus `/proc/<pid>/schedstat` (`sum_exec_runtime` in exact **nanoseconds**, immune to `10 ms` `USER_HZ` tick quantization!) with a `1-in-8` periodic sweep against external `ptrace`/`process_vm_writev` injection—slashed hourly energy to **`14.63 J/hr` (`0.113%` CPU duty)**, running **`2.12×` more battery-efficiently than HearthAV's existing metadata-only `behavior.py` (`30.95 J/hr`)** while delivering full live memory inspection!

### Discovery 4 — Real-World `HearthProbe` Bug & Linux `MAP_SHARED | MAP_ANONYMOUS` Pseudo-Inode
Live KVM testing against real Ubuntu 24.04 `/usr/bin/python3.12` (`8.01 MiB`) uncovered an actual production bug in `HearthAV/src/scanning/hearthprobe_binary_cpu.py`: Python's `.rodata` contains uppercase `"MEMFD_CREATE"`, which XORed against lowercase `"memfd_create"` produced repeating 7-byte key `{0x00, 0x20}` (ASCII case flip), falsely flagging official `/usr/bin/python3.12` as `T3 malicious` (`33.3%` FPR in `M3`). Rejecting trivial `{0x00, 0x20}` case-flip keys permanently eliminated this false positive. Similarly, `mmap(-1, N, MAP_SHARED | MAP_ANONYMOUS)`—the default in Python's `mmap.mmap(-1, N)`—appears in `/proc/<pid>/maps` as `/dev/zero (deleted)` with a **nonzero pseudo-inode** (`inode != 0`); explicitly classifying `/dev/zero (deleted)` as anonymous closed both shared-anonymous executable and interpreter-RAM blind spots.

---

## 4. Experimental Methodology, Live-Process KVM Corpus & 8-Metric Specification

All experiments followed HearthAV's Seven Scientific Laws (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`) inside an ephemeral, network-isolated (`-nic none`) Linux `6.8.0-163-generic` hardware KVM guest (`hearthav-kvm-testvm:v1`):

- **Real Compiled Live-Process Corpus (`corpus/live_process_fixtures.py`):** Compiles real C/ELF binaries (via guest `gcc`) and launches real benign-synthetic live processes spanning **11 live threat archetypes** (`T1` Running Malicious ELF, `T2` `memfd_create` Fileless ELF, `T3` Deleted Running ELF, `T4` CoW `.text` Inline Patch, `T5` W^X Two-Step `RW→RX` Shellcode, `T6` Headerless Reflective `SHELF` ELF, `T7` Unpacked-in-RAM Crypter, `T8a` Rogue `/tmp` `.so`, `T8b` Live GOT/PLT Anon Hijack, `T9` Gargoyle/Ekko Sleep-Obfuscation Flip, `T10` Stdin-Piped Fileless AI-APT Agent), **9 minimal-pair benign twins** (`B1a` Clean ext4 ELF, `B1b` Clean `tmpfs` ELF, `B2` Python `ctypes`/`libffi` RWX, `B3` Benign W^X JIT Engine, `B4` High-Entropy Crypto `rw-p`, `B5` Benign Wayland `memfd` SHM IPC, `B6` Standard `dlopen` `.so`, `B7` Benign Python AI/Security Docs, `B8` Busy Allocator Worker), **8 dual-plane stealth checks** (`S1`–`S8`, including detached `ppid=1` Plane-A siblings under `yama/ptrace_scope=1` and restored-byte CoW scars), **privacy canaries** (`CANARY_API_SECRET`, `CANARY_PEM_SECRET`), **adversarial memory bombs** (`100 GiB` sparse VMA & `1,500`-VMA fragmentation bomb), and a **100-process battery workload** (640 scaled process ticks measuring exact DRAM bytes, SRAM metadata bytes, syscalls, CPU seconds, swap-in violations, and target minor page-fault deltas).
- **Horowitz (2014) Hardware Energy Model (`corpus/energy_model.py`):**

$$E_{\text{hr}} = E_{\text{DRAM}} + E_{\text{SRAM}} + E_{\text{syscall}} + E_{\text{CPU}} + E_{\text{swap}} + E_{\text{fault}}$$

with $80\,\text{pJ/B}$ DRAM (`640 pJ / 8 B`, Horowitz ISSCC 2014), $0.625\,\text{pJ/B}$ L1d SRAM (`5 pJ / 8 B`), $1.5\,\mu\text{J/syscall}$, $3.5\,\text{W}$ active mobile core power, $50\,\text{mJ/swap-in}$, and $0.234\,\mu\text{J}$ per induced target minor fault.
- **Eight Weighted Evaluation Metrics (`DEFENSE_METRICS_SPEC.md`):** `IMTR` (20%), `100 - BTFR` (15%), `EVSR` (15%), `CIFA` (15%), `BEEP` (15%), `NDPS` (10%), `FRLA` (5%), and `ZREG` (5%).

---

## 5. Controlled Architecture Ablation Results (`M0`–`H9c★`)

Table 1 reports air-gapped Linux 6.8 KVM measurements across all **11 evaluated architectures** on the identical live-process benchmark harness (`s5_ablation_raw.json`, `s5_c3_m3c_ablation.json`, `s5_c4_prod.json`, `s5_c5_h9_prod.json`, `s5_c6_h9b_prod.json`, and `s5_c7_h9c_prod.json`).

| Architecture | Hypothesis / Audit | Overall % | IMTR % | BTFR % (FPR) | EVSR % | CIFA % | BEEP % | Energy (J/hr) | Skip % | CPU Duty % | p99 (ms) | Energy vs `M1` |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `M0` Legacy `behavior.py` | `H1` ACCEPT (Baseline) | 62.18 | 27.27 | 0.00 | 50.00 | 0.00 | 60.20 | 30.95 | 0.0 | 0.242 | 0.56 | 82.3× |
| `M1` Brute-Force Full-VMA | `H2` **REJECTED** | 67.04 | 81.82 | 33.33 | 75.00 | 16.67 | 16.20 | **2,546.66** | 0.0 | **20.067** | **30.52** | 1.0× |
| `M2` RWX/`memfd`/Del-Only | `H3` REVISED | 65.38 | 27.27 | 11.11 | 50.00 | 0.00 | 96.87 | 19.99 | 100.0 | 0.156 | 9.15 | 127.5× |
| `M3` Initial `smaps` 3-Tier | `H4` REVISED | 90.99 | 100.00 | 33.33 | 100.00 | 100.00 | 81.27 | 79.22 | 73.9 | 0.624 | 30.44 | 32.2× |
| `M4a` Blanket `clear_refs(4)` | `H5` Dominated | 90.88 | 100.00 | 33.33 | 100.00 | 100.00 | 80.35 | 84.77 | 73.8 | 0.666 | 29.49 | 29.7× |
| `M4b` Selective `clear_refs(4)` | `H5` Dominated | 90.87 | 100.00 | 33.33 | 100.00 | 100.00 | 80.29 | 85.05 | 73.8 | 0.670 | 29.95 | 29.6× |
| `M3b` Zero-`smaps` Binary PTE | `H6` ACCEPT | 99.51 | 100.00 | 0.00 | 100.00 | 100.00 | 96.06 | 25.19 | 100.0 | 0.197 | 3.89 | 101.2× |
| `M3c` + Tier-00 `schedstat` | `H7` ACCEPT | 99.64 | 100.00 | 0.00 | 100.00 | 100.00 | 97.10 | 18.67 | 100.0 | 0.145 | 5.82 | 136.5× |
| `PROD (H8)` Initial Grad (`67263df`) | Law 4 `6/18` REVISE | 99.56 | 100.00 | 0.00 | 100.00 | 100.00 | 96.47 | 22.75 | 98.4 | 0.177 | 4.44 | 113.1× |
| `PROD (H9)` Law 4 Fixes (`f72fe59`) | Law 5 `8/12` REVISE | 99.61 | 100.00 | 0.00 | 100.00 | 100.00 | 96.88 | 20.09 | 100.0 | 0.156 | 10.39 | 127.5× |
| `PROD (H9b)` Law 5 Fixes (`c956c67`) | Law 5b `5/8` REVISE | 99.67 | 100.00 | 0.00 | 100.00 | 100.00 | 97.40 | 17.03 | 100.0 | 0.132 | 9.67 | 148.2× |
| **`PROD (H9c★)` Final (`df7b02b`)** | **Law 5c `44/44` ACCEPT** | **99.72** | **100.00** | **0.00** | **100.00** | **100.00** | **97.70** | **14.63** | **100.0** | **0.113** | **9.92** | **174.1×** |

![Security–Energy Pareto Frontier and Eight-Metric KVM Breakdown](../memory_inspector_v1/reports/figures/s5_pareto_and_ablation.png)

### Key Scientific Takeaways
1. **Why Active `clear_refs(4)` Lost (`H5`):** Writing `"4"` to `/proc/<pid>/clear_refs` triggers kernel page-table write-protection and TLB shootdowns. In controlled KVM measurement, blanket `clear_refs(4)` (`M4a`) raised hourly syscalls **`+31.4%`** (`384,750 → 505,500 / hr`), induced **`+21.3%`** extra minor page faults on the busy target (`160 → 194`), increased energy (`82.80 → 84.77 J/hr`), and risks conflicting with CRIU checkpointing. Passive read-only PTE inspection (`M3b`/`M3c`/`PROD`) strictly dominates active resets.
2. **Why `HearthMem v1` Beats Existing Metadata-Only `M0` on Battery (`2.12×`):** `M0` re-reads `/proc/<pid>/maps` on every poll tick for every process (`30.95 J/hr`, `0%` skip). `HearthMem v1`'s Tier-00 nanosecond `/proc/<pid>/schedstat` pre-gate verifies in 4 lightweight metadata syscalls that a single-threaded process executed `0 ns` of CPU time and suffered `0` page-fault/RSS changes, skipping `/proc/<pid>/maps` completely (`14.63 J/hr`, `0.113%` CPU duty) while preserving a `1-in-8` periodic sweep against external cross-process injection.
3. **Zero Swap-In & Zero-Stop Safety (`NDPS = 100%`):** By verifying `/proc/<pid>/pagemap` bits `63=1` (`present`) and `62=0` (`!swapped`) before every `process_vm_readv` scatter-gather call, `HearthMem v1` recorded `0` swap-in violations, `0` `SIGSTOP` calls, `0` `TracerPid` mutations, and `0` privacy canary leaks across all 11 architectures and 44 adversarial probes.

---

## 6. Four-Round Independent Read-Only Adversarial Hardening (`44 / 44` Probes, `RC-1`–`RC-19`)

Consistent with Session 4's lesson that internal benchmarks alone mask real-world boundary bugs, our initial production graduation (`H8`, `99.56%` internal KVM) was subjected to **four consecutive independent read-only QA audits** executed inside the air-gapped Linux 6.8 KVM guest, each mathematically asserting **`0` SHA-256 hash overlap** against all prior corpora and audit suites (`339` prior digests by Round 4).

![Per-Process KVM Tail Latency and Four-Round Independent Adversarial Audit Progression](../memory_inspector_v1/reports/figures/s5_redteam_and_latency.png)

| Audit Round | Target Commit | Unseen Probes | Prior Regression | Verdict | Structural Root Causes Discovered & Remediated |
| :---: | :---: | :---: | :---: | :---: | :--- |
| **Round 1 (Law 4)** | `67263df` (`H8`) | `6 / 18` (`33.3%`) | — | `REVISE` | **`RC-1`–`RC-12`:** `>12 MiB` disk ELF sent through `analyze_anon_exec_bytes` (critical benign FP + padded miss), 7-tick `rwxp` overwrite blind window, `PROT_NONE` (`---p`) sleep flip miss, Linux `vma_merge()` coalescing breaking exact-VA sleep tracking, `2048 B`/16-page anon exec truncation, delayed `.so` CoW past `[:2]`, strided `pagemap` gaps `>256` pages, prefix-only `/tmp/.mount_` spoofing, `128 KiB` file-script Python `rw-p` miss, `MAX_VMA_COUNT` dropping high-VA exec VMAs, Plane-A `EPERM` W^X JIT FP, and `mov al; movzx eax, al; syscall` + standalone `ptrace`. |
| **Round 2 (Law 5)** | `f72fe59` (`H9`) | `8 / 12` (`66.7%`) | `18 / 18` (`100%`) | `REVISE` | **`RC-13`–`RC-16`:** `mremap(MREMAP_MAYMOVE)` VA-relocation evading interval-only sleep tracking (`RC-13`); head-only `[:6]` slice discarding `mid`/`tail` of `256 KiB` Python arenas (`RC-14`); dense `1 MiB` anon exec `32/256`-page sampling gap at page 120 (`RC-15`); Tier-0A & `behavior._suspicious_temp` missing spoofed `/tmp/.mount_*` running executables (`RC-16`). *(4/4 benign-twin stress probes passed at `0.0%` FPR.)* |
| **Round 3 (Law 5b)** | `c956c67` (`H9b`) | `5 / 8` (`62.5%`) | `30 / 30` (`100%`) | `REVISE` | **`RC-17`–`RC-19`:** **Genuine production benign-twin FP** where a benign W^X JIT calling `munmap(16 KiB r-xp) + malloc(140 KiB+)` triggered Linux top-down `mmap` VA reuse and fired `mem.sleep_obfuscation_flip` (`RC-17`); permissionless `vma_merge` map masking `mremap(MREMAP_FIXED)` replacing a `PROT_NONE` guard slot below a `320 KiB` `rw-p` VMA (`RC-18`); `behavior._verified_ro_fuse_tmp_mount` failing open after `unlink + rmdir` (`RC-19`). |
| **Round 4 (Law 5c)** | **`df7b02b` (`H9c★`)** | **`6 / 6` (`100%`)** | **`38 / 38` (`100%`)** | **`ACCEPT`** | **All 19 root causes (`RC-1`–`RC-19`) verified closed:** Wake-after-VA-reuse caught (`RC-17`), 3-way `324 KiB` Linux bridge `vma_merge` caught (`RC-18`), `strict_mount=True` & `(deleted)` fail-closed (`RC-19`), dense non-uniform LCG `512 KiB` `r-xp` + delayed `.so` CoW caught simultaneously, and 3-cycle benign W^X JIT GC + `malloc(256 KiB)` + `/tmp/go-build` + `libffi` stress passed with **`0` FP, `0` leaks, `0` `SIGSTOP`, `0` swap-ins (`44 / 44` cumulative = `100.0%`)**! |

### Architectural Highlight: Permission-Aware 4-Topology Linux `vma_merge()` Geometry & Allocator VA-Reuse Guard
Resolving `RC-13`, `RC-17`, and `RC-18` together produced a general, Linux-kernel-faithful VMA differential algorithm in `mem_inspector.py`:
- For processes holding tracked anonymous executable intervals, `_PidEpoch` stores both `start -> (end, perms)` and `end -> (start, perms)` maps of anonymous non-executable VMAs (zero bytes stored for the ~99% of processes without anonymous exec mappings).
- `_new_nonexec_delta()` requires identical permissions to treat a boundary as pre-existing, cleanly extracting the exact newly attached `[start, end)` span across **all four Linux `mm/vma.c` `vma_merge()` cases**: *(1)* 3-way bridge merge, *(2)* upward merge, *(3)* downward merge (including `mremap(MREMAP_FIXED)` overwriting a `---p` guard slot), and *(4)* standalone/permission-changed VMAs.
- When an `r-xp` interval is replaced by a `>= 64 KiB` `rw-p` delta exceeding `2×` its original size (the signature of benign W^X JIT `munmap` followed by glibc top-down `malloc` VA reuse), `HearthMem` defers alerting on Tick 2 and silently retains the interval—delivering **`0%` FPR** on repeated JIT GC + `malloc` stress (`L5B_06`, `L5C_05`) while still catching any attacker who later wakes that VA back to `r-xp` (`L5C_01`).

---

## 7. Production Architecture, Trust Boundaries & `hearthd` eBPF Wakeup Blueprint

`HearthMem v1` integrates directly into HearthAV's layered architecture without introducing any privileged dependency or breaking flat-bundle deployment:

```text
  [Optional Privileged Plane: hearthd eBPF LSM]
    lsm/mmap_file, lsm/file_mprotect, lsm/ptrace_access_check, tp_btf/sched_process_exec
                        │  notify_kernel_event(pid, kind)  [O(1) wakeup]
                        ▼
  [Unprivileged Desktop Plane: behavior.py -> LiveMemoryInspector (mem_inspector.py)]
    ├─ Tier 00 : /proc/<pid>/{stat,schedstat} single-thread 0-ns skip (100% idle skip, 14.6 J/hr)
    ├─ Tier 0  : /proc/<pid>/maps exec-projection + cached /proc/<pid>/exe HearthProbe Stage 3
    │            + contiguous 16 MiB binary /proc/<pid>/pagemap bit-61 CoW-scar oracle
    │            + mountinfo-verified /tmp/.mount_ provenance + 4-topology sleep/mremap tracker
    ├─ Tier 1  : Zero-SIGSTOP resident-only batched process_vm_readv (64 pages/syscall, 0 swap-in)
    │            + pre/post (starttime, exe) TOCTOU pinning + graceful Plane-A EPERM degradation
    └─ Tier 2  : Pure Layer-1 mem_inspector_rules.py (disk-vs-RAM .text diff, live GOT/PLT audit,
                 1 MiB uniform-filler compaction + multi-arch syscall slicer + headerless SHELF,
                 anti-masquerade JIT discriminator, privacy-safe AI-APT interpreter analyzer)
                        │  to_immune_threat_delta(report)  [redacted symbolic telemetry only]
                        ▼
  [HearthImmune Liquid Sentinel (Session 4 M10f) & Audit Ledger (events.py)]
```

- **Strict Trust-Boundary & Privacy Invariants:** `mem_inspector_rules.py` performs zero I/O and retains zero raw process bytes; every `MemFinding` contains only fixed `MEM_RULE_IDS`, MITRE ATT&CK tags, and redacted numeric/structural counters. `LiveMemoryInspector` never opens `/proc/<pid>/mem` for writing, never calls `process_vm_writev`, never sends `SIGSTOP`, and never reads swapped-out pages.
- **Honest Plane-A vs. Plane-B Roadmap:** Out of the box under default desktop `yama/ptrace_scope = 1`, `HearthMem v1` protects every running executable (`T1`–`T3`, `S1`–`S3`), rogue `.so` (`T8a`, `S5`), CoW `.text` patch (`T4`, `S4`), and sleep flip (`T9`) across **all** same-UID processes—plus full `process_vm_readv` content inspection on descendant processes (`T5`–`T10`, `S6`–`S7`). Enabling HearthAV's optional privileged `hearthd` helper (`CAP_SYS_PTRACE` read-only worker with seccomp forbidding `process_vm_writev` and `PTRACE_ATTACH`, paired with `lsm/file_mprotect` / `lsm/mmap_file` wakeup events into `notify_kernel_event()`) extends Plane-B byte-level inspection system-wide across all UIDs while driving idle polling overhead toward ~0%.

---

## 8. Reproducibility & Verification Commands

```sh
# 1. Verify air-gapped KVM VM lab (~5 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 2. Verify zero doc drift, zero cycles, modularity budgets & 0 broken links
python3 HearthAV/tools/gen_docs.py --check

# 3. Run HearthMem v1 & core host unit/regression suites
umask 022 && python3 -B -m unittest \
  HearthAV/tests/monitoring/test_mem_inspector.py \
  HearthAV/tests/audit_policy/test_self_identity.py \
  HearthAV/tests/immune/test_v2_runtime_immune.py \
  HearthAV/tests/docs/test_doc_generation.py \
  HearthAV/tests/docs/test_doc_shipments.py \
  HearthAV/tests/setup/test_source_bundle.py -v

# 4. Reproduce the full 44-probe independent KVM adversarial audit + 8-metric PROD benchmark
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 260 --out-dir /tmp/hearthmem_verify \
  --cmd "cd /workspace && \
    python3 research/memory_inspector_v1/redteam/h8_redteam_wargame.py --output /out/law4.json && \
    python3 research/memory_inspector_v1/redteam/h9_law5_generalization.py --commit df7b02b --law4-report /out/law4.json --output /out/law5.json && \
    python3 research/memory_inspector_v1/redteam/h9b_law5b_generalization.py --commit df7b02b --law4-report /out/law4.json --law5-report /out/law5.json --output /out/law5b.json && \
    python3 research/memory_inspector_v1/redteam/h9c_law5c_signoff.py --commit df7b02b --law4-report /out/law4.json --law5-report /out/law5.json --law5b-report /out/law5b.json --output /out/law5c.json && \
    python3 research/memory_inspector_v1/corpus/mem_benchmark_runner.py --models M1,M0,PROD --output /out/prod.json"
```

---

## 9. Bibliography

1. **Block, F., & Dewald, A. (2017).** Linux Memory Forensics: Dissecting the User Space Process Heap. *Digital Investigation*, 22(Supplement), S66–S75 (DFRWS USA 2017).
2. **Block, F., & Dewald, A. (2019).** Windows Memory Forensics: Detecting (Un)Intentionally Hidden Injected Code by Examining Page Table Entries. *Digital Investigation*, 29(Supplement), S3–S12 (DFRWS USA 2019 Best Paper). DOI: `10.1016/j.diin.2019.04.008`.
3. **Case, A., & Richard, G. G., III (2017).** Memory Forensics: The Path Forward. *Digital Investigation*, 20, 23–33.
4. **Cheng, B., Ming, J., Fu, J., Peng, G., Chen, T., Zhang, X., & Marion, J.-Y. (2018).** Towards Paving the Way for Large-Scale Windows Malware Analysis: Generic Binary Unpacking with Orders-of-Magnitude Performance Boost (*BinUnpack*). *Proceedings of ACM CCS 2018*, pp. 395–411.
5. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** Understanding Linux Malware. *Proceedings of the IEEE Symposium on Security and Privacy (IEEE S&P 2018)*, pp. 161–175. DOI: `10.1109/SP.2018.00054`.
6. **Ge, X., Cui, W., & Jaeger, T. (2017).** GRIFFIN: Guarding Control Flows Using Intel Processor Trace. *Proceedings of ASPLOS 2017*.
7. **He, Y., Guo, R., et al. (2023).** Cross Container Attacks: The Bewildered eBPF on Clouds. *Proceedings of USENIX Security 2023*.
8. **Horowitz, M. (2014).** 1.1 Computing's Energy Problem (and What We Can Do About It). *Proceedings of IEEE ISSCC 2014*, pp. 10–14.
9. **Hsu, F.-H., Huang, J.-H., Hwang, Y.-L., Wang, H.-J., Chen, J.-X., Hsiao, T.-C., & Wu, M.-H. (2024).** Enhancing Linux System Security: A Kernel-Based Approach to Fileless Malware Detection and Mitigation. *Electronics*, 13(17), 3569.
10. **Jary, D. (2024).** SO That Looks Suspicious: Leveraging Process Memory and Kernel/Usermode Probes to Detect Shared Object Injection at Scale on Linux. *Virus Bulletin Conference (VB2024)*, Dublin.
11. **Kang, M. G., Poosankam, P., & Yin, H. (2007).** Renovo: A Hidden Code Extractor for Packed Executables. *Proceedings of ACM WORM 2007*, pp. 46–53.
12. **Li, S., Ming, J., Qiu, P., Chen, Q., Liu, L., Bao, H., Wang, Q., & Jia, C. (2023).** PackGenome: Automatically Generating Robust YARA Rules for Accurate Malware Packer Detection. *Proceedings of ACM CCS 2023*.
13. **Lospinoso, J. (2017).** Gargoyle: A Memory Scanning Evasion Technique; and **`@C5pider` (2022).** Ekko: Sleep Obfuscation via Timer Queues.
14. **Martignoni, L., Christodorescu, M., & Jha, S. (2007).** OmniUnpack: Fast, Generic, and Safe Unpacking of Malware. *Proceedings of ACSAC 2007*, pp. 431–441.
15. **Neil, D., Pfeiffer, M., & Liu, S.-C. (2017).** Delta Networks for Optimized Recurrent Network Computation. *Proceedings of ICML 2017* (arXiv:1612.01889).
16. **Pagani, F., & Balzarotti, D. (2019).** Back to the Whiteboard: A Principled Approach for the Assessment and Design of Memory Forensic Techniques (*USENIX Security 2019*, pp. 1751–1768); and **Pagani, F., Fedorov, O., & Balzarotti, D. (2019).** Introducing the Temporal Dimension to Memory Forensics (*ACM TOPS*, 22(2), Article 9).
17. **Palutke, R., Block, F., Reichenberger, P., & Stripeika, D. (2020).** Hiding Process Memory via Anti-Forensic Techniques. *Forensic Science International: Digital Investigation*, 33(Supplement), 301012 (DFRWS USA 2020).
18. **Royal, P., Halpin, M., Dagon, D., Edmonds, R., & Lee, W. (2006).** PolyUnpack: Automating the Hidden-Code Extraction of Unpack-Executing Malware. *Proceedings of ACSAC 2006*, pp. 289–300; **Schrammel, D., Weiser, S., et al. (2022).** Jenny: Securing Syscalls for PKU-Based Memory Isolation Systems (*USENIX Security 2022*); and **Song, W., Yin, H., Liu, C., & Song, D. (2018).** DeepMem: Learning Graph Neural Network Models for Fast and Robust Memory Forensic Analysis (*ACM CCS 2018*, pp. 606–618).
