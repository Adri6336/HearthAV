# Literature Review: Compute Multipliers for Universal Linux Endpoint Defense

> **Scope & Citation Policy.** This review synthesizes **60 verified peer-reviewed papers, monographs, technical reports, and normative specifications** across eight scientific pillars underlying HearthAV's compute-multiplier research program (`compute_multipliers_v1`). Every reference is strictly verified against published bibliographic metadata; DOIs and arXiv identifiers are included only where explicitly confirmed, and omitted otherwise rather than inferred. Live HearthAV module mappings reference verified repository paths in `HearthAV/` as of `ARCHITECTURE_INDEX.md` (10 subsystems, 173 root Python modules, 18 Rust crates + 6 binaries, 116 eBPF `SEC(...)` hooks).

---

## Executive Synthesis

Continuous endpoint antivirus on commodity Linux devices—spanning fanless ultrabooks, SteamOS handhelds, desktop workstations, and low-power ARM SBCs—is bounded by two simultaneous constraints: **silicon energy proportionality** (idle battery life and thermal headroom) and **adversarial real-time efficacy** (zero false-negative regressions against autonomous, tool-calling AI threat actors operating at machine speed).

The classical literature converges on a single unifying thesis: **the largest sustainable compute multipliers (10×–1000×) come not from running the same algorithm faster, but from eliminating unnecessary data movement, kernel-user transitions, redundant passes, wasted wakeups, and provably redundant stage evaluations.** Specifically:

- **Physical energy hierarchy** dictates that avoiding a DRAM fetch or deep C-state wakeup saves 1–3 orders of magnitude more energy than optimizing an ALU instruction `[1, 3, 4]`.
- **Kernel-resident zero-copy and event-driven mechanisms** replace linear `/proc` sweeps, per-event wakeups, and repeated `open()+read()` calls with $O(1)$ task/inode-local maps, batched ring buffers, `PAGEMAP_SCAN`, `fs-verity`, and crash-consistent group commits `[9–16]`.
- **Single-pass SIMD/SWAR automata and compact static filters** shift multi-pattern matching, structural parsing, and OS provenance checks from memory-bound scalar loops toward L1/L2-resident linear-time throughput `[17–33]`.
- **Exact mathematical monotonicity and sequential e-value statistics** permit provably lossless early exits ($P(\mathrm{FN} \mid \mathrm{skip}) = 0$) and anytime-valid change-point detection `[34–43]`.
- **Sparse, event-driven, integer-quantized edge models** achieve sub-4 KiB L1d footprints and microjoule-scale inference `[44–49]`, while **adversarial systems literature** warns precisely where naive optimizations collapse under malicious input or microarchitectural physics `[50–60]`.

---

## Pillar 1: Silicon Energy Physics & Memory-Hierarchy Roofline

Understanding *where* joules and cycles actually go prevents misallocating engineering effort to low-impact micro-optimizations.

**Energy cost of operations vs. data movement.** Horowitz `[1]` quantified 45 nm CMOS energy per operation, demonstrating the stark dominance of data movement over arithmetic: 32-bit integer addition consumes roughly $0.1\text{ pJ}$, 32-bit floating-point multiply roughly $3.7\text{ pJ}$, small SRAM accesses ($8\text{–}32\text{ KiB}$) roughly $5\text{–}10\text{ pJ}$, whereas off-chip DRAM access consumes roughly $640\text{ pJ}$—more than three orders of magnitude above integer arithmetic. Although absolute process energies scale down at smaller nodes, the *ratio* between off-chip memory movement and on-chip compute has widened, establishing HearthAV's core physical law: **every avoided byte read from DRAM or storage, and every fused single-pass computation over L1-resident cache lines, dominates ALU shaving.**

**Roofline bounds and arithmetic intensity.** Williams, Waterman, and Patterson `[2]` formalized the Roofline model, bounding attainable throughput by $\min(\pi, \beta \cdot I)$, where $\pi$ is peak compute throughput, $\beta$ is memory bandwidth, and $I$ is operational intensity (operations per byte transferred from DRAM). Endpoint antivirus workloads—multi-pattern scanning, cryptographic hashing, entropy histograms, and JSON/shell parsing—naturally have low $I$ and sit firmly under the **memory-bandwidth roof** until multiple passes are fused into a single sequential sweep over L1/L2-resident buffers.

**Race-to-halt vs. DVFS and package C-states.** Miyoshi et al. `[5]` introduced the *critical power slope*, proving that reducing CPU frequency via DVFS saves energy *only* when execution remains below the power-efficiency inflection point; when static/leakage power dominates, running slower increases total energy. Le Sueur and Heiser `[3]` extended this empirically to modern systems ("slow down or sleep"), showing that race-to-halt into deep idle states outperforms slow execution whenever deep sleep (e.g., PC8/PC10) is reachable and transitions are amortized—and conversely, that **frequent wakeups destroy deep sleep residency** due to state-transition energy and latency penalties. Carroll and Heiser `[4]` similarly demonstrated through component-level hardware instrumentation on mobile devices that active CPU/RAM/storage/radio rails and idle-to-active transitions dominate battery drain far beyond steady-state background compute, reinforcing Barroso and Hölzle's `[6]` principle of **energy-proportional computing**: idle defense cost must asymptotically approach zero watts when the endpoint is quiescent.

**Serial-fraction limits.** Amdahl `[7]` bounded fixed-problem speedup by $S(p) = 1 / ((1 - f) + f/p)$, showing that cold-start Python imports, eager regex compilation, synchronous `fsync` stalls, and single-threaded serialization cap end-to-end latency regardless of SIMD width. Gustafson `[8]` complemented this for scaled workloads, reminding architects that as threat corpora, file counts, and concurrent tool-call bursts grow, parallelizable per-file and per-core pipelines scale favorably *only* if shared serial bottlenecks (locks, global counters, wakeups) are eliminated.

**Implications for HearthAV.** Optimize in strict order: (1) eliminate work via exact memoization and `0 Hz` event-driven gating, (2) eliminate I/O and DRAM passes via read-once fan-out and single-pass fusion, (3) eliminate serial startup/lock/IPC bottlenecks, and (4) apply SIMD/quantization only inside the resulting hot loops.

---

## Pillar 2: Linux Kernel, eBPF Fast Paths, XDP & Zero-Copy I/O

Moving filtering, state tracking, and bulk inspection across the kernel/user boundary is one of the highest-leverage sources of compute waste on Linux endpoints.

**In-kernel programmable fast paths.** Høiland-Jørgensen et al. `[9]` introduced **XDP (eXpress Data Path)**, demonstrating line-rate programmable packet filtering directly in the driver receive path before `sk_buff` allocation—avoiding per-packet heap allocation, protocol-stack traversal, and userspace copies for dropped or fast-pathed flows. In HearthAV's `unified_core_bpf`, XDP (`wall_xdp.bpf.c`) similarly enables sub-microsecond drop/allow decisions during packet floods.

**eBPF local storage & wakeup-free ring buffers.** Global hash maps (`BPF_MAP_TYPE_HASH`) incur hash computation, bucket locking/RCU overhead, and manual lifetime cleanup for PID/inode churn. The Linux kernel introduced **`BPF_MAP_TYPE_INODE_STORAGE`** (Linux 5.10) and **`BPF_MAP_TYPE_TASK_STORAGE`** (Linux 5.11) `[11]` to attach BTF-typed metadata directly to `struct inode` and `struct task_struct` lifetimes, yielding $O(1)$ lookup without global map contention and automatic reclamation on object destruction. For telemetry transport, the **BPF Ring Buffer (`BPF_MAP_TYPE_RINGBUF`, Linux 5.8)** `[10]` provides single-copy MPSC streaming across CPUs and exposes **`BPF_RB_NO_WAKEUP`** (and adaptive wakeup semantics), allowing producers to suppress `poll`/`epoll` IRQ/scheduler wakeups until batch watermarks are crossed—directly preserving deep CPU package C-states `[3, 6]`.

**Asynchronous zero-copy I/O.** Axboe `[12]` designed **`io_uring`** around shared-memory Submission (SQ) and Completion (CQ) ring buffers between userspace and the kernel, eliminating per-operation syscall transitions and supporting buffered asynchronous reads, batched submits, and registered buffers. On Linux endpoints handling bursts of file-open or scan requests, batched `io_uring` submission amortizes ring/context-switch overhead across dozens of files.

**Binary kernel memory inspection.** Traditional `/proc/[pid]/smaps` text formatting forces the kernel to walk page tables, acquire `mmap_lock`, serialize verbose ASCII strings, and force userspace to re-parse them. Linux 6.7 introduced **`PAGEMAP_SCAN`** (`ioctl_pagemap_scan(2)`) `[13]` on `/proc/[pid]/pagemap`, returning compact binary descriptors for page ranges matching PTE attribute masks (e.g., `PAGE_IS_WRITTEN`, `PAGE_IS_PFNZERO`, `PAGE_IS_FILE`) and optionally clearing soft-dirty/write-protect flags atomically in a single syscall.

**Constant-time integrity & page-cache hygiene.** Linux **`fs-verity`** (Linux 5.4, `Documentation/filesystems/fsverity.rst`) `[14]` maintains an immutable, kernel-verified per-file Merkle tree on read-only files (`FS_IOC_ENABLE_VERITY`, `FS_IOC_MEASURE_VERITY`), enabling $O(1)$ cryptographic measurement lookups and transparent on-demand page verification without re-hashing unchanged binaries on every scan. For files that *must* be scanned, POSIX.1-2017 defines **`posix_fadvise()` with `POSIX_FADV_DONTNEED`** `[15]`, allowing a scanner to advise the kernel to evict clean, non-dirty cached pages immediately after inspection—preventing antivirus scans from thrashing the user's working set and forcing desktop/game memory into swap.

**Crash-consistent durability without per-event `fsync` storms.** Pillai et al. `[16]` systematically analyzed crash consistency across Linux filesystems (ext4, btrfs, xfs, etc.), proving that naive assumptions about write reordering cause silent corruption or data loss after power failures—requiring explicit barriers (`fsync`/`fdatasync`, ordered rename/dir-sync protocols) for durable state. Crucially, *not every telemetry record requires an immediate individual `fsync`*: combining hash-chained write-ahead logging (WAL) with bounded group-commit batching (e.g., 25 ms windows) preserves prefix integrity and atomicity while reserving immediate synchronous `fsync` strictly for high-severity (`R3`/`R4`) containment and evidence records.

---

## Pillar 3: SIMD/SWAR Parsing, Multi-Pattern Automata & Single-Pass Scanning

When a payload cannot be bypassed by exact memoization, throughput must be bounded by memory bandwidth rather than interpreter overhead or catastrophic backtracking.

**Linear-time multi-pattern matching.** Aho and Corasick `[17]` constructed a deterministic finite automaton over a dictionary of patterns that scans an input text of length $n$ in strictly $O(n + m + z)$ time (where $m$ is total pattern length and $z$ is match count), completely independent of dictionary size in the scan loop. Commentz-Walter `[18]` fused Boyer-Moore right-to-left shift heuristics with Aho-Corasick tries to skip characters on average for long needles. Wu and Manber `[19]` generalized bad-character shifting using hashed $B$-byte blocks (`SHIFT`/`HASH`/`PREFIX` tables), delivering high average-case speedups on large literal rule sets with modest cache footprints.

**Modern SIMD-accelerated multi-pattern regex.** Wang et al. `[20]` presented **Hyperscan**, demonstrating how hybrid decomposition—combining SIMD literal prefilters (Shift-Or, Teddy, FDR), compact Glushkov NFAs, bounded DFAs, and stream-oriented state machines—sustains multi-gigabyte-per-second multi-pattern regular expression matching on commodity x86 CPUs across both single-buffer and chunked streaming inputs. Crucially, Hyperscan avoids both exponential DFA state blowup and backtracking DoS by compiling rules into cooperative micro-engines that share a single sequential scan pass.

**Vectorized structural parsing & carry-less hashing.** Langdale and Lemire `[21]` (`simdjson`) demonstrated parsing multi-gigabyte/second structured text by separating parsing into (1) a branchless SIMD **structural index stage** using 16-byte/32-byte vector shuffle lookup tables (`pshufb`/`vpshufb`) and carry-less/bitmask techniques (`pclmulqdq` for quote-parity prefix-XOR) to emit dense bitmasks of structural characters, followed by (2) a streamlined tape/AST builder. This exact two-stage pattern directly inspires HearthShell's Stage-0/1 non-CLI rejection and delimiter lexing before invoking the full POSIX/Bash parser. Lemire and Kaser `[22]` (`CLHASH`) further showed that carry-less multiplication (`CLMUL`) constructs fast, almost-universal 64-bit hashes outperforming prior universal hash families on x86-64 CPUs—directly applicable to fast non-cryptographic chunk fingerprinting, rolling filters, and hash-table randomization.

**Backtracking elimination (NFA/DFA).** Thompson `[23]` established the linear-time $O(n \cdot |r|)$ simulation of regular-expression NFAs by tracking the active state set simultaneously rather than exploring one backtracking path at a time. Cox `[24]` documented how mainstream backtracking engines (including Python's `re`, Perl, and PCRE's default path) degrade to $O(2^n)$ time on adversarial or pathological inputs, contrasting them directly with Thompson NFA / lazy DFA execution whose worst-case time is guaranteed linear in input length. For any endpoint scanner inspecting untrusted inputs, **linear-time automata are both a compute multiplier and a denial-of-service defense.**

---

## Pillar 4: Compact Filters, Cryptographic Hashing & Exact Memoization

Skipping known-good OS artifacts and memoizing unchanged files turns $O(N_{\text{files}})$ rescans into $O(1)$ lookups—provided false-negative probability remains strictly zero and cache invalidation is airtight.

**Approximate membership filters (AMFs) — zero false negatives.** Bloom `[25]` introduced the classic bit-array filter achieving $P(\mathrm{FN}) = 0$ and tunable false-positive probability $\varepsilon$ at $\approx 1.44 \log_2(1/\varepsilon)$ bits per key, at the cost of poor cache locality ($k$ random probes) and no deletion. Fan et al. `[26]` introduced **Cuckoo Filters**, storing short fingerprints in a cuckoo hash table to support dynamic insertion/deletion and better lookup locality while using fewer bits per key than Bloom filters at $\varepsilon < 3\%$.

For **static, read-only sets** such as signed Linux OS provenance databases (`/var/lib/dpkg/info/*.md5sums`, RPM DB digests), newer static filters approach the information-theoretic lower bound of $\log_2(1/\varepsilon)$ bits/key:
- Graf and Lemire `[27]` introduced **Xor Filters** ($\approx 1.23 \log_2(1/\varepsilon)$ bits/key, 3 deterministic cache-aligned lookups, faster and smaller than Bloom/Cuckoo filters).
- Graf and Lemire `[28]` improved this with **Binary Fuse Filters** ($\approx 1.125 \log_2(1/\varepsilon)$ bits/key for 3-wise constructions, faster construction, smaller footprint, and tighter spatial locality than Xor filters).
- Dillinger and Walzer `[29]` introduced **Ribbon Filters**, solving a narrow linear system over $\mathrm{GF}(2)$ to push space overhead down to near-optimal levels for large immutable databases (e.g., RocksDB SSTables and large provenance manifests), trading slightly higher construction cost for minimal resident RAM/L3 footprint.

Crucially, because AMFs permit *false positives* (triggering an exact fallback verification in a sorted `mmap` binary table) and **never permit false negatives**, a negative provenance lookup is *exact*, while a positive filter hit confirms membership against the full digest before skipping a deep scan—preserving `0.00%` FN divergence.

**Modern cryptographic & keyed hashing.** NIST **FIPS 180-4** `[32]` standardizes SHA-256/SHA-512, which remain ubiquitous for OS provenance manifests and audit-chain compatibility and accelerate dramatically on CPUs with hardware **SHA-NI** extensions. O'Connor et al. `[30]` designed **BLAKE3**, a Merkle-tree-structured cryptographic hash built on the Bao/BLAKE2 lineage enabling SIMD lane parallelism, multi-core tree hashing, and arbitrary incremental verification at substantially higher software throughput than scalar SHA-256 on CPUs without SHA-NI (or across large files). For internal hash tables, deduplication maps, and adversarial event-stream indexing, Aumasson and Bernstein `[31]` designed **SipHash**, a fast keyed short-input pseudorandom function (PRF) specifically engineered to prevent hash-flooding collision attacks (`HashDoS`).

**Bounded-memory heavy-hitter sketching.** Metwally, Agrawal, and El Abbadi `[33]` introduced the **Space-Saving** algorithm, deterministically tracking frequent and top-$k$ items in a data stream using fixed $O(1/\epsilon)$ memory with strict error bounds on overestimation. Paired with per-core cache-line isolation (`64 B`), Space-Saving lets an endpoint monitor bursty process/IP/domain floods without unbounded heap growth or dropping low-rate stealthy signals into shared contention.

---

## Pillar 5: Streaming Information Theory, Change-Point Detection & Exact Cascades

Statistical and information-theoretic methods answer two core antivirus questions in a single streaming pass: *does this byte/event stream contain hidden structure or anomalous transitions*, and *when can we mathematically prove that invoking a deeper stage cannot flip the final verdict?*

**Classical streaming information metrics.** Shannon `[34]` defined discrete entropy $H(X) = -\sum_i p_i \log_2 p_i$, the foundational measure distinguishing plaintext, structured code, compressed payloads, and high-entropy encrypted/packed blobs. Rényi `[35]` generalized this to the $\alpha$-entropy family $H_\alpha(X) = \frac{1}{1-\alpha}\log_2 \sum_i p_i^\alpha$, capturing collision entropy ($H_2$) and min-entropy ($H_\infty$), which expose biased obfuscation and worst-case predictability invisible to Shannon entropy alone. Friedman `[36]` introduced the **Index of Coincidence** $\mathrm{IoC} = \sum_i n_i(n_i - 1) / (N(N - 1))$, which measures byte-distribution skew directly from histogram counts without transcendental `log2` operations—making it exceptionally cheap inside fused C11/SIMD loops and directly related to $H_2$.

**Linear-time optimal change-point localization.** Killick, Fearnhead, and Eckley `[37]` introduced **PELT (Pruned Exact Linear Time)**, an exact dynamic-programming algorithm for multiple change-point detection under penalized cost functions (e.g., negative log-likelihood / entropy-shift cost). By pruning candidate split points that cannot mathematically become optimal for future prefixes, PELT reduces worst-case $O(n^2)$ segmentation to $O(n)$ expected linear time when change-points scale with length—ideal for pinpointing embedded packed/encrypted payload boundaries inside large binaries or polyglot files without sliding-window re-scanning.

**Cascades vs. adversarially monotonic exact early exits.** Viola and Jones `[38]` popularized **boosted detection cascades**, rejecting obvious negatives using ultra-cheap early stages so average evaluation cost collapses to the cost of Stage 0. However, standard statistical cascades are *lossy*: a small per-stage miss probability compounds and can be deliberately targeted by adversaries. Incer et al. `[39]` introduced **monotonic classification** for malware detection, constraining model weights/features to be monotonically non-decreasing in malicious indicators so attackers cannot mask malicious evidence by merely appending benign padding. This exact monotonicity yields a powerful **compute multiplier**: if a partial stage sum plus the tight upper bound on all remaining unexecuted stages cannot cross the decision threshold ($S_k + U_{>k} < \tau$), skipping Stages $k+1\dots M$ is a **mathematically exact branch-and-bound early exit with strictly $P(\mathrm{FN} \mid \mathrm{skip}) = 0$**.

**Anytime-valid sequential fusion & value of information.** Classical $p$-values break under optional stopping and continuous streaming monitoring. Vovk and Wang `[40]` developed the calculus of **e-values**—nonnegative random variables with $\mathbb{E}_0[E] \le 1$—which combine rigorously under arbitrary dependence (e.g., arithmetic averaging) and independence (multiplication) without losing Type-I error control. Shin, Ramdas, and Rinaldo `[41]` built **e-detectors**, a nonparametric sequential change-detection framework maintaining strict false-alarm-rate (ARL) guarantees across nonstationary streams, enabling continuous cross-subsystem fusion (`hearth-fusion` / `OP-eFuse`) with formal error budgets.

To govern *when* to escalate to an expensive deep probe, Howard `[42]` formalized **Value of Information (VoI)** (Expected Value of Sample Information vs. computation/latency cost), ensuring HearthAV spends joules on deep inspection only when the expected reduction in decision loss exceeds probe cost. Finally, Jøsang `[43]` formalized **Subjective Logic**, representing uncertain evidence as belief opinions $\omega = (b, d, u, a)$ with $b + d + u = 1$ and explicit cumulative/averaging fusion operators—allowing monotone risk bounds to incorporate epistemic uncertainty $u$ directly into exact early-exit conditions.

---

## Pillar 6: Ultra-Low-Power Quantized/Sparse Edge ML & Event-Driven Computing

Endpoint behavioral and healing models must execute continuously in kilobytes of SRAM/L1d cache without awakening SIMD-heavy or GPU pipelines on benign steady states.

**Continuous-time & sparse bio-inspired circuits.** Hasani et al. `[44]` introduced **Liquid Time-constant Networks (LTCs)**, modeling neural dynamics via coupled ODEs whose input-dependent time constants adapt naturally to irregular, event-driven telemetry streams (such as bursty process/file/network alerts). Hasani et al. `[45]` resolved the ODE-solver latency bottleneck with **Closed-form Continuous-time (CfC)** neural networks, deriving analytical closed-form approximations that eliminate iterative numerical integration and run orders of magnitude faster on scalar/embedded hardware while preserving irregular-time semantics. Lechner et al. `[46]` introduced **Neural Circuit Policies (NCPs)**—ultra-sparse, auditable wiring topologies inspired by *C. elegans* requiring only dozens of neurons and hundreds of synapses, which fit cleanly inside a fraction of a modern core's 48 KiB L1d cache and support global monotonicity constraints (`hearth_immune_ml.py`).

**Energy-efficient DNNs & integer-only quantization.** Sze et al. `[47]` synthesized hardware-aware DNN efficiency principles, reinforcing Horowitz `[1]` in showing that weight/activation movement across off-chip DRAM dominates inference energy and motivating **dataflow reuse, pruning, and parameter stationarity inside L1/register files**. Jacob et al. `[48]` established practical **integer-arithmetic-only (INT8/INT32-accumulate) quantization** with affine scale/zero-point mapping, eliminating FP32 units on low-power edge targets and unlocking high-throughput integer SIMD (e.g., `VPDPBUSD` / AVX2-VNNI / NEON SDOT) while maintaining tight score fidelity against floating-point baselines.

**Event-driven temporal sparsity.** Gao, Neil, et al. `[49]` introduced **DeltaRNN**, exploiting temporal coherence in streaming inputs: a neuron's activation update is computed *only* when the input delta $|\Delta x_t|$ exceeds a threshold $\Theta$, skipping zero-delta matrix-vector columns entirely. On quiescent Linux endpoints—where most telemetry ticks exhibit negligible state change—delta-thresholded / Leaky-Integrate-and-Fire (LIF) event-skipping converts periodic polling compute into near-zero active work while remaining immediately responsive to sudden behavioral spikes.

---

## Pillar 7: Adversarial Complexity Attacks, Side-Channels & Systems Pitfalls

In security engineering, performance optimizations are routinely weaponized by adversaries or undone by microarchitectural realities.

**Algorithmic complexity attacks.** Crosby and Wallach `[50]` demonstrated that worst-case inputs crafted against average-case data structures (unkeyed hash tables, naive sorting, backtracking regex) turn $O(1)$ or $O(n)$ defensive paths into $O(n^2)$ or $O(2^n)$ denial-of-service vectors—directly motivating SipHash `[31]`, Thompson NFA/Hyperscan `[20, 23, 24]`, and deterministic worst-case bounds on every parser and sketch.

**Parser differentials & LangSec.** Jana and Shmatikov `[51]` demonstrated *Chameleon* and *Werewolf* attacks against production malware detectors, proving that subtle parser discrepancies between how an AV engine decodes an archive/ELF/script header and how the OS or interpreter executes it allow complete evasion with zero payload mutation. Sassaman, Patterson, Bratus, and Locasto `[52]` formalized **Language-Theoretic Security (LangSec)**, demonstrating that ad-hoc, unprincipled input handling violates recognizability invariants and advocating strict, minimal-complexity formal recognizers (exact grammar agreement, no "liberal acceptance" heuristics) before downstream processing. Speeding up a parser by skipping strict boundary checks or substituting loose regexes directly manufactures bypasses.

**Microarchitectural AVX-512 downclocking.** Downs `[53]` and Lemire `[54]` empirically documented license-based **frequency downclocking** on Intel x86 microarchitectures (Skylake-X, Ice Lake, Rocket Lake) when executing heavy 512-bit AVX-512 instructions: core clock frequency drops (e.g., from turbo toward lower AVX-512 license bins) and remains depressed for a hysteresis window (~hundreds of microseconds to milliseconds) affecting *unrelated scalar code* on the same core (and sometimes sibling cores/package power budgets). Consequently, **blindly emitting AVX-512 for short, sporadic endpoint bursts can slow down surrounding scalar work and raise energy per task compared to 128-bit/256-bit SSE/AVX2.**

**Filesystem TOCTOU races.** Wei and Pu `[55]` presented an anatomical study of **TOCTOU (Time-Of-Check-to-Time-Of-Use)** vulnerabilities in UNIX-style filesystems, demonstrating how race windows between metadata checks (`stat()`) and file opens (`open()`) enable symlink/rename substitution attacks. Any antivirus caching scheme relying on path-based `stat()` or coarse `mtime` alone is vulnerable to sub-second modification races, timestamp backdating (`utimensat`), and hardlink/rename swaps—necessitating descriptor-pinned `fstat()` verification, full inode tuples `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)`, and kernel-assisted invalidation (`fs-verity` or eBPF LSM dirty bits).

**Cache-line false sharing.** McKenney `[56]` (*perfbook*) rigorously analyzes hardware MESI cache-coherency traffic across multi-core systems: when independent threads update distinct variables that share the same **64-byte cache line**, ownership bounces continuously across core interconnects (false sharing), causing severe throughput collapse and tail-latency explosions under concurrent load. Shared global event counters, flood trackers, and metrics structs must therefore be padded/aligned to `64 B` boundaries or sharded per-CPU.

---

## Pillar 8: Autonomous Malicious AI & Asymmetric Endpoint Defense Economics

Classical security economics explains *why* compute multipliers are an existential requirement rather than an optional polish.

**Structural security asymmetry.** Anderson `[57]` demonstrated that information security failures stem heavily from misaligned incentives, asymmetric costs, and scale mismatches between attackers and defenders: a defender must protect every surface continuously on constrained user hardware, whereas an attacker concentrates resources on a single viable path.

**Stealthy takeover timing economics.** van Dijk, Juels, Oprea, and Rivest `[58]` introduced **FlipIt**, a game-theoretic model of stealthy persistent takeover (APTs) in which attacker and defender pay per move to control a shared resource without immediate notification of opponent control. The core equilibrium insight for endpoint defense is that **detection/refresh cadence is capped by defense cost per check**: cutting the defender's energy and latency cost per inspection by $50\times$ shifts the Nash equilibrium dramatically toward continuous, low-dwell-time monitoring—eliminating the attacker's unmonitored window without draining user batteries.

**Automated evasion & autonomous LLM exploit agents.** Xu, Qi, and Evans `[60]` demonstrated with EvadeML that automated black-box search (genetic programming over semantics-preserving mutations) found evasive variants for 100% of tested PDF malware seeds against statistical classifiers, foreshadowing today's high-velocity mutation loops. Fang, Bindu, Gupta, and Kang `[59]` empirically showed that autonomous LLM agents equipped with tool-calling loops can autonomously exploit real one-day vulnerabilities—compressing reconnaissance, payload crafting, and iterative tool-call execution into **short-lived, "flash-and-vanish" bursts** that finish in seconds or milliseconds.

**Universal Linux endpoint accessibility.** Defending against autonomous AI adversaries cannot assume server-grade GPUs, cloud telemetry uploads, or enterprise NDR appliances. The defender's budget must execute *locally, offline-capable, and within the idle power envelope of a SteamOS handheld, aging laptop, or ARM SBC*—meaning **defensive compute per event must be orders of magnitude smaller than attacker inference + generation energy per attempt.** HearthAV's compute multipliers directly reverse the cost ratio in the defender's favor.

---

## Pitfalls & Contrary Evidence: Where Naive "Optimizations" Backfire

Empirical evidence across the literature explicitly falsifies several tempting engineering shortcuts. Each pitfall below represents a **hard constraint** on HearthAV's architecture:

| Naive Optimization | Why It Backfires (Mechanism) | Primary Evidence | Required Guardrail in HearthAV |
| :--- | :--- | :--- | :--- |
| **AVX-512 on short sporadic bursts** | Triggers license-based core frequency downclocking + hysteresis window, slowing down adjacent scalar code and raising energy per short task. | Downs `[53]`, Lemire `[54]`, Miyoshi et al. `[5]` | Gate AVX-512 strictly to sustained large-buffer scans (measured crossover); prefer AVX2 / SSE4.2 / SWAR for sporadic small inputs. |
| **`mtime`-only or path-based scan caching** | Sub-second writes, `utimensat` timestamp spoofing, symlink/rename swaps, and hardlink aliasing create TOCTOU blind spots and silently cache malware as clean. | Wei & Pu `[55]`, Jana & Shmatikov `[51]` | Key memoization on fd-pinned `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` + `fs-verity` `[14]` or LSM dirty-bit invalidation. |
| **Lossy early-exit cascades (e.g., heuristic skip)** | Even small per-stage FN rates ($0.5\text{–}2\%$) compound across stages and are systematically mined by adaptive/automated adversaries to leak stealth APTs. | Xu et al. `[60]`, Incer et al. `[39]`, Jana & Shmatikov `[51]` | Permit early exit *only* when proven exact ($S_k + U_{>k} < \tau \implies P(\mathrm{FN}\mid\mathrm{skip}) = 0$) or backed by zero-FN static filters `[27–29]`. |
| **Unbatched FFI crossings on tiny inputs (`< 256 B`)** | Python↔C (`ctypes`) marshaling, GIL release/acquire, and call-frame overhead exceed the work saved on tiny lines or short shell tokens, causing *net slowdown*. | Amdahl `[7]`, Horowitz `[1]` (call/control overhead) | Measure crossover empirically; batch lines/chunks across a single FFI boundary or keep tiny fast paths inline. |
| **Aggressive polling / spin-waiting (`SQPOLL`, tight timers)** | Keeps CPU cores out of deep package C-states (`PC8`/`PC10`), multiplying idle watts even when zero threats occur; destroys laptop/handheld battery life. | Le Sueur & Heiser `[3]`, Carroll & Heiser `[4]`, Barroso & Hölzle `[6]` | Default to `0 Hz` event-driven push-wake (`epoll`, `BPF_RB_NO_WAKEUP` watermark batching `[10]`); forbid idle spin loops on battery. |
| **Shared global flood/telemetry counters** | Multiple cores mutating counters inside the same `64 B` cache line trigger MESI coherence bouncing (false sharing), blowing up p99 tail latency during floods. | McKenney `[56]` | Align/pad hot structs to `64 B`, split hot/cold fields, and use per-CPU/per-core lock-free Space-Saving sketches `[33]` merged lazily. |
| **Loose regex / shortcut parsing for speed** | Backtracking regex risks $O(2^n)$ ReDoS stalls; ad-hoc fast parsers introduce differential views relative to Bash/ELF/archive loaders, creating evasion holes. | Cox `[24]`, Crosby & Wallach `[50]`, Jana & Shmatikov `[51]`, Sassaman et al. `[52]` | Use linear-time automata (Aho-Corasick/DFA/Hyperscan `[17, 20, 23]`) and enforce LangSec grammar parity between fast filter and full parser. |
| **Per-record synchronous `fsync` on routine logs** | Serializes writeback against NVMe/eMMC flush latency, multiplying SSD wear and capping audit throughput by orders of magnitude. | Pillai et al. `[16]`, Amdahl `[7]` | Use bounded group-commit WAL (e.g., 25 ms) for routine hash-chained logs while keeping immediate synchronous `fsync` for `R3`/`R4` critical events. |
| **Static AMFs without exact fallback verification** | Treating a positive Bloom/Xor/Binary-Fuse hit as conclusive provenance allows hash-colliding/false-positive malware to bypass scanning. | Bloom `[25]`, Graf & Lemire `[27, 28]` | Positive AMF hits *must* verify the full cryptographic digest in the sorted `mmap` table (AMFs are strictly negative-exact prefilters). |

---

## Pillar-to-HearthAV Subsystem Synthesis Matrix

| # | Scientific Pillar | Key Citations | Target HearthAV Subsystems & Live Modules | Primary Compute Multiplier | Zero-Efficacy-Loss Invariant |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Silicon Energy Physics & Roofline** | `[1–8]` | All subsystems; `offline_rescue/rescue_power_therm.py`, `monitoring/monitor.py`, `setup/setup_platform.py` | Data-movement minimization, race-to-halt into PC10, EDP-aware P/E-core scheduling, serial-fraction removal (cold import/compile elimination). | Identical detection semantics; energy saved only by eliminating redundant work and idle wakes, never by weakening active inspection depth. |
| **2** | **Linux Kernel, eBPF, XDP & Zero-Copy I/O** | `[9–16]` | `unified_core_bpf` (`core/bpf/{gate,self,sensor,wall_identity,wall_packets,wall_xdp,net_lsm}.bpf.c`, `core/bins/hearthd/`), `monitoring_response` (`mem_inspector.py`, `proc_inspect.py`), `audit_policy_integrity` (`ledger.py`, `guard.py`), `offline_boot_rescue` (`rescue_pipeline.py`) | `TASK_STORAGE`/`INODE_STORAGE` $O(1)$ maps, `BPF_RB_NO_WAKEUP` batching, XDP early drop, `PAGEMAP_SCAN` binary PTE walks, read-once `mmap` fan-out + `POSIX_FADV_DONTNEED`, `fs-verity`, 25 ms group-commit WAL. | Exact dirty-region recall parity; hash-chain tamper detection intact; immediate synchronous `fsync` retained for `R3`/`R4` events; zero dropped LSM policy decisions. |
| **3** | **SIMD/SWAR, Multi-Pattern Automata & Single-Pass** | `[17–24]` | `scanning_engines` (`hearthprobe*.py`, `hearthprobe_deep_stream.py`, `core/crates/hearth-probe/`), `bash_inspector` (`hearthshell_gate.py`, `hearthshell_lex.py`, `hearthshell_parser.py`) | Single-pass multi-pattern automata (Aho-Corasick / Wu-Manber / Hyperscan-style prefilters), branchless SIMD structural lexing (Stage-0/1 gate), `CLHASH` chunking, linear-time regex (no backtracking). | Exact match-set parity against rule corpus; LangSec grammar parity between fast-reject gate and full POSIX/Bash parser; ReDoS immunity. |
| **4** | **Compact Filters, Hashing & Exact Memoization** | `[25–33]` | `scanning_engines` (`scanner.py`, `scan_preflight.py`), `audit_policy_integrity` (`guard.py`, `self_identity.py`), `offline_boot_rescue` (`rescue_provenance.py`), `unified_core_bpf` (`core/crates/hearth-feed/`) | Binary Fuse / Xor / Ribbon static negative-exact prefilters + sorted `mmap` provenance table; BLAKE3 / SHA-NI chunked integrity hashing; SipHash keyed maps; Space-Saving heavy-hitter tracking. | `0.00%` FN divergence (AMF positive always exact-verified); fd-pinned `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` invalidation; HashDoS resistance. |
| **5** | **Info Theory, Change-Point & Exact Cascades** | `[34–43]` | `scanning_engines` (`hearthprobe_deep.py`, `hearthprobe_deep_rules.py`, `hearthprobe_deep_stream.py`), `monitoring_response` (`hearth_mesh.py`, `hearth_mesh_rules.py`), `unified_core_bpf` (`core/crates/hearth-fusion/src/mesh/{mod,efuse,voi}.rs`) | Fused single-pass histogram + Shannon/Rényi entropy + Friedman IoC + $O(n)$ PELT; exact monotone branch-and-bound early exit ($S_k + U_{>k} < \tau$); anytime-valid e-detectors; VoI probe gating; Subjective Logic $(b,d,u,a)$. | Strictly `P(FN | skip) = 0` relative to exhaustive evaluation; `0 B` PELT localization divergence; anytime-valid Type-I false-alarm control. |
| **6** | **Quantized/Sparse Edge ML & Event-Driven** | `[44–49]` | `hearth_immune` (`hearth_immune_ml.py`, `hearth_immune.py`), `monitoring_response` (`adaptive.py`), `scanning_engines` (`hearthprobe_ml.py`) | C11/INT8/FP32 kernelized sparse monotone NCP (CfC/LTC dynamics) & online autoencoder fitting in `< 4 KiB` L1d; Delta-LIF event-skipping on quiescent telemetry ticks. | Global monotonicity preserved; bit-exact or `< 1e-5` score parity vs live Python models; zero suppressed anomaly spikes under sudden state deltas. |
| **7** | **Adversarial Complexity, Side-Channels & Pitfalls** | `[50–56]` | All subsystems; `bash_inspector` (`hearthshell_parser.py`, `hearthshell_lex.py`), `unified_core_bpf` (`core/bpf/include/hearth_maps.h`, `wall.h`), `scanning_engines` (`hearthprobe_binary*.py`) | Worst-case linear-time bounds, LangSec parser alignment, AVX-512 hysteresis gating, fd-pinned TOCTOU-free caching, `64 B` cache-line padding & hot/cold struct splitting. | Zero differential evasion introduced by fast paths; `100%` stealth-signal retention during adversarial `100k+ ev/s` flood bursts; deterministic worst-case latency. |
| **8** | **Autonomous Malicious AI & Defense Economics** | `[57–60]` | System-wide architecture & threat model (`monitoring_response`, `unified_core_bpf`, `hearth_immune`, `offline_boot_rescue`, `desktop_ux`) | Reversing attacker-vs-defender joule/latency ratio across desktop, battery laptop, SteamOS handheld, and ARM SBC profiles; collapsing FlipIt dwell time via ultra-low-cost continuous sensing. | Sub-tool-call detection latency against flash-and-vanish LLM agent bursts; full offline operation on modest commodity Linux hardware without cloud offload. |

---

## Verified Bibliography (`[1]`–`[60]`)

### Pillar 1 — Silicon Energy Physics & Memory-Hierarchy Roofline

- `[1]` **Horowitz, M. (2014).** *Computing's Energy Problem (and what we can do about it).* IEEE International Solid-State Circuits Conference (ISSCC) Digest of Technical Papers, pp. 10–14.
- `[2]` **Williams, S., Waterman, A., & Patterson, D. (2009).** *Roofline: An Insightful Visual Performance Model for Multicore Architectures.* Communications of the ACM, 52(4), 65–76.
- `[3]` **Le Sueur, E., & Heiser, G. (2011).** *Slow Down or Sleep, that is the Question.* Proceedings of the 2011 USENIX Annual Technical Conference (USENIX ATC '11).
- `[4]` **Carroll, A., & Heiser, G. (2010).** *An Analysis of Power Consumption in a Smartphone.* Proceedings of the 2010 USENIX Annual Technical Conference (USENIX ATC '10).
- `[5]` **Miyoshi, A., Lefurgy, C., Van Hensbergen, E., Rajamony, R., & Rajkumar, R. (2002).** *Critical Power Slope: Understanding the Runtime Effects of Frequency Scaling.* Proceedings of the 16th International Conference on Supercomputing (ICS '02), ACM.
- `[6]` **Barroso, L. A., & Hölzle, U. (2007).** *The Case for Energy-Proportional Computing.* IEEE Computer, 40(12), 33–37.
- `[7]` **Amdahl, G. M. (1967).** *Validity of the Single Processor Approach to Achieving Large Scale Computing Capabilities.* AFIPS Conference Proceedings, Vol. 30 (Spring Joint Computer Conference), pp. 483–485.
- `[8]` **Gustafson, J. L. (1988).** *Reevaluating Amdahl's Law.* Communications of the ACM, 31(5), 532–533.

### Pillar 2 — Linux Kernel, eBPF Fast Paths, XDP & Zero-Copy I/O

- `[9]` **Høiland-Jørgensen, T., Brouer, J. D., Borkmann, D., Fastabend, J., Herbert, T., Ahern, D., & Miller, D. S. (2018).** *The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel.* Proceedings of the 14th International Conference on emerging Networking EXperiments and Technologies (CoNEXT '18), ACM, pp. 54–66.
- `[10]` **Linux Kernel Organization (2020–).** *BPF Ring Buffer (`BPF_MAP_TYPE_RINGBUF`, `BPF_RB_NO_WAKEUP`, introduced in Linux 5.8).* The Linux Kernel Documentation (`Documentation/bpf/ringbuf.rst`).
- `[11]` **Linux Kernel Organization (2020–).** *BPF Local Storage (`BPF_MAP_TYPE_INODE_STORAGE`, Linux 5.10; `BPF_MAP_TYPE_TASK_STORAGE`, Linux 5.11).* The Linux Kernel Documentation (BPF Map Types & Helpers).
- `[12]` **Axboe, J. (2019).** *Efficient IO with io_uring.* Linux Kernel Technical Whitepaper (`kernel.dk/io_uring.pdf`).
- `[13]` **Linux Kernel Organization & man-pages Project (2023–).** *`ioctl_pagemap_scan(2)` — inspect and manage page table entry flags on `/proc/[pid]/pagemap` (`PAGEMAP_SCAN`, introduced in Linux 6.7).*
- `[14]` **Linux Kernel Organization (2019–).** *fs-verity: read-only file-based authenticity protection (introduced in Linux 5.4).* The Linux Kernel Documentation (`Documentation/filesystems/fsverity.rst`).
- `[15]` **IEEE & The Open Group (2018).** *IEEE Std 1003.1-2017 (POSIX.1-2017) — `posix_fadvise()` / `POSIX_FADV_DONTNEED`.* Standard for Information Technology — Portable Operating System Interface (POSIX).
- `[16]` **Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2014).** *All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications.* Proceedings of the 11th USENIX Symposium on Operating Systems Design and Implementation (OSDI '14).

### Pillar 3 — SIMD/SWAR Parsing, Multi-Pattern Automata & Single-Pass Scanning

- `[17]` **Aho, A. V., & Corasick, M. J. (1975).** *Efficient String Matching: An Aid to Bibliographic Search.* Communications of the ACM, 18(6), 333–340.
- `[18]` **Commentz-Walter, B. (1979).** *A String Matching Algorithm Fast on the Average.* Proceedings of the 6th International Colloquium on Automata, Languages, and Programming (ICALP 1979), LNCS Vol. 71, Springer, pp. 118–132.
- `[19]` **Wu, S., & Manber, U. (1994).** *A Fast Algorithm for Multi-Pattern Searching.* Technical Report TR94-17, Department of Computer Science, University of Arizona.
- `[20]` **Wang, X., Hong, Y., Chang, H., Park, K., Langdale, G., Hu, J., & Zhu, H. (2019).** *Hyperscan: A Fast Multi-pattern Regex Matcher for Modern CPUs.* Proceedings of the 16th USENIX Symposium on Networked Systems Design and Implementation (NSDI '19).
- `[21]` **Langdale, G., & Lemire, D. (2019).** *Parsing Gigabytes of JSON per Second.* The VLDB Journal, 28(6), 941–960.
- `[22]` **Lemire, D., & Kaser, O. (2016).** *Faster 64-bit Universal Hashing Using Carry-Less Multiplications.* Journal of Cryptographic Engineering, 6(3), 171–185. DOI: `10.1007/s13389-015-0110-5`.
- `[23]` **Thompson, K. (1968).** *Programming Techniques: Regular Expression Search Algorithm.* Communications of the ACM, 11(6), 419–422.
- `[24]` **Cox, R. (2007).** *Regular Expression Matching Can Be Simple And Fast (but is slow in Java, Perl, PHP, Python, Ruby, ...).* Technical article (`swtch.com/~rsc/regexp/regexp1.html`).

### Pillar 4 — Compact Filters, Cryptographic Hashing & Exact Memoization

- `[25]` **Bloom, B. H. (1970).** *Space/Time Trade-offs in Hash Coding with Allowable Errors.* Communications of the ACM, 13(7), 422–426.
- `[26]` **Fan, B., Andersen, D. G., Kaminsky, M., & Mitzenmacher, M. D. (2014).** *Cuckoo Filter: Practically Better Than Bloom.* Proceedings of the 10th ACM International on Conference on emerging Networking EXperiments and Technologies (CoNEXT '14), pp. 75–88.
- `[27]` **Graf, T. M., & Lemire, D. (2020).** *Xor Filters: Faster and Smaller Than Bloom and Cuckoo Filters.* ACM Journal of Experimental Algorithmics (JEA), 25, Article 27, pp. 1–16. DOI: `10.1145/3376122`.
- `[28]` **Graf, T. M., & Lemire, D. (2022).** *Binary Fuse Filters: Fast and Smaller Than Xor Filters.* ACM Journal of Experimental Algorithmics (JEA), 27, Article 1.5, pp. 1–15. DOI: `10.1145/3510449`.
- `[29]` **Dillinger, P. C., & Walzer, S. (2021).** *Ribbon Filter: Practically Smaller than Bloom and Xor.* arXiv:2103.02515.
- `[30]` **O'Connor, J., Aumasson, J.-P., Neves, S., & Wilcox-O'Hearn, Z. (2020).** *BLAKE3: Fast Cryptographic Hashing.* Cryptographic specification.
- `[31]` **Aumasson, J.-P., & Bernstein, D. J. (2012).** *SipHash: A Fast Short-Input PRF.* Progress in Cryptology — INDOCRYPT 2012, LNCS Vol. 7668, Springer, pp. 489–508.
- `[32]` **National Institute of Standards and Technology (NIST) (2015).** *FIPS PUB 180-4: Secure Hash Standard (SHS).* U.S. Department of Commerce (August 2015 revision).
- `[33]` **Metwally, A., Agrawal, D., & El Abbadi, A. (2005).** *Efficient Computation of Frequent and Top-k Elements in Data Streams.* Proceedings of the 10th International Conference on Database Theory (ICDT 2005), LNCS Vol. 3364, Springer, pp. 398–412.

### Pillar 5 — Streaming Information Theory, Change-Point Detection & Exact Cascades

- `[34]` **Shannon, C. E. (1948).** *A Mathematical Theory of Communication.* The Bell System Technical Journal, 27(3), 379–423 & 27(4), 623–656.
- `[35]` **Rényi, A. (1961).** *On Measures of Entropy and Information.* Proceedings of the Fourth Berkeley Symposium on Mathematical Statistics and Probability, Vol. 1, pp. 547–561.
- `[36]` **Friedman, W. F. (1922).** *The Index of Coincidence and Its Applications in Cryptography.* Riverbank Publication No. 22, Riverbank Laboratories, Geneva, IL.
- `[37]` **Killick, R., Fearnhead, P., & Eckley, I. A. (2012).** *Optimal Detection of Changepoints With a Linear Computational Cost.* Journal of the American Statistical Association (JASA), 107(500), 1590–1598.
- `[38]` **Viola, P., & Jones, M. (2001).** *Rapid Object Detection using a Boosted Cascade of Simple Features.* Proceedings of the 2001 IEEE Computer Society Conference on Computer Vision and Pattern Recognition (CVPR 2001), Vol. 1, pp. I-511–I-518.
- `[39]` **Incer, I., Theodorides, M., Afroz, S., & Wagner, D. (2018).** *Adversarially Robust Malware Detection Using Monotonic Classification.* Proceedings of the 4th ACM International Workshop on Security and Privacy Analytics (IWSPA '18), pp. 54–63. DOI: `10.1145/3180445.3180449`.
- `[40]` **Vovk, V., & Wang, R. (2021).** *E-values: Calibration, combination and applications.* The Annals of Statistics, 49(3), 1736–1754.
- `[41]` **Shin, J., Ramdas, A., & Rinaldo, A. (2023).** *E-detectors: A Nonparametric Framework for Sequential Change Detection.* The New England Journal of Statistics in Data Science (initially posted on arXiv, 2022).
- `[42]` **Howard, R. A. (1966).** *Information Value Theory.* IEEE Transactions on Systems Science and Cybernetics, SSC-2(1), 22–26.
- `[43]` **Jøsang, A. (2016).** *Subjective Logic: A Formalism for Reasoning Under Uncertainty.* Springer.

### Pillar 6 — Ultra-Low-Power Quantized/Sparse Edge ML & Event-Driven Computing

- `[44]` **Hasani, R., Lechner, M., Amini, A., Rus, D., & Grosu, R. (2021).** *Liquid Time-constant Networks.* Proceedings of the 35th AAAI Conference on Artificial Intelligence (AAAI-21), pp. 7657–7666. DOI: `10.1609/aaai.v35i9.16936`.
- `[45]` **Hasani, R., Lechner, M., Amini, A., Liebenwein, L., Ray, A., Tschaikowski, M., Teschl, G., & Rus, D. (2022).** *Closed-form continuous-time neural networks.* Nature Machine Intelligence.
- `[46]` **Lechner, M., Hasani, R., Amini, A., Henzinger, T. A., Rus, D., & Grosu, R. (2020).** *Neural circuit policies enabling auditable autonomy.* Nature Machine Intelligence, 2(10), 642–652.
- `[47]` **Sze, V., Chen, Y.-H., Yang, T.-J., & Emer, J. S. (2017).** *Efficient Processing of Deep Neural Networks: A Tutorial and Survey.* Proceedings of the IEEE, 105(12), 2295–2329. DOI: `10.1109/JPROC.2017.2761740`.
- `[48]` **Jacob, B., Kligys, S., Chen, B., Zhu, M., Tang, M., Howard, A., Adam, H., & Kalenichenko, D. (2018).** *Quantization and Training of Neural Networks for Efficient Integer-Arithmetic-Only Inference.* Proceedings of the IEEE Conference on Computer Vision and Pattern Recognition (CVPR 2018), pp. 2704–2713.
- `[49]` **Gao, C., Neil, D., Ceolini, E., Liu, S.-C., & Delbruck, T. (2018).** *DeltaRNN: A Power-Efficient Recurrent Neural Network Accelerator.* Proceedings of the 2018 ACM/SIGDA International Symposium on Field-Programmable Gate Arrays (FPGA '18).

### Pillar 7 — Adversarial Complexity Attacks, Side-Channels & Pitfalls

- `[50]` **Crosby, S. A., & Wallach, D. S. (2003).** *Denial of Service via Algorithmic Complexity Attacks.* Proceedings of the 12th USENIX Security Symposium (USENIX Security '03), pp. 29–44.
- `[51]` **Jana, S., & Shmatikov, V. (2012).** *Abusing File Processing in Malware Detectors for Fun and Profit.* Proceedings of the 2012 IEEE Symposium on Security and Privacy (S&P 2012), pp. 80–94.
- `[52]` **Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013).** *Security Applications of Formal Language Theory.* IEEE Systems Journal, 7(3), 489–500. DOI: `10.1109/JSYST.2012.2222000`.
- `[53]` **Downs, T. (2020).** *Gathering Intel on Intel AVX-512 Transitions* & *Ice Lake AVX-512 Downclocking.* Empirical microarchitectural benchmark studies (*Performance Matters*, Jan & Aug 2020).
- `[54]` **Lemire, D. (2018).** *AVX-512: when and how to use these new instructions.* Empirical benchmark analysis (Sept 2018).
- `[55]` **Wei, J., & Pu, C. (2005).** *TOCTTOU Vulnerabilities in UNIX-Style File Systems: An Anatomical Study.* Proceedings of the 4th USENIX Conference on File and Storage Technologies (FAST '05).
- `[56]` **McKenney, P. E. (2023).** *Is Parallel Programming Hard, And, If So, What Can You Do About It?* Open-source textbook (kernel.org / arXiv, 2023 edition).

### Pillar 8 — Autonomous Malicious AI & Asymmetric Endpoint Defense Economics

- `[57]` **Anderson, R. (2001).** *Why Information Security is Hard—An Economic Perspective.* Proceedings of the 17th Annual Computer Security Applications Conference (ACSAC '01), IEEE Computer Society, pp. 358–365.
- `[58]` **van Dijk, M., Juels, A., Oprea, A., & Rivest, R. L. (2013).** *FlipIt: The Game of "Stealthy Takeover".* Journal of Cryptology, 26(4), 655–713. DOI: `10.1007/s00145-012-9134-5`.
- `[59]` **Fang, R., Bindu, R., Gupta, A., & Kang, D. (2024).** *LLM Agents can Autonomously Exploit One-day Vulnerabilities.* arXiv:2404.08144.
- `[60]` **Xu, W., Qi, Y., & Evans, D. (2016).** *Automatically Evading Classifiers: A Case Study on PDF Malware Classifiers.* Proceedings of the 2016 Network and Distributed System Security Symposium (NDSS 2016).
