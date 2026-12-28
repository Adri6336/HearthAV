# HearthAV Compute Multipliers: Deep Scientific Research & Zero-Loss Efficiency Proposals (`compute_multipliers_v1`)

- **Date:** December 27, 2026
- **Status:** Complete Pre-Implementation Scientific Research & Adversarial Audit (`0` edits inside `HearthAV/`)
- **Host Measurement Platform:** Linux `7.2.15-76070215-generic` `x86_64`, Intel Core i5-11600K (6C/12T; L1d `48 KiB`/core, L2 `512 KiB`/core, L3 `12 MiB`; `sse4_2`, `avx2`, `avx512f/bw/dq/vl/ifma/vbmi/vbmi2/vnni/bitalg/vpopcntdq`, `aes`, `vaes`, `sha_ni`, `pclmulqdq`, `vpclmulqdq`, `gfni`; `scaling_governor=powersave`, **`scaling_max_freq=3900000 kHz`** — turbo locked at base `3.90 GHz`), Python `3.10.12`, `gcc 11.4.0`, **no `rustc`** on host (Rust workspace audited statically; C11/SIMD/pthread kernels compiled in ephemeral `/tmp` directories and deleted after benchmarking).
- **Ethical & Safety Hygiene:** 100% benign synthetic fixtures (RFC 2606 `*.example`, RFC 5737 `TEST-NET` IPs, zero EICAR, zero malware execution) plus read-only inspection of system metadata (`/var/lib/dpkg/info/*.md5sums`, `/proc/self/*`, small `/usr/bin` ELF sample).

---

## 1. Executive Summary & Ethical Mandate

Linux users can no longer rely on "the Linux advantage" alone against **autonomous, tool-calling malicious AI** and machine-speed living-off-the-land attacks. Yet an antivirus that burns laptop batteries, stalls developer builds, hogs gigabytes of RAM, or degrades older/handheld/ARM Linux hardware gets disabled—turning theoretical security into **zero real protection**.

This research program—executed by a 6-agent swarm across empirical baseline profiling (`exp1`), kernel/IPC/I/O microbenchmarks (`exp2`), C11/SIMD single-pass scanning (`exp3`), exact monotone cascades, Edge-ML & cache-line flood sketching (`exp4`), a 60-citation literature synthesis ([`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)), and an independent Law 4/6 adversarial falsification audit (`exp5`)—establishes a single overarching result:

> **Across every stage of HearthAV (startup, eBPF kernel hooks, `/proc`/memory inspection, static/deep file scanning, HearthShell clipboard gating, WAL/provenance I/O, Edge-ML, and multi-core flood defense), compute multipliers of `10×` to `4,346×` are empirically achievable with strictly `0.00%` efficacy loss—provided we enforce airtight mathematical and adversarial invariants and ruthlessly reject shortcuts that trade security for speed.**

### Headline Discoveries

- **Measured Multipliers (Verified Zero-Loss):**
  - **Idle Battery Wakeup Energy (`CM-04`, Le Sueur–Heiser model):** **`330.0×` reduction** (`59.40 → 0.18 J/hr` @ `3.0 mJ/wake`) moving from verified live coalesced `5.5 Hz` polling (incl. `4.0 Hz` `analysis.rs:172` and `behavior.py:689`) to a `60 s` watchdog / `0 Hz` event-driven push-wake.
  - **OS Provenance Cold Start (`CM-07`, real 337,683-entry `/var/lib/dpkg` DB):** **`4,346.2×` faster open** (`429.64 → 0.099 ms`), **`1,287×` lower RSS** (`77.23 → 0.06 MiB`), **`9.69×` end-to-end** (open + 10k queries), **`100.0%` `mincore` eviction** (`4,096 → 0` pages), **`0.00%` FN/FP divergence**.
  - **Live Memory Inspection (`CM-05`, Linux 7.2.15 `PAGEMAP_SCAN`):** **`18.40×` faster** than `/proc/self/smaps` (`22.91` vs `421.66 µs`; `768 B` vs `94,030 B`) with `1.0000` dirty-page recall; **`14.68×`** across all 21 exec VMAs; **`28.79×`** Tier-00 delta `/proc` sweep.
  - **Audit WAL Durability (`CM-08`, SQLite `synchronous=FULL`):** **`17.86×` fewer SSD syncs** on mixed 95/5 `R3+` bursts (`250 → 14` commits, `2,662.2` vs `231.1 ops/s`; **`250.0×`** on pure routine bursts) while keeping immediate synchronous `fsync` for `R3+`/tamper/policy rows.
  - **Stage-2 ACG Prefiltering (`CM-09`, 149 unique anchors / 161 rules):** **`202.40×`** vs full sequential live regexes (`2,777.84 → 13.73 ms`), **`7.54×`** vs live Python `anchor in txt_low` (`30.87×` on benign docs), **`0` mismatches** across 80 docs (`1.50 MiB`).
  - **Fused Info-Theory & Friedman IoC (`CM-10`, 64 KiB / 8 KiB):** **`368.44×`** fused suite (`23.147 ms → 62.82 µs`), **`2.965 GiB/s`** 4-way histogram, **`1,796.55×`** 63-lag IoC (`65.50 GiB/s` effective), **`1.243e-14`** max absolute error.
  - **Exact Monotone Cascades (`CM-13`, `OP-eFuse v2`):** **`96.32%`** cost-weighted reduction (`94.99%` stage skip, `0.40/8` avg stages) on 95/4/1 mixed traffic with **`0 FN / 0 FP`**.
  - **Tiny L1d Edge-ML Kernels (`CM-15`, `1,661 B` total working set):** Portable C11 scalar CSR **`38.52×`** vs Py `_liquid_step` (**`81.88×`** vs active `observe()`, **`209.40×`** w/ Delta-LIF, `8.0e-8` max err); `adaptive.py` FP32 scalar **`114.43×`** vs fwd (**`394.98×`** vs train `observe()`, `2.89e-8` max err); **`0/200`** boundary decision flips.
  - **Cache-Line-Isolated Flood Defense (`CM-16`, `64 B` alignment + keyed `ShadowSketch`):** **`23.57×` `p99` speedup at 6 cores** (`4,030 → 171 ns`, `45.90 Mops/s`), **`61.28×` at 12 threads** (`68.50 Mops/s`), **`7.94×`** on `rate_bucket` contention, **`100.0%` stealth retention** (`2/2` vs `0/2` for bare Space-Saving).
- **Four Real Live-Code Defects & Pitfalls Uncovered by Wave 2 Red-Team (`exp5`):**
  1. **Live Python PELT over-pruning bug (`hearthprobe_deep_stream.py:272`):** Writes `c <= best_cost` (missing `+ penalty`), causing **`182/200` (`91.0%`) mismatches vs exact DP** (Rust `pelt.rs:112` IS exact!).
  2. **Live `hearthshell_gate.py:175` `\x00` fail-open hazard:** Returns `is_cli=False, vetoes=["unreviewable"]` on embedded NUL bytes; fast-paths MUST emit an explicit `UNREVIEWABLE` / `FAIL_CLOSED` sentinel.
  3. **Proven `HearthImmune` fast-reflex decay counterexample (`13` violations):** Naive `z_hi`-only substitution breaks monotonicity on decaying hot units (unit 4: `0.161938 > 0.159318`); two-endpoint checking `[z_lo, z_hi]` yields **`0` violations**.
  4. **Seven empirically rejected "optimizations":** `mtime_sec`-only caching (`4/4` bypasses), unoverlapped chunked AC (`73/73` misses), ASCII-only SIMD lowercase (`9/10` bypasses), literal-only prefilter (`61/180` strictly literal-less live ACG regexes), 1-byte Teddy (`98.13%` hit density), `BLAKE2b` replacing `SHA-256` on `sha_ni` CPUs (`2.11×` *slower*), and dense AVX2/AVX-512-VNNI INT8 for sparse `HearthImmune` (`slower`, `2.2×` larger, `0.0255` err, **`95–100/200` boundary flips**).

---

## 2. Unified Physical & Mathematical Foundation

1. **Silicon Energy Hierarchy (Horowitz ISSCC 2014 `[1]`, Le Sueur & Heiser USENIX ATC 2011 `[3]`):** Off-chip DRAM access (`~640 pJ`) and package wakeups (`PC10 → C0`, `1.5–5.0 mJ`) dwarf ALU operations (`0.1–3.7 pJ`) by `3–9` orders of magnitude. Therefore, compute multipliers are prioritized strictly as: **(1) eliminate work** (`0 Hz` idle, exact memoization, exact branch-and-bound), **(2) eliminate I/O & DRAM passes** (read-once, `mmap`, `PAGEMAP_SCAN`, single-pass fusion), **(3) eliminate serial/lock/IPC ceilings** (persistent daemons, `64 B` per-core sharding, group-commit WAL), and **(4) apply SIMD/native scalar kernels** only to the surviving hot loops.
2. **Roofline & Amdahl Composition (`[2, 7, 8]`):** Compressing one stage `100×` barely helps if a serial `95%` neighbor dominates—demonstrated directly in `exp3C` (serial byte-at-a-time Aho-Corasick consumed **`95.0%`** of 64 MiB streaming, capping speedup at `2.50×` until replaced) and `exp3D` (un-accelerated `4.0%` YAML/CSS pinned hybrid HearthShell `p99` at `3.00×` despite `131.55×` native `p99`).
3. **Zero-Efficacy-Loss Invariance Theorem (`[39–43]`):** A compute multiplier $M$ transforming stage pipeline $P$ into $M(P)$ is admissible **iff** for every adversarial input $x$ in the valid domain (including boundary-split, non-ASCII, NUL-bearing, `utime`-spoofed, and decaying-state inputs):
   $$D(M(P)(x)) = D(P(x)) \quad \text{or} \quad \big(P(\mathrm{FN} \mid \text{skip}) = 0 \;\land\; \mathrm{FPR}(M(P)) \le \mathrm{FPR}(P)\big).$$
   For monotone score functions $f$ with certified unevaluated stage bounds $[z^{\text{lo}}, z^{\text{hi}}]$, skipping Stages $k+1..K$ whenever $U_k < \tau \lor G_k^{\text{hi}} < m$ guarantees strictly zero false negatives.
4. **Malicious-AI vs. Defender Compute Asymmetry (`exp4`):** Grounded in measured `exp4` latencies (`402.74 µs → 9.44 µs` base event cost, **`42.66×`** E2E, **`631.98×`** ML-only), an autonomous LLM-driven attacker burning `1.5–3.0 J` per 20-event turn faces a **`441×–2,534×` defender energy advantage** across desktop, ultrabook, SteamOS handheld, and ARM SBC profiles. Conversely, scripted non-LLM mutation loops (`500 µJ`) *invert* the ratio (`2.37×–6.80×` against the defender) if allowed past kernel/eBPF gating—mathematically proving why eBPF fast-path filtering and `CM-16` flood backpressure must sit in front of userspace ML.

---

## 3. Live System Baseline Audit Summary (`exp1`)

Full telemetry and `cProfile` breakdown live in [`SYSTEM_COMPUTE_AUDIT.md`](SYSTEM_COMPUTE_AUDIT.md) and [`reports/exp1_results.json`](reports/exp1_results.json).

- **Codebase Scale:** Python runtime `164` files / `146,182` LOC (`1,092` AST `re.compile()` + `510` inline `re.*`, `86` `subprocess` sites, `123` timer/poll sites); Rust workspace `221` files / `155,273` LOC (`201` timer/poll hits); C11 native `8,272` LOC; confinement C `5,961` LOC; eBPF `core/` `4,790` LOC + `confinement/` `1,834` LOC (`116` `SEC()` hooks, **`12` active `core/bpf/`-only multi-program LSM overlaps**); `32,790` Python LOC mirroring `~83,477` Rust LOC across 5 domains.
- **Cold-Start Tax:** Empty CPython takes `17.58 ms` (`9.9 MiB` `VmRSS`), whereas `hearthshell_sandbox_worker+preload` takes **`202.71 ms`** (`ΔVmRSS = 16.2 MiB`, `852` `re.compile()`), `monitor` **`169.92 ms`** (`Δ18.2 MiB`, `534`), `proc_inspect` **`156.45 ms`** (`Δ14.3 MiB`, `692` — eagerly imports `hearthprobe`!), and `hearthprobe` **`98.48 ms`** (`Δ10.1 MiB`, `483`).
- **Regex Dominance:** Within-run `re.compile()` share hits **`92.4%`** (`hearthshell_gate_rules`), **`92.1%`** (`hearthshell_powershell_rules`), **`88.9%`** (`hearthprobe_acg_rules`), and **`78.2%`** (`hearthshell_polyglot_rules`). In `hearthprobe.scan_bytes`, benign `64 KiB` shell scripts run at **`2.23 MiB/s`** (`38×` slower than `81.64 MiB/s` high-entropy binary blobs), with `re.Pattern.{search,sub}` + `Match.group` consuming **`40.9%`** of `cProfile` `tottime`.
- **Hourly Modeled Active-Desktop Energy (`146.83 J/hr` total, `H2`):** Top 5 bottlenecks = **`136.70 J/hr` (`93.1%`)**: B2 cold spawn & Py↔Rust duplication `66.73 J/hr` (`45.4%`), B5 pure-Py ML/crypto `23.61 J/hr` (`16.1%`), B4 repeated disk/`/proc` `23.12 J/hr` (`15.7%`), B1 multi-pass Py regex `14.24 J/hr` (`9.7%`), B3 `1 Hz` poll wakeups `9.00 J/hr` (`6.1%`), plus bare CPython startup `10.13 J/hr` (`6.9%`).

---

## 4. Complete Falsifiable Hypothesis Ledger (`H1`–`H14`)

Following HearthAV Laws 1–5, every hypothesis was pre-registered with an explicit `H0` and numeric gate. **Tally: `10 ACCEPTED`, `4 REVISED`, `0` hidden failures.**

| ID | Exp | Domain | Acceptance Gate | Exact Measured Result (`exp{1..5}_results.json`) | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: |
| **`H1`** | `exp1` | Cold-start import & regex | `>=40%` latency AND `>=15 MiB` `ΔVmRSS` | Latency: `hearthprobe` **`79.8%`**, `worker+preload` **`91.6%`** (PASS). `ΔVmRSS`: `worker+preload` **`16.24 MiB`** (PASS), `hearthprobe` **`10.08 MiB`** (`<15 MiB`). | **`REVISED`** |
| **`H2`** | `exp1` | Top-5 bottleneck share | `>=70%` of modeled `J/hr` | **`93.1%`** (`136.70 / 146.83 J/hr`; `92.7%` active-only); `40.9%` direct `cProfile` regex `tottime`. | **`ACCEPTED`** |
| **`H3`** | `exp2` | Read-once + `mmap` prov. | `>=5×` speedup, `>=90%` eviction, `0.00%` div | Provenance cold open **`4,346.2×`**, E2E **`9.69×`**, `mincore` **`100.0%`**, **`0.00%`** div. Warm-cache read-once `mmap`: `0.97×` (Py) / `1.63×` (C11). | **`REVISED`** |
| **`H4`** | `exp2` | WAL batch + `0 Hz` wake | `>=10×` syncs, `>=15×` wakeup energy | Mixed 95/5 `R3+` WAL: **`17.86×`** (`250→14`; pure routine **`250.0×`**), chain valid + tamper detected. Wakeups (`5.5 Hz→60 s`): **`330.0×`** (`59.4→0.18 J/hr`). | **`ACCEPTED`** |
| **`H5`** | `exp2` | `PAGEMAP_SCAN` + delta `/proc` | `>=4×` speedup, `100%` recall | `PAGEMAP_SCAN` **`18.40×`** vs `smaps` (`22.91` vs `421.66 µs`), **`1.0000`** recall; 21 exec VMAs **`14.68×`**; delta `/proc` **`28.79×`**. *(Note: Py linear `pagemap` `0.66×`!)* | **`ACCEPTED`** |
| **`H6`** | `exp3` | ACG literal prefilter | `>=4×` speedup, `100%` parity | **`202.40×`** vs full seq (`2,777.84→13.73 ms`), **`7.54×`** vs Py anchor (`30.87×` benign), **`0` mismatches** (80 docs). | **`ACCEPTED`** |
| **`H7`** | `exp3` | Fused info-theory + PELT | `>=30×`, `>=1 GiB/s`, `<1e-6`, `0 B` | Fused 64 KiB **`368.44×`**, hist **`2.965 GiB/s`**, IoC **`1,796.55×`**, err **`1.243e-14`**, `0 B` div. 64 MiB w/ serial AC: **`2.50×`** (no serial AC: **`50.17×` / `12.10×`**). | **`REVISED`** |
| **`H8`** | `exp3` | HearthShell C11 gate | `>=10×` `p99`, `0` misc | `96.0%` rejected (`0/0` errors), `p50` **`62.15×`**, native `p99` **`131.55×`**. Hybrid `p99` **`3.00×`** (`41.83 µs`) pinned by `4.0%` YAML/CSS. | **`REVISED`** |
| **`H9`** | `exp4` | Exact monotone cascades | `>=60%` cost cut, `0` FN | **`96.32%`** (95/4/1), **`86.78%`** (80/15/5), **`61.51%`** (50/25/25), **`0 FN / 0 FP`** across all proofs. *(Loose cap-only drops to `49.04%`.)* | **`ACCEPTED`** |
| **`H10`** | `exp4` | C11/SIMD Edge-ML L1d | `>=25×`, `<4 KiB`, `<1e-5` | HIM CSR scalar **`38.52×` / `81.88×`** (`8.0e-8`), AE FP32 **`114.43×` / `394.98×`** (`2.89e-8`), **`1,661 B`** L1d. *(Dense INT8 slower + `0.0255` err!)* | **`ACCEPTED`** |
| **`H11`** | `exp4` | `64 B` per-core sketching | `>=3×` `p99`, `100%` stealth | 6C **`23.57×`** vs mutex / **`3.05×`** vs atomic-packed (`171 ns`); 12T **`61.28×`** vs mutex; `ShadowSketch` **`100.0%`** stealth (bare SS `0.0%`). | **`ACCEPTED`** |
| **`H12`** | `exp5` | Naive shortcut bypasses | `>=1` bypass per naive class | `4/4` cache (`utime`/sub-sec/swap/reuse), `73/73` chunk split, `9/10` ASCII-lower, `4/9` literal-less (`61/180` strictly literal-less). Naive variants **`REJECTED`**. | **`ACCEPTED`** |
| **`H13`** | `exp5` | Hardened zero-loss parity | `0` FN, `0` FP regressions | `0/73` chunk, `0/10` Unicode, `9/9` literal-less, `0` TOCTOU/FIFO, `8.956e-16` exact LUT err, `0/200` FP32 flips, `0` 2-endpt decay violations. *(2 live-code defects flagged!)* | **`ACCEPTED`** |
| **`H14`** | `exp5` | Worst-case C-DoS bounds | `<=1.25×` baseline, bounded | 64 KiB hit-storm **`0.9934×`** (`105.711` vs `106.408 ms`), ReDoS max `4.766 ms`, keyed SipHash `1,562` vs `50,000` FNV-1a collisions; PELT caveat: pin `s=0`! | **`ACCEPTED`** |

---

## 5. Master Catalog of Ranked Compute Multipliers (`CM-01`–`CM-16`)

Full invariant audit and adversarial evidence live in [`ADVERSARIAL_EFFICACY_AUDIT.md`](ADVERSARIAL_EFFICACY_AUDIT.md). **Summary: `10 ACCEPTED`, `4 REVISED`, `2 REJECTED`.**

| ID | Stage | Target Modules (`HearthAV/`) | Multiplier Mechanism | Measured Gain | Audit Verdict |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`CM-01`** | Startup | `proc_inspect.py:30-31`, `hearthprobe_acg_rules.py`, `hearthshell_*_rules.py` | Lazy per-stage regex compile + defer `hearthprobe` import in `proc_inspect` | `98–203 ms` (`80–92%` CLI latency) | **`ACCEPTED`** |
| **`CM-02`** | Arch | `hearthprobe*.py` ↔ `hearth-probe`, `hearth_mesh*.py` ↔ `hearth-fusion` | Collapse `32,790` mirrored Py LOC to single authoritative Rust daemon | `66.73 J/hr` B2 bucket | **`ACCEPTED`** |
| **`CM-03`** | eBPF | `core/bpf/{gate,self,wall_identity,net_lsm}.bpf.c`, `hearth_maps.h` | Consolidate 12 overlapping LSM hooks + `TASK_STORAGE`/`INODE_STORAGE` | 2–3× fewer dispatches; O(1) lookup | **`ACCEPTED`** |
| **`CM-04`** | Power | `sensor.bpf.c:227-251`, `wall_packets.bpf.c:165-179`, `analysis.rs:172`, `behavior.py:689` | `BPF_RB_NO_WAKEUP` on AC (`16 KiB`/`25 ms`) + `0 Hz`/`60 s` watchdog | **`330.0×`** idle wakeup energy | **`ACCEPTED`** |
| **`CM-05`** | Mem | `mem_inspector.py:145-201`, `proc_inspect.py:412-507` | `PAGEMAP_SCAN` ioctl (`<6.7` linear fallback) + Tier-00 delta `/proc` | **`18.40×`** / **`28.79×`** | **`ACCEPTED`** |
| **`CM-06`** | Cache | *(naive shortcut — DO NOT BUILD)* | Naive `(path, mtime_sec, size)` scan memoization | *`4/4` bypasses proven* | **`REJECTED`** |
| **`CM-07`** | I/O | `rescue_provenance.py`, `rescue_pipeline.py`, `guard.py` | fd-pinned `(dev,ino,ctime_ns,mtime_ns,size,epoch)` + `mmap` `XorFilter8` + exact bsearch + `FADV_DONTNEED` | **`4,346.2×`** open, **`9.69×`** E2E, **`100%`** evict | **`ACCEPTED`** |
| **`CM-08`** | Ledger | `hearth-ledger/src/lib.rs:145-236`, `guard.py` | `25 ms` group-commit WAL (sync `R3+` bypass) + keep `SHA-256` (`sha_ni`) | **`17.86×`–`250×`** fewer syncs; `1.465 GB/s` | **`ACCEPTED`** |
| **`CM-09`** | Scan | `hearthprobe_acg.py`, `hearth-probe/src/stage2/` | Overlapped C11/Rust AC bitmask + `!isascii()` + `61/180` literal-less fallback | **`202.40×`** seq / **`7.54×`** Py | **`REVISED`** |
| **`CM-10`** | Info | `hearthprobe_deep_rules.py`, `infotheory.rs` | Fused 4-way hist + exact `c·log2(c)` LUT + AVX2/gated AVX-512BW IoC | **`368.44×`** fused / **`1,796.55×`** IoC | **`REVISED`** |
| **`CM-11`** | Stream | `hearthprobe_deep_stream.py:272`, `deep/{pelt,stream}.rs` | Fix `+ penalty` bug + pin `s=0`/sparse checkpoints + SIMD multi-literal prefilter | **`50.17×`** / **`12.10×`** w/o serial AC | **`REVISED`** |
| **`CM-12`** | Shell | `hs_lex_core.c`, `hearthshell_gate.py:175` | Smuggling-guarded C11 gate (`N>=64` batch) + YAML/CSS + `UNREVIEWABLE` `\x00` sentinel | **`62.15×`** `p50` / **`131.55×`** native `p99` | **`REVISED`** |
| **`CM-13`** | Cascade | `hearth-fusion/src/mesh/{efuse,voi}.rs`, `hearthprobe_ml.py` | Cost-ordered `OP-eFuse` B&B + tight pre-screens + `u_min<0.65` guard | **`96.32%`** cost cut, **`0` FN** | **`ACCEPTED`** |
| **`CM-14`** | ML-Q | *(dense INT8/INT16 shortcut — DO NOT BUILD)* | Dense AVX2/VNNI INT8 HIM + INT16 Q12 `adaptive.py` | *slower, `95–100/200` flips* | **`REJECTED`** |
| **`CM-15`** | ML-CSR | `hearth_immune_ml.py`, `adaptive.py` | Portable scalar CSR (`873 B`+`240 B`) + FP32 AE (`548 B`) + Delta-LIF + 2-endpt decay | **`38.5–209.4×`** / **`114.4–395.0×`** | **`ACCEPTED`** |
| **`CM-16`** | Sketch | `hearth-wall/src/{flood,inbound/sketch}.rs`, `hearth_maps.h:89` | `64 B`-aligned per-core `FloodAttributor` + keyed SipHash `ShadowSketch` | **`23.57×`** 6C / **`61.28×`** 12T `p99` | **`ACCEPTED`** |

> **Microarchitecture Portability Note (`exp5` §5.4):** Because host turbo boost is capped at `3.90 GHz`, Intel AVX-512's classic turbo-downclocking penalty cannot fully manifest here; even so, AVX-512 lost **`4.4%`** (`0.9564×`) on short `64 KiB` bursts and delivered only `+4.1%` to `+12.2%` on sustained sweeps. Ship **AVX2** as the default x86-64 vector path, **portable C11/Rust scalar** for sparse Edge-ML (`CM-15`), and gate AVX-512 strictly to sustained multi-MiB scans after unlocked-turbo benchmarking.

---

## 6. Amdahl-Honest Compounded End-to-End Projections (5 Linux Profiles)

Every projection below composes **only** measured `exp1`–`exp4` numbers via Amdahl's Law (no multiplicative stacking fantasy):

| Linux Workload Profile | Baseline | Hardened Optimized | End-to-End Multiplier | Dominant Enablers |
| :--- | :---: | :---: | :---: | :--- |
| **1. Idle Battery Laptop** (`3.0 mJ/wake`, `exp2`) | `59.40 J/hr` (`5.5 Hz` coal.) | **`0.18 J/hr`** (`60 s` wd) | **`330.0×`** *(→ `∞` at pure `0 Hz`)* | `CM-04` (`BPF_RB_NO_WAKEUP` + push-wake) |
| **2. Active Desktop Developer Hour** (`exp1` scenario) | `146.83 J/hr` | **`4.16 J/hr`** (`4.37` w/ 5% IPC) | **`35.3×`** (`33.6×` w/ 5% overhead) | `CM-01/02` (`B2: 76.86→0`), `CM-04` (`9.00→0.15`), `CM-05` (`23.12→1.91`), `CM-09` (`14.24→1.89`), `CM-15` (`23.61→0.21`) |
| **3. 5k-eps AI-APT Storm** (8h Ultrabook / 6C `p99`, `exp4`) | `240.8%` batt / `4,030 ns` | **`5.65%` batt / `171 ns`** | **`42.6×` energy / `23.6×` `p99`** | `CM-13`, `CM-15`, `CM-16` |
| **4. Deep 64 MiB File Stream** (`exp3C`) | `421.56 ms` (`151.8 MiB/s`) | `168.52 ms` (serial AC) → **`34.84 ms`** full-64K / **`8.40 ms`** parity | **`2.50×` → `12.10×` / `50.17×`** | `CM-10`, `CM-11` (SIMD multi-literal replacing serial AC) |
| **5. Offline Rescue Cold Start** (`337,683` dpkg, `exp2C`) | `429.64 ms` / `77.23 MiB` | **`0.099 ms` / `0.06 MiB`** (`44.54 ms` E2E+10k) | **`4,346.2×` open / `9.69×` E2E / `1,287×` RSS** | `CM-07` (`mmap` `XorFilter8` + sorted table) |

---

## 7. Phased Graduation Roadmap (`DEVELOPMENT.md` & Law 4/5 Compliant)

All future implementation PRs must obey `DEVELOPMENT.md` flat module layouts, `<= 2,000` Py / `<= 2,500` Rs LOC ratchets, `gen_docs.py --check`, air-gapped KVM VM testing, and Law 4/5 independent red-team verification:

- **Phase 1 — P0 Correctness & Zero-ABI-Break Quick Wins:** Fix `hearthprobe_deep_stream.py:272` PELT `+ penalty` bug (matching Rust `pelt.rs:112`); enforce `UNREVIEWABLE` fail-closed contract on `\x00` in `hearthshell_gate.py:175`; enable `BPF_RB_NO_WAKEUP` on AC power; remove `4 Hz` polling in `analysis.rs:172` and `behavior.py:689`; lazy-import `hearthprobe` in `proc_inspect.py`; ship `25 ms` group-commit WAL in `hearth-ledger` (`R3+` immediate sync); add `PAGEMAP_SCAN` ioctl in `mem_inspector.py` with `<6.7` linear fallback.
- **Phase 2 — Native Single-Pass & Provenance Multipliers:** Deploy `CM-07` `mmap` `XorFilter8` + sorted table keyed by `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` + `POSIX_FADV_DONTNEED`; deploy `CM-09` overlapped C11/Rust AC bitmask with `!isascii()` and `61/180` literal-less fallback; deploy `CM-10` zero-alloc `hist4_fused` + exact `c·log2(c)` LUT + AVX2 IoC; upgrade `CM-11` to pinned-`s=0` PELT + SIMD multi-literal prefilter; extend `CM-12` smuggling-guarded YAML/CSS C11 fast-path.
- **Phase 3 — Kernel Consolidation, L1d Edge-ML & Flood Hardening:** Consolidate the 12 overlapping `core/bpf/` LSM hooks; migrate task/inode maps to `TASK_STORAGE`/`INODE_STORAGE`; split hot/cold `64 B` cache lines (`hw_flow`, `proc_lineage`, `rate_bucket` → `PERCPU_HASH`); link `CM-15` portable scalar CSR (`1,661 B`) + 2-endpoint decay check into `hearthd`; deploy `CM-16` `64 B`-aligned per-core `FloodAttributor` + keyed SipHash `ShadowSketch`.
- **Phase 4 — Unified Authoritative Core & Cross-Silicon Validation:** Collapse remaining `32,790` mirrored Python LOC onto `hearth-probe` / `hearth-fusion`; re-benchmark AVX-512 vs AVX2 on unlocked-turbo x86-64, SteamOS APU, and ARM64 SBC hardware with hardware RAPL/joule-meter instrumentation; run full KVM VM Law 4/5 Red-Team regression suite across all 10 subsystems.

---

## 8. Reproducibility & Complete Artifact Index

| Deliverable | Role |
| :--- | :--- |
| [`SYSTEM_COMPUTE_AUDIT.md`](SYSTEM_COMPUTE_AUDIT.md) | Whole-system static telemetry, eBPF overlap matrix, cold-start/regex/`cProfile` audit, `H1`–`H2` |
| [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) | 60 verified citations across 8 pillars, Pitfalls & Contrary Evidence, subsystem synthesis matrix |
| [`sections/sec_kernel_io_multipliers.md`](sections/sec_kernel_io_multipliers.md) | Stages 1/3/5/6 eBPF, `PAGEMAP_SCAN`, provenance, WAL, `sha_ni`, wakeup physics, `H3`–`H5` |
| [`sections/sec_scanning_simd_multipliers.md`](sections/sec_scanning_simd_multipliers.md) | Stages 2/4 C11/SIMD AC prefilter, fused info-theory/IoC, streaming PELT, HearthShell gate, FFI crossover, `H6`–`H8` |
| [`sections/sec_algo_ml_asymmetry.md`](sections/sec_algo_ml_asymmetry.md) | Exact monotone cascade proofs, L1d Edge-ML kernels, `64 B` sketching, AI-APT asymmetry model, `H9`–`H11` |
| [`ADVERSARIAL_EFFICACY_AUDIT.md`](ADVERSARIAL_EFFICACY_AUDIT.md) | Wave 2 independent Law 4/6 audit, 4 real-code discoveries, `CM-01`–`CM-16` verdicts, `H12`–`H14` |
| [`experiments/`](experiments/) | Self-contained reproducible scripts (`exp1`–`exp5`, zero leftover temp binaries) |
| [`reports/`](reports/) | Raw validated JSON outputs (`exp1_results.json`–`exp5_results.json`) |
