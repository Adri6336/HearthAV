# Section: Single-Pass SIMD Scanning, Information-Theory Fusion & HearthShell Fast-Path Multipliers

> **Scope & Experimental Provenance**  
> All measurements in this section were executed by [exp3_single_pass_simd_scanning.py](../experiments/exp3_single_pass_simd_scanning.py) and persisted to [exp3_results.json](../reports/exp3_results.json) on **Linux `7.2.15-76070215-generic` x86_64**, **Intel Core i5-11600K** (6C/12T; L1d 48 KiB/core, L2 512 KiB/core, L3 12 MiB; `sse4_2`, `avx2`, `avx512f/bw/dq/vl/vnni/vbmi/vbmi2/vpopcntdq`, `aes`, `vaes`, `sha_ni`, `pclmulqdq`, `vpclmulqdq`, `gfni`), **Python `3.10.12`**, **gcc `11.4.0`**.  
> Three real C11 shared libraries (`portable_swar`: `-std=c11 -O3 -fno-tree-vectorize`, `avx2`: `-std=c11 -O3 -mavx2`, `native_avx512`: `-std=c11 -O3 -march=native`; all with `-Wall -Wextra -Werror`) were compiled inside an ephemeral `/tmp` directory and deleted upon exit. Zero edits were made inside `HearthAV/`. All fixtures are 100% benign synthetic inputs (RFC 2606 `*.example` domains, RFC 5737 TEST-NET IPs, zero EICAR, zero malware execution).

---

## 1. Executive Summary & Hypothesis Verdicts

| Hypothesis | Null Hypothesis ($H_0$) | Acceptance Gate | Headline Measured Result | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **H6** (ACG Prefilter) | Single-pass literal prefiltering cannot reach $\ge 4\times$ speedup without dropping regex hits. | $\ge 4.0\times$ speedup vs full sequential live ACG regex bank **AND** `100.00%` exact match parity. | **`202.40×`** vs full sequential (`2,777.84 ms` $\to$ `13.73 ms`), **`7.54×`** vs live Python `anchor in txt_low` loop (`103.43 ms` $\to$ `13.73 ms`); **`0` mismatches** across 80 docs (`1.50 MiB`). | **ACCEPTED** |
| **H7** (Fused Info-Theory + Streaming PELT) | Fused C11/SIMD info-theory, IoC, and streaming PELT cannot sustain $\ge 30\times$ speedup and $\ge 1.0\text{ GiB/s}$ with $< 10^{-6}$ drift and `0 B` localization divergence. | $\ge 30\times$ speedup (both fused info-theory and 64 MiB streaming), $\ge 1.0\text{ GiB/s}$ histogram+IoC, $< 10^{-6}$ max abs error, `0 B` PELT divergence. | Fused 64 KiB suite: **`368.44×`** (`23.147 ms` $\to$ `62.82 µs`); 4-way hist (1 MiB): **`2.965 GiB/s`**; 63-lag IoC (8 KiB): **`1,796.55×`** (`65.50 GiB/s` eff.); max err **`1.243e-14`**; 64 MiB PELT/anchor divergence: **`0 B`**. **HOWEVER**, 64 MiB end-to-end streaming with serial byte-at-a-time Aho-Corasick achieved **`2.50×`** (`379.78 MiB/s`), while stripping serial AC exposes **`50.17×`** (`7.438 GiB/s` parity) and **`12.10×`** (`1.794 GiB/s` full 64 KiB coverage). | **REVISED** |
| **H8** (HearthShell Fast-Path Gate) | Offloading HearthShell Stage-0/1 non-CLI rejection to C11 cannot cut `p99` clipboard rejection latency by $\ge 10\times$ with zero misclassifications. | $\ge 10\times$ `p99` non-CLI rejection speedup **AND** `0` misclassifications. | **`96.0%`** (480/500) non-CLI fast-rejected with **`0` misclassifications** and **`0` CLI false negatives**; `p50` **`62.15×`** (`65.32` $\to$ `1.05 µs`), `p95` **`46.02×`** (`111.37` $\to$ `2.42 µs`), `mean` **`21.35×`** (`58.71` $\to$ `2.75 µs`), native C11 rejected `p99` **`131.55×`** (`0.954 µs`). **HOWEVER**, hybrid `p99` is **`3.00×`** (`125.50` $\to$ `41.83 µs`) because the un-accelerated `4.0%` (`yaml` + `css`) fall through to Python and pin the 99th percentile. | **REVISED** |

Two cross-cutting architectural laws emerged directly from the data:
1. **Serial Amdahl Ceiling in Streaming Multi-Pattern Scanning (Exp 3C):** Naive byte-at-a-time Aho-Corasick DFA transitions run at `~386 MiB/s` (`~2.6 ns/byte` serial table-lookup dependency chain), consuming **`95.0%`** of total native 64 MiB streaming wall time (`160.12 ms` of `168.52 ms`). Replacing serial AC with SIMD multi-literal prefiltering (Teddy-2/3 or vectorized `memmem`, as glibc already provides to Python's `bytes.find`) is mandatory to unlock the `7.44 GiB/s` (`50.17×`) PELT+Haar engine ceiling.
2. **Tail-Percentile Amdahl's Law in Hybrid Cascades (Exp 3D):** Even when a C11 Stage-0/1 fast-path rejects `96.0%` of non-CLI inputs in `0.34 µs` (`p50`) / `0.95 µs` (`p99`), any un-accelerated fallback category comprising **$> 1\%$** of non-CLI traffic (`4.0%` here: 10 YAML + 10 CSS docs) pins the hybrid `p99` to Python's latency floor (`41.83 µs`, `3.00×` instead of `131.55×`).

---

## 2. Live Codebase Audit: Redundant Passes & Missed Multipliers

Table 2 summarizes the audited live files and exact LOC footprint across Python, Rust, and C11 (`29,791` total LOC across the inspected scanning/gate units).

| Layer | Live File | LOC | Verified Hot Path / Bottleneck |
| :--- | :--- | ---: | :--- |
| Python Stage 2 | `HearthAV/src/scanning/hearthprobe_acg_rules.py` | 1,555 | **161 anchored table rules** (`149` unique lowercase anchors) + **180 top-level `re.Pattern` objects** (`81` literal-less fallback regexes). |
| Python Stage 2 | `HearthAV/src/scanning/hearthprobe_acg.py` | 1,517 | Allocates `txt_low = txt.lower()` per view and runs **161 separate Python `anchor in txt_low` + `frozenset` subset checks** (lines `403–409`, `438–445`, `475–478`, `487–491`, `496–519`, `603–607`, `702–722`). |
| Rust Stage 2 | `HearthAV/core/crates/hearth-probe/src/stage2/extract.rs` & `rules.rs` | 1,744 / — | **Already uses `aho_corasick::AhoCorasick`** (`NUM_ANCHORS = 218`, `rules.rs:274`; single-pass DFA at `extract.rs:62`) with explicit prefix-implication propagation (`extract.rs:70–80`) — proving Python↔Rust algorithmic parity gap. |
| Python Stage 1 | `HearthAV/src/scanning/hearthprobe_deobf_codecs.py` | 1,254 | Linear O(n) pre-checks + 39-token `_ANCHOR_TOKENS` sequential scan (`lines 78–87`) + 256 Python `_XOR_TABLES` translate tables (`lines 58–60`). |
| Python Stage 3 | `HearthAV/src/scanning/hearthprobe_binary_cpu.py` | 1,902 | `_entropy_and_chi2()` (`lines 37–56`) uses `collections.Counter(buf)` + Python loop over 256 buckets (`37.05 MiB/s` on 1 MiB). |
| Python Deep | `HearthAV/src/scanning/hearthprobe_deep_rules.py` | 1,553 | `_shannon_stats()` (`line 238`), `_miller_madow_lag1_mi()` (`line 267`, 3 separate `Counter` passes including generator `(sample[i] << 8) \| sample[i+1]`), `_friedman_ioc_profile()` (`line 289`, pure-Python `sum(1 for a, b in zip(...) if a == b)` across 63 lags = `~500K` bytecode iterations per 8 KiB block!). Also 7 distinct `Counter()` call sites across lines `243, 276, 277, 278, 339, 432, 721`. |
| Python Deep Stream | `HearthAV/src/scanning/hearthprobe_deep_stream.py` | 892 | `_block_features()` (`line 195`) subsamples only `2,048` of `65,536` bytes (`3.125%` coverage) via `Counter` + `zip`; `_find_anchor_offsets()` (`line 435`) executes **38 sequential `buf.find(tok)` passes** per 64 KiB block; `pelt_multivariate()` (`line 219`) and `haar_wavelet_anomaly_scores()` (`line 286`) execute pure-Python nested loops. |
| Rust Deep | `HearthAV/core/crates/hearth-probe/src/deep/infotheory.rs` | 428 | Scalar `[0u64; 256]` histogram (`line 72`, no 4-way unbanking); `substream_packing_metrics()` (`lines 188–190`) heap-allocates **3 `Vec<u8>` copies** (`even`, `odd`, `nonzero`) and calls `renyi_spectrum()` **4 separate times** (`lines 205–209`); `friedman_ioc_xor_probe()` (`lines 309–346`) runs 63 scalar column passes; `bigram_mutual_info_mm()` (`line 114`) coarsens to 64-bin (`byte >> 2`), diverging from Python's exact 256-bin bigram MI. |
| Rust Deep | `HearthAV/core/crates/hearth-probe/src/deep/pelt.rs` & `stream.rs` | 196 / 135 | `pelt_l2_segment()` is 1-D `f64` (vs Python's 4-D tuple series); `candidates.sort_unstable(); dedup();` inside every timestep (`lines 120–121`) allocates a fresh `Vec<usize>` per step. |
| Rust Worker | `HearthAV/core/bins/hearth-scan-worker/src/main.rs` | 1,750 | `inspect_oversized()` (`lines 947–1042`) allocates `8 MiB` head + `8 MiB` tail + `4 MiB` middle chunk (`20 MiB` working set) and SHA-256 hashes 16 MiB for `sample_digest` (`lines 969–975`) with overlapping YARA-X + HearthProbe scans. |
| C11 HearthShell | `HearthAV/native/hearthshell/hs_lex_core.c` | 2,697 | Already implements a fast 8-byte SWAR pure-ASCII check (`hs_buffer_is_pure_ascii`, `lines 274–302`) and SWAR printable fast-skip (`lines 745–765`). |
| C11 Atlas | `HearthAV/native/hearthshell/hs_atlas.c` | 364 | Zero-malloc `mmap` binary atlas with CRC32 validation (`lines 25–38` — bitwise loop, no PCLMUL/slice-by-8) and FNV-1a power-of-two linear probing (`lines 260–287`). |
| Python Gate | `HearthAV/src/hearthshell/hearthshell_gate.py` & `hearthshell_gate_rules.py` | 1,492 / 416 | `classify_clipboard_text()` (`line 1429`) runs full Python Stage-0/1/2/3 pipeline (~`66 µs` `p50`, `156 µs` `p99`) even on plain prose, URLs, paths, JSON, and emails. Note `_line_lacks_any_cli_hint()` (`line 880`) treats `.` as a syntax char, forcing full fallback on every English sentence ending in a period. |
| Python Worker | `HearthAV/src/hearthshell/hearthshell_sandbox_worker.py` | 806 | Pre-imports 37 HearthShell modules + warms `hearthprobe` before Phase-2 Landlock/seccomp lockdown; enforces `MAX_REQUESTS_PER_WORKER = 32` (`line 74`) and calls `gc.collect()` after every single request (`lines 562, 639, 716, 785`). |

---

## 3. Experiment 3A (`H6`): Single-Pass Multi-Pattern Literal Prefilter + Selective Regex

### 3.1 Inventory of Live `hearthprobe_acg_rules.py` Patterns
Across the 6 anchored capability tables in `hearthprobe_acg_rules.py`:
- `_CRED_DIRECT_PATTERNS`: `32` rules
- `_REMOTE_FETCH_PATTERNS`: `25` rules
- `_DECODE_PATTERNS`: `33` rules
- `_STRONG_EXEC_PATTERNS`: `30` rules
- `_EGRESS_PATTERNS`: `25` rules
- `_PERSIST_CLASSIC_PATTERNS` + `_PERSIST_APT_PATTERNS`: `11 + 5 = 16` rules
- **Total:** **`161` anchored rules** backed by **`149` unique lowercase literal anchors** (all fit cleanly in a single 256-bit `uint64_t[4]` bitmask emitted by a dense-transition C11 Aho-Corasick DFA in zero heap allocations per scan).

**Short ($\le 2$-byte) anchors (3 entries — high hit rate in code, still exact in AC):**
- `DECODE_TRANSFORM` / `xor_hex`: anchor `"^"`
- `DYNAMIC_EXEC` / `pipe_sh`: anchor `"|"`
- `EGRESS_SINK` / `pipe_netcat`: anchor `"|"`

**Literal-less top-level regexes (unconditional fallback required):**  
Static AST inspection (`sre_parse`) of all **`180` top-level `re.Pattern` objects** in `hearthprobe_acg_rules.py` identified **`81` literal-less patterns** (e.g., alternation lists, character-class detectors such as `_BIDI_OVERRIDE_RE`, `_STEGO_ZW_RE`, `_ZW_CHARS_RE`, `_DOC_PROSE_HEADING_RE`, `_AGENT_PAYLOAD_CMD_RE`, `_BC_EXEC_RE`, `_BC_EGRESS_RE`, `_CRYPTO_CLASSIC_RE`, `_DESTRUCTIVE_DELETE_RE`, `_EXEC_CODE_SYNTAX_RE`, `_FS_WALK_RE`, `_HOST_EXEC_OR_WRITE_RE`, `_MD_REAL_EXEC_INSIDE_BT_RE`, `_SHELL_RC_SUSP_PAYLOAD_RE`). None of these `81` patterns can be gated by a single fixed literal without splitting alternations into a multi-literal automaton; any production prefilter **must** either expand each alternation branch into the AC table or retain these `81` regexes on the unconditional/contextual fallback path.

### 3.2 Benchmark Results (80 Documents, `1,503,483` Bytes, 5 Rounds)
All 20 synthetic threat documents fired (`synthetic_threat_docs_with_hits = 20/20`).

| Engine / Compiler Variant | Total Time (ms/round) | AC-Only Time (ms/round) | E2E Throughput (MiB/s) | AC-Only (MiB/s) | Speedup vs Full Seq | Speedup vs Py Anchor Loop | Mismatches |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Full Sequential Live Regex Bank (161 regexes) | `2,777.839` | — | `0.52` | — | `1.00×` | `0.04×` | Ref |
| Live Python `anchor in txt_low` Pre-Gate | `103.431` | — | `13.86` | — | `26.86×` | `1.00×` | `0` |
| C11 AC Bitmask + Selective Regex (`portable_swar`) | `13.883` | `3.939` | `103.28` | `364.05` | `200.09×` | `7.45×` | **`0`** |
| C11 AC Bitmask + Selective Regex (`avx2`) | `13.746` | `3.730` | `104.31` | `384.45` | `202.08×` | `7.52×` | **`0`** |
| C11 AC Bitmask + Selective Regex (`native_avx512`) | **`13.725`** | **`3.717`** | **`104.47`** | **`385.75`** | **`202.40×`** | **`7.54×`** | **`0`** |
| *Standalone AVX2 Teddy-1 Prefilter (1-byte nibble mask)* | *`0.128`* | *`0.128`* | — | *`10.969 GiB/s`* | — | — | *`98.13%` hit density (pitfall!)* |

### 3.3 Breakdown by Corpus Slice (`native_avx512`)

| Slice | Docs | Bytes | Full Seq (ms) | Py Anchor (ms) | C11 AC + Regex (ms) | Speedup vs Seq | Speedup vs Py Anchor | Avg Regex Evals / Doc |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `benign` | 40 | `873,533` | `1,626.940` | `64.520` | `2.090` | **`778.53×`** | **`30.87×`** | **`0.0`** |
| `synthetic_threat` | 20 | `337,760` | `623.234` | `28.387` | `9.718` | `64.13×` | `2.92×` | `3.0` |
| `mixed` | 10 | `58,190` | `111.202` | `5.718` | `1.294` | `85.94×` | `4.42×` | `1.6` |
| `adversarial_decoy` | 10 | `234,000` | `423.530` | `4.441` | `0.573` | **`738.64×`** | **`7.75×`** | **`0.0`** |

> **Pitfall Caught — 1-Byte Teddy Saturation:** While our AVX2 1-byte nibble-mask `teddy1` prefilter sustains **`10.969 GiB/s`**, packing `149` unique anchors into a single-byte 8-bucket nibble table saturates the mask to a **`98.13%` candidate hit density**. Production SIMD prefiltering for `> 100` anchors requires a **2-byte or 3-byte shifted Teddy mask** (Hyperscan/Vectorscan) or Aho-Corasick confirmation.

---

## 4. Experiment 3B (`H7a`): Fused Single-Pass Info-Theory, 4-Way Histogram & SIMD Friedman IoC

### 4.1 64 KiB Fused Suite (`xor_k7_64k`, `max_lag = 64`)
Live Python `hearthprobe_deep_rules` baseline breakdown on `64 KiB` repeating-key XOR (`key_len = 7`):
- `_entropy_and_chi2` (`hearthprobe_binary_cpu.py:37`): **`1.858 ms`**
- `_miller_madow_lag1_mi` (`hearthprobe_deep_rules.py:267`): **`3.246 ms`**
- `_friedman_ioc_profile` (`8 KiB`, lags `2..64`, `hearthprobe_deep_rules.py:289`): **`13.131 ms`** (`56.7%` of total!)
- Full Python suite (incl. even/odd/non-zero sub-streams): **`23.147 ms`** (`2.70 MiB/s`)

| Kernel Variant | Fused 64 KiB Latency (µs) | Fused Throughput (MiB/s) | Speedup vs Py Full | 63-Lag 8 KiB IoC (µs) | IoC Eff. Rate (GiB/s) | Speedup vs Py IoC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Live Python (`hearthprobe_deep_rules`) | `23,147.00` | `2.70` | `1.00×` | `13,131.00` | `0.037` | `1.00×` |
| C11 `portable_swar` (`-fno-tree-vectorize`) | `205.85` | `303.61` | `112.44×` | `145.49` | `3.290` | `90.25×` |
| C11 `avx2` (`-mavx2`) | `69.70` | `896.73` | `332.11×` | `12.05` | `39.730` | `1,089.77×` |
| C11 `native_avx512` (`-march=native`) | **`62.82`** | **`994.85`** | **`368.44×`** | **`7.31`** | **`65.497`** | **`1,796.55×`** |

*(Note: on `i5-11600K` Rocket Lake, AVX-512BW `_mm512_cmpeq_epi8_mask` beat AVX2 `_mm256_cmpeq_epi8` + `_mm256_movemask_epi8` by `1.65×` on the L1d-resident 8 KiB 63-lag IoC loop and `1.11×` on the fused 64 KiB suite — zero observed downclocking penalty on these burst lengths.)*

### 4.2 1 MiB Kernel Micro-Scaling: Memory-Latency vs SIMD-Width Regimes

| 1 MiB Kernel | Live Python | `portable_swar` | `avx2` | `native_avx512` | Dominant Microarchitectural Bottleneck |
| :--- | ---: | ---: | ---: | ---: | :--- |
| 4-way unbanked byte histogram (`hist4`) | `28.95 ms` (`34.54 MiB/s`) | `345.65 µs` (`2.825 GiB/s`) | `335.41 µs` (`2.912 GiB/s`) | **`329.42 µs` (`2.965 GiB/s`)** | L1d store-to-load forwarding latency on scatter increments (`~5.0%` ISA spread; **87.9×** over Python). |
| Single-lag coincidence (`eq_count`, lag 7) | — | `285.56 µs` (`3.420 GiB/s`) | `34.26 µs` (`28.500 GiB/s`) | **`32.06 µs` (`30.463 GiB/s`)** | SIMD compare-mask width (`8.91×` AVX-512BW vs SWAR; `1.07×` vs AVX2 as L2/L3 bandwidth saturates). |

*(Bit-exactness verified across all three ISAs: `hist4` checksum = `811,400` on all 3 variants; `eq_count` 200-round 1 MiB checksum = **`824,000`** on all 3 variants. An initial SWAR draft using `(x - 0x01..01) & ~x & 0x80..80` produced borrow false positives when `0x01` followed `0x00`, inflating the checksum to `826,200`; replacing it with the exact borrow-free formula `~((((x & 0x7F..7F) + 0x7F..7F) | x) | 0x7F..7F)` eliminated every discrepancy.)*

### 4.3 Numerical Parity Verification (All 11 Metrics, 4 Buffers)

| Buffer (64 KiB) | `h1` Abs Err | `chi2` Abs Err | `mi_lag1_mm` Abs Err | `best_ioc` Abs Err | Max Abs Err (All 11) | Best Lag (Py / C) |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `prose_64k` | `8.882e-16` | `0.0` | `1.776e-15` | `0.0` | `1.776e-15` | `57 / 57` |
| `xor_k7_64k` | `8.882e-16` | `0.0` | `1.243e-14` | `0.0` | **`1.243e-14`** | `28 / 28` |
| `stuffed_64k` | `4.441e-15` | `0.0` | `5.329e-15` | `0.0` | `5.329e-15` | `20 / 20` |
| `uniform_64k` | `2.665e-15` | `0.0` | `8.882e-15` | `0.0` | `8.882e-15` | `27 / 27` |

Maximum deviation across all 44 metric checks is **`1.243e-14`** (`8` orders of magnitude tighter than the `< 1e-6` gate) with **`0` lag mismatches**. Also note that eliminating the 3 `Vec<u8>` allocations in Rust's `infotheory.rs:188–190` (`substream_packing_metrics`) is trivial because `hist4_fused` computes `hist_all`, `hist_even`, `hist_odd`, and `hist_nz` simultaneously in a single zero-allocation stack pass.

---

## 5. Experiment 3C (`H7b`): Streaming PELT + Haar + Multi-Anchor (1 / 16 / 64 MiB)

Each synthetic file embeds a 2-block (`128 KiB`) random payload carrying the static anchor `b"memfd_create"` at offset `5/8` of the file (`655,360`, `10,485,760`, and `41,943,040`).

| File Size | Mode | Median Time (ms) | Throughput (MiB/s / GiB/s) | Speedup vs Py | Peak Py Heap (MiB) | PELT CPs | PELT Div (B) | Anchor Div (B) |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| **1 MiB** | Live Python (`hearthprobe_deep_stream`) | `7.426` | `134.67 MiB/s` | `1.00×` | `0.191` | `[10, 12]` | Ref | Ref |
| | C11 Exact Parity + Serial AC | `2.738` | `365.27 MiB/s` (`0.357 GiB/s`) | `2.71×` | `~0` | `[10, 12]` | **`0`** | **`0`** |
| | C11 Full 64 KiB Hist + Serial AC | `3.059` | `326.88 MiB/s` (`0.319 GiB/s`) | `2.43×` | `~0` | `[10, 12]` | **`0`** | **`0`** |
| | C11 Parity Sample (**no serial AC**) | `0.155` | **`6.288 GiB/s`** | **`47.81×`** | `~0` | `[10, 12]` | **`0`** | — |
| | C11 Full 64 KiB Hist (**no serial AC**) | `0.505` | **`1.934 GiB/s`** | **`14.70×`** | `~0` | `[10, 12]` | **`0`** | — |
| **16 MiB** | Live Python (`hearthprobe_deep_stream`) | `105.982` | `150.97 MiB/s` | `1.00×` | `0.238` | `[160, 162]` | Ref | Ref |
| | C11 Exact Parity + Serial AC | `41.931` | `381.58 MiB/s` (`0.373 GiB/s`) | `2.53×` | `~0` | `[160, 162]` | **`0`** | **`0`** |
| | C11 Full 64 KiB Hist + Serial AC | `48.893` | `327.24 MiB/s` (`0.320 GiB/s`) | `2.17×` | `~0` | `[160, 162]` | **`0`** | **`0`** |
| | C11 Parity Sample (**no serial AC**) | `2.105` | **`7.424 GiB/s`** | **`50.36×`** | `~0` | `[160, 162]` | **`0`** | — |
| | C11 Full 64 KiB Hist (**no serial AC**) | `8.268` | **`1.890 GiB/s`** | **`12.82×`** | `~0` | `[160, 162]` | **`0`** | — |
| **64 MiB** | Live Python (`hearthprobe_deep_stream`) | `421.563` | `151.82 MiB/s` | `1.00×` | `0.606` | `[640, 642]` | Ref | Ref |
| | C11 Exact Parity + Serial AC | `168.518` | `379.78 MiB/s` (`0.371 GiB/s`) | `2.50×` | `~0` | `[640, 642]` | **`0`** | **`0`** |
| | C11 Full 64 KiB Hist + Serial AC | `197.634` | `323.83 MiB/s` (`0.316 GiB/s`) | `2.13×` | `~0` | `[640, 642]` | **`0`** | **`0`** |
| | C11 Parity Sample (**no serial AC**) | `8.403` | **`7.438 GiB/s`** | **`50.17×`** | `~0` | `[640, 642]` | **`0`** | — |
| | C11 Full 64 KiB Hist (**no serial AC**) | `34.837` | **`1.794 GiB/s`** | **`12.10×`** | `~0` | `[640, 642]` | **`0`** | — |

**Exact Amdahl diagnosis for `H7` (`REVISED`):**  
- All **math/localization/accuracy gates pass overwhelmingly**: `368.44×` fused info-theory speedup, `2.965 GiB/s` 4-way histogram, `1,796.55×` 63-lag IoC, `1.243e-14` max numerical error, `0 B` PELT divergence, and `0 B` anchor offset divergence (`655,488`, `10,485,888`, `41,943,168`).
- Full 64 KiB C11 feature extraction (scanning **`32×` more bytes** than Python's 2 KiB subsampler!) runs at **`1.794 GiB/s`** (`12.10×` faster than Python) when decoupled from serial byte-at-a-time AC.
- Serial 1-byte AC consumes **`95.0%`** of total 64 MiB wall time (`168.52 - 8.403 = 160.12 ms`). Replacing it with a SIMD multi-literal prefilter (AVX2/AVX-512 Teddy-2/3 or vectorized `memmem`) is the single engineering change needed to move streaming from `2.50×` to **`> 30×`**.

---

## 6. Experiment 3D (`H8`): HearthShell C11 Fast-Path Clipboard Rejection Gate

Evaluated on **500 benign non-CLI clipboard snippets** (`300` prose, `60` RFC 2606 URLs, `60` safe paths, `40` valid JSON, `10` YAML, `10` email, `10` CSS, `10` multiline prose) + **100 synthetic CLI commands & spoof attacks** (including CR overwrite, BiDi override, ANSI escapes, offscreen padding, and `{"cmd": "$(id)"}` JSON smuggling).

| Pipeline Mode | Non-CLI `p50` (µs) | Non-CLI `p95` (µs) | Non-CLI `p99` (µs) | Non-CLI Mean (µs) | `p50` Speedup | `p99` Speedup | False Negatives / Misc |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Live Python `classify_clipboard_text` | `65.32` | `111.37` | `125.50` | `58.71` | `1.00×` | `1.00×` | Ref |
| Hybrid C11 (`ctypes`) + Py Fallback (`96.0%` rejected) | **`1.05`** | **`2.42`** | `41.83` | **`2.75`** | **`62.15×`** | **`3.00×`** | **`0 / 0`** |
| Pure C11 Native Fast-Path (rejected items only) | **`0.339`** | — | **`0.954`** | — | — | **`131.55×`** | **`0 / 0`** |
| Batched C11 `ctypes` (`N=500`, per-item) | — | — | — | `0.420` | — | — | **`0 / 0`** |

**Per-category fast-rejection coverage:** `prose` `300/300`, `url` `60/60`, `path` `60/60`, `json` `40/40`, `email` `10/10`, `prose_multiline` `10/10`, `yaml` `0/10`, `css` `0/10` (`480/500 = 96.0%`). Zero of the 100 CLI/spoof cases (including JSON `$(id)` smuggling) were rejected by C11. Adding strict smuggling-guarded C11 recognizers for the remaining `4.0%` (`yaml` + `css`) would raise coverage from `96.0%` to `100%` and unlock the native `131.55×` `p99` ceiling.

*(Additional worker-architecture note: `hearthshell_sandbox_worker.py` currently invokes `gc.collect()` after every request at lines `562, 639, 716, 785` and caps workers at `MAX_REQUESTS_PER_WORKER = 32`; routing non-CLI clipboard traffic through an in-process C11 Stage-0/1 gate avoids waking or churning the confined Python worker entirely.)*

---

## 7. Experiment 3E: FFI Crossover Curve (`16 B` $\to$ `256 KiB`)

Using period-free ASCII prose (so `_line_lacks_any_cli_hint()` actually scans all `N` bytes instead of short-circuiting on `.`), Table 7 measures the exact `ctypes` crossing floor and speedup crossover.

| Size (B) | Py `_line_lacks_any_cli_hint` (ns) | Py Full Gate (ns) | C11 Unbatched `ctypes` (ns) | C11 Batched-64 `ctypes` (ns) | Raw `ffi_noop` Floor (ns) | Unbatched vs Py Hint | Batched-64 vs Py Hint | Unbatched vs Py Full |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `16` | `1,008.3` | `25,205.3` | `314.3` | `23.8` | `295.5` | `3.21×` | `42.36×` | `80.20×` |
| `32` | `1,515.1` | `25,995.9` | `320.1` | `34.6` | `301.1` | `4.73×` | `43.81×` | `81.21×` |
| `64` | `2,488.6` | `28,363.7` | `353.4` | `63.3` | `303.8` | `7.04×` | `39.31×` | `80.25×` |
| `128` | `4,492.9` | `31,317.6` | `389.3` | `98.8` | `295.4` | `11.54×` | `45.48×` | `80.45×` |
| `256` | `8,490.2` | `37,733.7` | `486.3` | `200.4` | `322.7` | `17.46×` | `42.38×` | `77.59×` |
| `512` | `16,554.8` | `53,212.8` | `661.7` | `375.4` | `297.9` | `25.02×` | `44.10×` | `80.42×` |
| `1,024` | `32,466.2` | `80,496.5` | `1,019.9` | `728.4` | `293.0` | `31.83×` | `44.57×` | `78.93×` |
| `2,048` | `63,769.1` | `134,080.8` | `1,712.0` | `1,420.0` | `292.1` | `37.25×` | `44.91×` | `78.32×` |
| `4,096` | `126,311.6` | `872,310.5` | `3,111.2` | `2,819.3` | `299.8` | `40.60×` | `44.80×` | `280.37×` |
| `8,192` | `254,640.1` | `1,236,047.1` | `6,097.0` | `5,610.9` | `292.1` | `41.76×` | `45.38×` | `202.73×` |
| `16,384` | `506,118.9` | `1,952,028.7` | `11,482.3` | `11,297.8` | `299.7` | `44.08×` | `44.80×` | `170.00×` |
| `65,536` | `2,056,662.1` | `6,226,704.5` | `45,091.1` | `44,811.1` | `311.5` | `45.61×` | `45.90×` | `138.09×` |
| `262,144` | `8,066,434.5` | `24,082,755.8` | `182,071.7` | `180,919.9` | `317.2` | `44.30×` | `44.59×` | `132.27×` |

**Key FFI crossover findings:**
- Fixed `ctypes` call overhead is **`292.1–322.7 ns`** (`~0.30 µs`/call; `~94%` of the total `314.3 ns` call cost at `16 B`).
- **Batching (`N=64`)** amortizes FFI crossing by **`13.2×`** at `16 B` (`314.3` $\to$ `23.8 ns`/item) and converges with unbatched calls above `~8 KiB` where scan work dominates (`> 94%` of wall time).
- **Early-exit asymmetry pitfall (observed in initial pilot run):** When Python's `_line_lacks_any_cli_hint()` hits a `.` at byte ~68 on prose sentences, it returns `False` in `~2.5 µs` regardless of buffer length — meaning an unbatched C11 scanner that ignores line-level early-exit becomes **slower than Python's hint check** above `512 B` even while remaining **`32×–121×`** faster than full `classify_clipboard_text()`.

---

## 8. Actionable Zero-Efficacy-Loss Graduation Roadmap

1. **Python Stage 2 (`hearthprobe_acg.py`) — Immediate `7.5×` / `30.9×` benign speedup:** Expose a thin C11 (or Rust PyO3/shared-lib) dense Aho-Corasick bitmask prefilter over the `149` unique anchors in `hearthprobe_acg_rules.py`, keeping the `81` literal-less regexes on unconditional/contextual fallback. Achieves `100.00%` exact match parity (`0` mismatches).
2. **Rust & Python Deep Info-Theory (`infotheory.rs` + `hearthprobe_deep_rules.py`) — `368×` fused speedup, `0` alloc:** Replace the 3 `Vec<u8>` allocations in `infotheory.rs:188–190` with a single 4-way unbanked stack histogram (`hist4_fused`), and add AVX2/AVX-512BW vectorized lag-`k` equality counting for Friedman IoC (`1,797×` vs Python, `~19.9×` over portable SWAR).
3. **Streaming Engine (`hearthprobe_deep_stream.py` & `stream.rs`) — Unlock `7.4 GiB/s` parity / `1.8 GiB/s` full 64 KiB coverage:** Port `_block_features`, `pelt_multivariate`, and `haar_wavelet_anomaly_scores` to C11/Rust (already `0 B` divergence!), **and** pair them with a **SIMD multi-literal prefilter** (2/3-byte Teddy or vectorized `memmem`) rather than serial byte-at-a-time AC to eliminate the `95.0%` serial DFA wall-time ceiling.
4. **HearthShell Fast-Path (`hs_lex_core.c` + `hearthshell_gate.py`) — Close the last `4%` tail:** Extend `hs_lex_core.c` with smuggling-guarded Stage-0/1 fast-rejection for prose, URLs, paths, JSON, emails, **plus** YAML and CSS to push non-CLI fast-rejection from `96.0%` $\to$ `~100%` and bring `p99` down from `41.83 µs` (`3.00×`) toward the `0.954 µs` (`131.55×`) native floor.
5. **FFI Routing Rule:** Always batch per-line C11 calls (`N >= 64`) for inputs `< 1 KiB` so the `~300 ns` `ctypes` crossing floor does not dominate, and never sacrifice Python's O(1) early-exit paths unless C11 preserves equivalent early exits.
