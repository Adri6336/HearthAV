# Independent Adversarial Efficacy, Invariance & C-DoS Audit (`exp5`)

> **Role & Provenance:** Wave 2 independent read-only adversarial review (HearthAV Law 4 & Law 6). All empirical findings come verbatim from [`reports/exp5_results.json`](reports/exp5_results.json), produced by [`experiments/exp5_adversarial_invariance_falsification.py`](experiments/exp5_adversarial_invariance_falsification.py) (`2.82 s`, max RSS `120.0 MiB`). Zero edits were made inside `HearthAV/` or to any Wave 1 files. All C11/SIMD binaries and test files were compiled inside ephemeral `/tmp` directories and deleted prior to exit (`temp_binaries_cleaned: true`). All synthetic fixtures are 100% benign (RFC 2606 `*.example`, RFC 5737 `TEST-NET` IPs, zero EICAR, zero malware execution).
>
> **Host Environment:** Linux `7.2.15-76070215-generic` `x86_64`, Intel Core i5-11600K (12 logical CPUs; `scaling_governor: powersave`, `scaling_min_freq_khz: 800000`, **`scaling_max_freq_khz: 3900000`** — turbo capped at base `3.90 GHz`!), Python `3.10.12`, `gcc (Ubuntu 11.4.0-1ubuntu1~22.04.5) 11.4.0`.

---

## 1. Executive Summary & Falsifiable Hypothesis Verdicts

| Hypothesis | Null Hypothesis (`H0`) | Acceptance Gate | Headline Empirical Evidence (`exp5_results.json`) | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **`H12`**: Naive `mtime_sec`-only caching, unoverlapped chunked streaming, and ASCII-only / literal-only prefiltering admit concrete evasion bypasses. | At least one naive class resists all adversarial probes (`0` bypasses). | `>= 1` concrete bypass proven in **each** naive class (naive variants `REJECTED`). | • `utime` same-second tamper: **`bypassed = true`** (also sub-second `mtime_ns`, rename-swap, inode-reuse: all `true`).<br>• Unoverlapped `64 KiB` chunk split: **`73 / 73` misses** (`memfd_create @ 65535`).<br>• ASCII-only SIMD lowercase vs Python `re.IGNORECASE`: **`9 / 10` bypasses**.<br>• Literal-only prefilter on live `hearthprobe_acg_rules`: **`4 / 9` synthetic literal-less hits dropped** (`61 / 180` top-level regexes lack any fixed literal). | **`ACCEPTED`** *(naive variants `REJECTED`)* |
| **`H13`**: Hardened zero-loss multipliers achieve `0.00%` efficacy loss (`0` FN, `0` FP regressions) across all adversarial invariance probes. | Any hardened multiplier incurs `>= 1` FN or FP regression. | `0` FN and `0` FP across hardened prefilter, TOCTOU, numeric, and early-exit probes. | • Hardened specs pass **every** gate: `0 / 73` chunk misses, `0 / 10` non-ASCII misses, `0 / 12` live non-NUL HearthShell smuggling bypasses, `0` benign FPs, `9 / 9` partitioned literal-less hits, `0` TOCTOU/symlink/FIFO failures, `8.956e-16` max exact-count `log2` error, `0 / 200` FP32 `M1` flips, `0` `OP-eFuse` / `Subjective Logic` / 2-endpoint decay FN.<br>• **Critical live-code caveats uncovered:** live `hearthprobe_deep_stream.py:272` over-prunes PELT (`182 / 200` mismatches vs exact DP!) and live `hearthshell_gate.py:175` returns `is_cli=False, vetoes=["unreviewable"]` on embedded `\x00`. | **`ACCEPTED`** *(with 2 live-code fixes required — see §2)* |
| **`H14`**: Hardened compute multipliers degrade gracefully under worst-case C-DoS inputs (`<= 1.25×` baseline worst-case latency, `0` crashes, bounded memory). | Worst-case ratio `> 1.25×`, crash, or unbounded memory growth. | `<= 1.25×` baseline, `0` crashes, bounded state. | • `64 KiB` prefilter hit-storm (`149/149` anchors hit, `32/32` parity): **`0.9934×`** (`105.711 ms` vs `106.408 ms`).<br>• ReDoS sanity (`64 KiB` repetitive inputs): max single rule **`4.766 ms`**.<br>• True PELT `64 MiB` sub-penalty bomb: unbounded **`524,800` evals (`2.932 ms`, `max_r_set=1,025`)** → capped-64 **`63,520` evals (`0.379 ms`, `0.1293×`, `max_r_set=64`)** — *caveat: naive tail-drop introduces `15` spurious CPs!*<br>• Flood sketch (`200k` events): keyed SipHash-style `ShadowSketch` retains **`2/2`** stealth (`1,562` bucket collisions vs **`50,000`** under unkeyed FNV-1a). | **`ACCEPTED`** *(with sparse-anchor PELT caveat — see §5.2)* |

---

## 2. Four High-Severity Real-Code Discoveries

Independent adversarial testing surfaced four concrete defects or hazards in live `HearthAV/` code and Wave 1 proposals:

1. **Live `PELT` Over-Pruning Bug (`HearthAV/src/scanning/hearthprobe_deep_stream.py:272`) — `182 / 200` (`91.0%`) Optimal-CP Mismatches:**
   - Killick et al. (2012) Theorem 3.1 (`K = 0` for L2 SSE) requires retaining candidate `s` iff `F(s) + C(s, t) <= F(t)`, i.e., `c <= best_cost + penalty` where `c = f_val[s] + seg_cost(s, t) + penalty`.
   - Live Python line `272` writes `c <= best_cost` (missing `+ penalty` on the RHS), collapsing `R_set` to `{best_s, t}` (greedy DP). On 200 randomized noisy-shift trials (`n=32, penalty=0.20`), live Python disagreed with exact DP on **`182 / 200` (`91.0%`)** trials (e.g., Trial 0: exact DP = **`[11, 18]`**, live Python = **`[11]`**, missing CP `18`).
   - By contrast, Rust [`hearth-probe/src/deep/pelt.rs:112`](../../../HearthAV/core/crates/hearth-probe/src/deep/pelt.rs#L112) implements the **exact** inequality (`base + seg_sse(tau, t) <= t_best + 1e-12`). Wave 1's `exp3` reported `0 B` C11-vs-Python divergence because its C11 port mirrored Python's buggy predicate!
2. **Naive Bounded `R_set` Tail-Drop Creates `15` Spurious Change-Points on Smooth Data:**
   - Fixing Python's PELT theorem exposes the real $O(n^2)$ C-DoS tail: on `64 MiB` (`1,024` blocks) of smooth or sub-penalty oscillating entropy, true unbounded PELT blows up to **`524,800` evaluations** (`max_r_set = 1,025`, `2.932 ms`).
   - Simply dropping the oldest entries when `|R_set| > 64` bounds compute (`63,520` evals, `0.379 ms`), **but** evicting `s = 0` manufactures **`15` spurious change-points** (`0` true CPs!). Mitigation: pin `s = 0` (plus sparse logarithmic checkpoints) alongside the sliding recent window.
3. **Live `hearthshell_gate.py:175` Embedded-`\x00` Fail-Open Hazard:**
   - On all 3 `\x00`-bearing payloads (`nul_before_cmd`, `nul_inside_cmd`, `nul_after_benign_ls`), `classify_clipboard_text()` returned **`is_cli=False, spoof_triggered=False, vetoes=["unreviewable"]`**. Any future C11 fast-path or downstream caller checking only `if not dec.is_cli:` silently passes NUL-smuggled payloads. Production contract MUST return an explicit `UNREVIEWABLE` / `FAIL_CLOSED` sentinel distinct from `CLEAN_NON_CLI`.
4. **Proven `HearthImmune` Fast-Reflex Decay Counterexample (`13` Violations) & INT8 Boundary Flips (`95–100 / 200`):**
   - Unlike `exp4` (which observed `0` violations on unit `0`), scanning all 8 live fast units found **`13` concrete monotonicity violations** of naive `z_hi`-only substitution. Example (`fast_unit = 4`, `h_prev = 1.0`, `phi_lo = 0.0`, `phi_hi = 0.08`): `z_lo = 0.838062`, `z_hi = 0.851603`, `af_lo = 0.0`, `af_hi = 0.012824` → **`h_actual(phi_lo) = 0.161938` > `naive_z_hi_ub = 0.159318`** (gap **`+0.00262`**). The hardened two-endpoint formula yields **`0.172686`** (`0` violations across all 8 units).
   - Right around `M1 = 0.35` (`200 / 200` targeted samples within `±0.05`), naive INT8 input quantization (`1/127` step) produced **`0.3112` max abs error** and **`95 / 200` (`47.5%`) decision flips**; `exp4`'s dense INT8 worst-case error (`0.0254854`) flipped **`100 / 200` (`50.0%`)** decisions. Hardened **FP32 scalar CSR** (`6.466e-8` max err) produced **`0 / 200` (`0.0%`)** decision flips.

---

## 3. Unified Compute Multiplier Audit Table (`CM-01`–`CM-16`)

Synthesizing every Wave 1 proposal (`exp1`–`exp4`) against Wave 2 adversarial probes (`exp5`):

| ID | Stage / Wave 1 Source | Proposed Compute Multiplier | Wave 1 Headline Gain | Audit Verdict | Mandatory Invariant Preconditions |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **`CM-01`** | Startup (`exp1`) | Lazy regex compilation + remove eager `hearthprobe` top-level import in `proc_inspect.py` | `98–203 ms` (`80–92%` single-shot latency) | **`ACCEPTED`** | First invocation of each deferred stage must compile/warm atomically before returning; zero skipped checks on cold path. |
| **`CM-02`** | Arch (`exp1`) | Collapse Python↔Rust duplication (`hearth-probe`/`hearth-fusion` single source of truth via persistent daemon) | `32,790` mirrored Py LOC; `66.73 J/hr` B2 | **`ACCEPTED`** | Fix Python `PELT` parity vs Rust `pelt.rs:112` during cutover; keep deterministic parity test suite green. |
| **`CM-03`** | eBPF (`exp1`, `exp2`) | Consolidate 12 overlapping `core/bpf/` multi-program LSM hooks + `TASK_STORAGE`/`INODE_STORAGE` | O(1) lookup; 2–3× fewer hook dispatches | **`ACCEPTED`** | Preserve `self.bpf.c` `ret != 0` short-circuit semantics and HearthWall opt-out isolation. |
| **`CM-04`** | eBPF / Power (`exp2`) | `BPF_RB_NO_WAKEUP` (`16 KiB`/`25 ms`) on AC + `0 Hz` / `60 s` watchdog replacing `4 Hz` polling | `330.0×` idle wakeup energy reduction (`59.4 → 0.18 J/hr`) | **`ACCEPTED`** | Retain `BPF_RB_FORCE_WAKEUP` unconditionally for `rb_priority`, denials, `TELEMETRY_SATURATION`, and tainted actors. |
| **`CM-05`** | Mem / `/proc` (`exp2`) | `PAGEMAP_SCAN` ioctl + Tier-00 delta `/proc` sweep | `18.40×` vs `smaps`, `28.79×` vs full `/proc` (`1.0` recall) | **`ACCEPTED`** | Keep linear `/proc/[pid]/pagemap` fallback for Linux `< 6.7`; never use pure-Python linear `pagemap` (`0.66×` slower than `smaps`). |
| **`CM-06`** | I/O / Cache (`exp2`, `exp5`) | Naive `(path, mtime_sec, size)` scan memoization cache | *(rejected naive shortcut)* | **`REJECTED`** | **4/4 proven bypasses** in `exp5` (same-second `utime`, sub-sec `mtime_ns`, rename-swap, inode-reuse). Replace with `CM-07`. |
| **`CM-07`** | I/O / Provenance (`exp2`, `exp5`) | fd-pinned `(dev, ino, ctime_ns, mtime_ns, size, ruleset_epoch)` + `mmap` `XorFilter8` + sorted exact table + `POSIX_FADV_DONTNEED` | `4,346.2×` cold open, `9.69×` E2E, `100%` eviction, `0.00%` div | **`ACCEPTED`** | Open with `O_RDONLY\|O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC`; reject `!S_ISREG`; exact-verify every AMF positive hit; pin OS provenance outside LRU (`0%` vs `100%` flood survival). |
| **`CM-08`** | Ledger / Hash (`exp2`) | `25 ms` group-commit WAL + keep OpenSSL `SHA-256` (`sha_ni`) | `17.86×` mixed (`250×` routine) fewer syncs; `1.465 GB/s` SHA-256 | **`ACCEPTED`** | Bypass batching with immediate synchronous `fsync` for `R3`/`R4`, tamper, and policy events. **Do not** swap `SHA-256` for `BLAKE2b` (`2.11×` slower on `sha_ni`). |
| **`CM-09`** | Scan Prefilter (`exp3`, `exp5`) | Single-pass C11 Aho-Corasick bitmask + selective regex (partitioned with unconditional literal-less fallback) | `202.40×` vs full seq, `7.54×` vs Py anchor (`0` mismatches) | **`REVISED`** | **Mandatory preconditions:** (1) carry `max_anchor_len - 1` overlap or persistent DFA state across chunks (`73/73` unoverlapped misses!); (2) route `!isascii()` buffers to Unicode-aware fallback (`9/10` ASCII-lower bypasses!); (3) unconditionally run literal-less partition (`61/180` top-level patterns); (4) reject 1-byte Teddy (`98.13%` hit density) in favor of 2/3-byte Teddy or AC. |
| **`CM-10`** | Info-Theory (`exp3`, `exp5`) | Fused C11 4-way unbanked histogram + exact `c·log2(c)` LUT + AVX2/AVX-512BW Friedman IoC | `368.44×` fused 64 KiB, `1,796.55×` IoC, `1.243e-14` err | **`REVISED`** | **Reject** coarse 256-bin `log2` LUT (`0.062234` edge-bin error). Use exact `c·log2(c)` table (`8.956e-16` err). Gate AVX-512 behind runtime/sustained crossover (see §5.4). |
| **`CM-11`** | Streaming (`exp3`, `exp5`) | Streaming PELT + Haar + SIMD multi-anchor (replacing serial AC DFA) | `50.17×` (`7.44 GiB/s` parity) / `12.10×` (`1.79 GiB/s` full 64 KiB) w/o serial AC | **`REVISED`** | (1) Fix live Python `hearthprobe_deep_stream.py:272` missing `+ penalty` bug (`182/200` mismatches!); (2) pin `s = 0` / sparse anchors when bounding `R_set` to prevent `15` spurious CPs; (3) replace serial 1-byte AC (`95.0%` wall time) with SIMD multi-literal prefilter. |
| **`CM-12`** | HearthShell (`exp3`, `exp5`) | C11 Stage-0/1 clipboard fast-rejection gate (`N >= 64` batched FFI for `< 1 KiB`) | `62.15×` `p50`, `131.55×` native `p99` (`96.0%` non-CLI) | **`REVISED`** | (1) Return explicit `UNREVIEWABLE` / `FAIL_CLOSED` sentinel on embedded `\x00` (never conflate with `is_cli=False`); (2) extend smuggling-guarded C11 coverage to YAML/CSS (`4.0%` tail pinning hybrid `p99` at `3.00×`). |
| **`CM-13`** | Exact Cascade (`exp4`, `exp5`) | Cost-ordered `OP-eFuse v2` branch-and-bound + `Subjective Logic` + `HearthProbe-ML` syntactic gate | `96.32%` cost reduction (95/4/1), `0` FN | **`ACCEPTED`** | Require tight pre-screen upper bounds (loose `2.15` cap drops gain to `49.04%`); guard `u_min < 0.65` for `microvm_rec` routing; evaluate all 3 `HearthProbe-ML` convergence disjunctions; hard invariants (`Integrity`, `canary`) bypass pruning. |
| **`CM-14`** | Edge ML Quant (`exp4`, `exp5`) | Dense AVX2/AVX-512-VNNI INT8 `hearth_immune_ml` + INT16 Q12 `adaptive.py` | *(slower than scalar CSR; `0.0255` err; `95–100/200` flips)* | **`REJECTED`** | Fails `< 1e-5` parity, doubles model RAM (`1,948 B` vs `873 B`), flips up to `50.0%` of boundary `M1` decisions. Replace with `CM-15`. |
| **`CM-15`** | Edge ML CSR (`exp4`, `exp5`) | Portable C11/Rust scalar CSR (`873 B` + `240 B`) + FP32 `adaptive.py` (`548 B`) + Delta-LIF + 2-endpoint decay bound | `38.5–81.9×` (`209.4×` Delta-LIF), `114.4–395.0×` AE; `1,661 B` L1d; `0/200` flips | **`ACCEPTED`** | Always compute fast-reflex upper bound at **both** `[z_lo, z_hi]` endpoints (`13` naive violations → `0`); avoid per-event Python `ctypes` (`~292 ns` > `158 ns` AE kernel). |
| **`CM-16`** | Flood Sketch (`exp2`, `exp4`, `exp5`) | `64 B` cache-line-isolated per-core `FloodAttributor` + keyed `ShadowSketch` | `23.57×` 6C / `61.28×` 12T `p99`; `7.94×` `rate_bucket`; `2/2` stealth | **`ACCEPTED`** | Bare Space-Saving (`0/2` stealth) is **insufficient**; pairing with zero-eviction `ShadowSketch` and **keyed** SipHash (`1,562` vs `50,000` unkeyed FNV-1a collisions) is mandatory. |

---

## 4. Detailed Adversarial Probe Evidence

### 4.1 Prefilter, Chunk-Boundary, Unicode & HearthShell Evasion (`Probe 1`)

- **Cross-chunk `64 KiB` boundary splits (`73` cases across 7 real anchors):** Naive reset-per-chunk AC missed **`73 / 73`** (`100.0%`). Example: `memfd_create` at byte `65,535` (`split_in_first_chunk = 1`). Both overlapped streaming (`16 B = max_len - 1`) and persistent DFA state achieved **`0 / 73` misses**.
- **Unicode case-folding vs ASCII-only SIMD lowering (`10` cases):**

| Probe Case | Anchor | Python `re.IGNORECASE` | ASCII SIMD Hit | Bypass? | `str.lower()` | `NFKC.lower()` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `kelvin_sign_k` (`\u212aeyrings`) | `keyrings` | `true` | `false` | **`YES`** | `true` | `true` |
| `kelvin_invoke` (`invo\u212ae-expression`) | `invoke-expression` | `true` | `false` | **`YES`** | `true` | `true` |
| `kelvin_kwallet` (`\u212awallet-query`) | `kwallet-query` | `true` | `false` | **`YES`** | `true` | `true` |
| `long_s_secret_tool` (`\u017fecret-tool search`) | `secret-tool` | `true` | `false` | **`YES`** | `false` | `true` |
| `long_s_cookies` (`cookie\u017f.sqlite`) | `cookies.sqlite` | `true` | `false` | **`YES`** | `false` | `true` |
| `long_s_aws` (`.aw\u017f/credentials`) | `.aws/credentials` | `true` | `false` | **`YES`** | `false` | `true` |
| `long_s_ssh_id` (`.\u017fsh/id_rsa`) | `.ssh/id_` | `true` | `false` | **`YES`** | `false` | `true` |
| `turkish_dotted_I_re` (`FromBase64Str\u0130ng(`) | `frombase64string` | `true` | `false` | **`YES`** | `false` | `false` |
| `turkish_dotless_i_re` (`met\u0131data`) | `imds` | `true` | `false` | **`YES`** | `false` | `false` |
| `fullwidth_curl` (`\uff43\uff55\uff52\uff4c ...`) | `curl` | `false` | `false` | `no` | `false` | **`true`** |

- **Live `hearthprobe_acg_rules.py` literal-less inventory reconciliation (`180` top-level `re.Pattern` objects):**
  - Strictly literal-less recursively (zero guaranteed literal even across `SUBPATTERN`/`BRANCH`): **`61 / 180` (`33.89%`)**
  - Lacking a top-level `>= 2`-char literal sequence: **`104 / 180`** (vs `exp3`'s heuristic `81`)
  - Lacking a recursive shared `>= 2`-char literal: **`95 / 180`**
  - Lacking a `>= 2`-char literal on at least one branch: **`27 / 180`**
  - Table rules using `re.IGNORECASE`: **`47 / 161`** (vulnerable to the ASCII-lower mismatch above without `!isascii()` fallback)
  - Synthetic literal-less bypass test (`9` live matching patterns): naive literal-only prefilter dropped **`4 / 9`**; hardened partitioned fallback caught **`9 / 9`**.
- **Live `hearthshell_gate.py` smuggling audit (`17` probes):** `12 / 12` non-NUL spoof/smuggling probes caught (`0` bypasses); `2 / 2` benign YAML/CSS controls passed (`0` FPs); **`3 / 3` NUL-embedded payloads returned `is_cli=False, vetoes=["unreviewable"]`** (caller must fail closed on `unreviewable`).

### 4.2 Cache, Provenance, TOCTOU & Thrashing (`Probe 2`)

| Attack / Edge Case | Naive `(path, mtime_sec, size)` | Hardened `(dev, ino, ctime_ns, mtime_ns, size, epoch)` | Notes |
| :--- | :---: | :---: | :--- |
| Same-second `utime`-preserved tamper | **BYPASSED (`true`)** | **CAUGHT (`false`)** | `ctime_ns_changed: true` |
| Sub-second `mtime_ns` tamper | **BYPASSED (`true`)** | **CAUGHT (`false`)** | Sub-second drift hidden by `int(st_mtime)` |
| Atomic `os.replace` rename-swap + `utime` | **BYPASSED (`true`)** | **CAUGHT (`false`)** | `ino` + `ctime_ns` changed |
| Unlink + recreate inode reuse + `utime` | **BYPASSED (`true`)** | **CAUGHT (`false`)** | `same_inode_reused: true`; `ctime_ns` caught it |
| Hardlink alias tamper + `utime` | — | **CAUGHT (`false`)** | Shared hardened key (`true`), `ctime_ns` bumped |
| Symlink (`O_NOFOLLOW`) | — | **REJECTED (`ELOOP`)** | Fail-closed |
| Named FIFO (`O_NONBLOCK`) | — | **REJECTED (`!S_ISREG`)** | **`0.0312 ms`**, zero hang |
| `10,000`-file thrash flood (`cap=256`, `64` hot) | `0 / 64` (**`0.0%`** LRU) | `36 / 64` (**`56.25%`** W-TinyLFU) | Pinned OS provenance: **`64 / 64` (`100.0%`)** |

### 4.3 Numeric Quantization & Early-Exit Bounds (`Probe 3`)

- **`log2` LUT edge bins (`N = 65,536`):** Naive 256-bin linear LUT peaked at **`0.062234` abs error** on `[1]*255 + [65281]` (`0.005358` on single outlier `1/65536`), whereas exact `c·log2(c)` count LUT achieved **`8.956e-16` max abs error** (`0.0` on `zero`, `delta_spike`, `uniform`, `bimodal`).
- **`HearthImmune` targeted boundary sensitivity (`200 / 200` samples within `±0.05` of `M1 = 0.35`):** Input INT8 (`1/127` step) = **`0.311159` max err / `95` flips**; `exp4` dense INT8 worst-case (`0.0254854`) = **`100` flips**; FP32 scalar CSR = **`6.466e-8` max err / `0` flips**.
- **`OP-eFuse v2` quiet-prefix + late-stage spike (`Memory = Static = 2.15`):** Full score = **`3.956405`** (`>= 2.65`), 5-plane zero prefix = **`0.0`** → naive optimistic FN = **`1`**; exact conservative upper bound = **`6.095627`** → `would_skip = false`, FN = **`0`**.
- **Subjective Logic opaque state (`w_mal = 0.0`, `cov = 0.10`, `is_opaque_unpacked = True`):** `u = 1.0` (`>= 0.65`) → naive `w_m == 0` skip drops `microvm_rec`; hardened `u_min < 0.65` guard catches it.
- **`HearthImmune` decay endpoint (`13` naive `z_hi`-only violations across 8 fast units):** Counterexample unit `4` (`h_prev=1.0`, `phi=[0.0, 0.08]`): `h_actual(phi_lo) = 0.161938` > `naive_z_hi_ub = 0.159318` (gap `+0.00262`); hardened 2-endpoint UB = `0.172686` (`0` violations).

---

## 5. C-DoS & Microarchitectural Stress Results (`Probe 4`)

### 5.1 Prefilter Hit-Storm & ReDoS Sanity
- **`64 KiB` storm doc hitting all `149 / 149` unique anchors (`161` rules):** Sequential = **`106.408 ms`** (`32` hits) vs prefiltered storm = **`105.711 ms`** (`32` hits, **`exact_parity: true`**, worst-case ratio = **`0.9934×`** — well inside `<= 1.25×`).
- **ReDoS sanity (`64 KiB` repetitive inputs):** Max single live ACG rule = **`4.766 ms`** (`pipes_repeat:autostart_write`).

### 5.2 PELT `O(n^2)` Collapse vs Live Bug vs Capped-64 (`16 MiB` & `64 MiB`)

| Buffer / Regime | Live Python Over-Pruned (`c <= best`) | True PELT Unbounded (`c <= best + pen`) | True PELT Capped-64 (`max_r_set=64`) |
| :--- | :---: | :---: | :---: |
| `16 MiB` (`256` blk) `smooth` | `0.023 ms` · `511` evals · `R=2` | `0.196 ms` · `32,896` evals · `R=257` · **`0` CPs** | `0.099 ms` · `14,368` evals · `R=64` · **`3` spurious CPs!** |
| `16 MiB` `alternating_high_low` | `0.010 ms` · `511` evals · `R=2` | `0.007 ms` · `511` evals · `R=2` · `255` CPs | `0.007 ms` · `511` evals · `R=2` · `255` CPs |
| `64 MiB` (`1,024` blk) `smooth` | `0.038 ms` · `2,047` evals · `R=2` | `2.926 ms` · **`524,800` evals** · **`R=1,025`** · **`0` CPs** | `0.367 ms` · `63,520` evals · `R=64` · **`15` spurious CPs!** |
| `64 MiB` `sub_penalty_oscillation` | `0.022 ms` · `2,047` evals · `R=2` | `2.932 ms` · **`524,800` evals** · **`R=1,025`** · **`0` CPs** | **`0.379 ms`** (`0.1293×`) · `63,520` evals · `R=64` · **`15` spurious CPs!** |

### 5.3 Rotating-Lineage & Targeted Hash-Collision Flood (`200,000` Events, `256` Lineages)
- **Keyed SipHash-style `ShadowSketch` (`65,536 B`) + Space-Saving (`512 B`):** `SS` stealth = **`0/2`**, `Shadow` stealth = **`2/2`**, stealth-bucket collisions = **`1,562`** (`~0.78%`, matching uniform `200,000 / 2,048`).
- **Unkeyed FNV-1a targeted collision flood:** `SS` stealth = **`0/2`**, `Shadow` stealth = **`2/2`**, stealth-bucket collisions = **`50,000`** (**`32.0×` higher** — exact `100%` targeting of `i % 4 == 0` flood events!). Keyed SipHash-2-4 (already used in `hearth-wall/src/inbound/sketch.rs`) is mandatory.

### 5.4 Rocket Lake AVX-512 vs AVX2 Sustained & Mixed-Scalar Probe

> **Critical Host Caveat:** `scaling_governor = powersave` and **`scaling_max_freq_khz = 3900000`** (`3.90 GHz`). Turbo boost above base clock is disabled on this host (`before`: `3893–3909 MHz`, `after`: `3899–3906 MHz`), so Intel's classic `4.9 GHz → lower license bin` AVX-512 turbo-downclocking penalty **cannot manifest here**. Do **not** extrapolate zero hysteresis to unlocked turbo desktop/laptop SKUs without re-measuring!

| Micro-Benchmark | AVX2 Median (ms) | AVX-512 Median (ms) | AVX-512 Speedup vs AVX2 | Scalar Slowdown After SIMD |
| :--- | :---: | :---: | :---: | :---: |
| Short burst (`64 KiB × 500`, L2-hot) | **`0.494`** | `0.517` | **`0.9564×`** *(4.4% slower!)* | — |
| Sustained sweep (`16 MiB × 12`, L3/DRAM) | `9.335` | **`8.320`** | **`1.1220×`** *(12.2% faster)* | — |
| Mixed SIMD + FMA + scalar chain (`total`) | `14.826` (`11.733`+`3.092`) | **`14.246`** (`11.152`+`3.095`) | **`1.0407×`** | `1.0001×` (AVX2) vs `1.0015×` (AVX-512) |

Even with turbo locked at `3.90 GHz`, AVX-512 **lost by 4.4%** on short `64 KiB` bursts and delivered only **`+4.1%` to `+12.2%`** on heavy sustained sweeps. HearthAV should therefore ship **AVX2 as default x86-64 vector path** and gate AVX-512 strictly to sustained multi-MiB scans after per-microarchitecture runtime benchmarking.

---

## 6. Final Audit Sign-Off & Remediation Priority

1. **P0 — Fix live `PELT` pruning inequality (`hearthprobe_deep_stream.py:272`):** Change `c <= best_cost` → `c <= best_cost + penalty` to match Rust `pelt.rs:112` and Killick et al. (2012), paired with `s = 0` + sparse logarithmic checkpoint capping (never blind tail truncation).
2. **P0 — Enforce `UNREVIEWABLE` fail-closed contract in HearthShell:** Ensure any C11 fast-path or caller of `hearthshell_gate.classify_clipboard_text()` distinguishes `vetoes=["unreviewable"]` (`\x00`-bearing input) from clean non-CLI text.
3. **P1 — Hard-block rejected shortcuts:** Never deploy `mtime_sec`-only caching (`CM-06`), unoverlapped chunked AC, ASCII-only lowering without `!isascii()` fallback, literal-only prefilters dropping `61/180` literal-less patterns, 1-byte Teddy, coarse 256-bin `log2` LUTs, dense INT8 `HearthImmune` (`CM-14`), or unkeyed FNV-1a flood sketches.
4. **P1 — Ship `CM-15` scalar CSR FP32 + 2-endpoint decay bound & `CM-16` keyed `ShadowSketch`:** Preserves `0.00%` decision flips (`0/200`), `0` decay monotonicity violations (`13 → 0`), and `2/2` stealth retention inside `~1.6 KiB` ML + `64.5 KiB` sketch L1/L2 budgets.
