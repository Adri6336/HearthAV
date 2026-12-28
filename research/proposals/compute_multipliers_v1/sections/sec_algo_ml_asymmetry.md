# Algorithmic, Exact-Cascade, Edge-ML & Asymmetry Compute Multipliers

**Track:** `algo-ml-scientist` · **Hypotheses:** `H9`, `H10`, `H11` · **Data:** [`exp4_results.json`](../reports/exp4_results.json) · **Reproducer:** [`exp4_exact_cascades_and_ml_multipliers.py`](../experiments/exp4_exact_cascades_and_ml_multipliers.py)

> **Host & Measurement Provenance.** All empirical measurements in this section were executed on **Linux `7.2.15-76070215-generic` x86_64**, **Intel Core i5-11600K** (6C/12T, L1d 48 KiB/core, L2 512 KiB/core, L3 12 MiB; AVX2, FMA, AVX-512F/BW/VL/VNNI/VBMI/VBMI2/VPOPCNTDQ), **Python `3.10.12`**, **GCC `11.4.0`**. No `rustc` binary is installed on this host, so Rust crates (`hearth-fusion`, `hearth-wall`) were audited statically while live Python modules were executed directly via flat `HearthAV/src/*` imports. All C11/SIMD/pthread microkernels were compiled inside `tempfile.TemporaryDirectory()` (`temp_binaries_cleaned: true`; zero binaries left in the repository) using strict IEEE-754 `-O3` without `-ffast-math`. Every quantitative fixture is 100% benign synthetic telemetry.

---

## 1. Executive Summary & Hypothesis Verdicts

| ID | Falsifiable Hypothesis (`H1`) | Null Hypothesis (`H0`) | Acceptance Gate | Primary Measured Result (`exp4_results.json`) | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **H9** | Exact monotonic branch-and-bound early exit reduces average multi-stage pipeline compute by `>= 60%` on realistic mixed workloads with strictly `0.00%` false-negative rate relative to exhaustive evaluation. | Compute reduction is `< 60%`, or any skipped evaluation produces `>= 1` false negative (`FNR > 0`). | `cost_red >= 60%` AND `FN == 0` across all proofs | **96.32%** cost-weighted reduction (**94.99%** stage skip) on 95/4/1 mixed workload; **86.78%** on 80/15/5; **61.51%** on 50/25/25; **0 FN** across every proof & workload (including 5,000-sample adversarial borderline stress test). | **ACCEPTED** *(with explicit caveat: loose cap-only bounds yield 49.04%, and adversarial borderline workloads degrade gracefully to 0.0% skip)* |
| **H10** | C11/SIMD kernelization of `hearth_immune_ml` + `adaptive` autoencoder achieves `>= 25x` active-tick speedup and fits within `< 4 KiB` L1d cache with `< 1e-5` score parity. | Active-tick speedup is `< 25x`, combined L1d footprint `>= 4 KiB`, or max abs error `>= 1e-5`. | `speedup >= 25x`, `bytes < 4096`, `max_err < 1e-5` | `hearth_immune_ml` CSR scalar: **38.52x** vs `_liquid_step` (**81.88x** vs active `observe()`, **209.40x** mixed w/ Delta-LIF), **max err `8.0e-8`**. `adaptive` FP32 scalar: **114.43x** vs `layer()` fwd (**394.98x** vs train `observe()`), **max err `2.89e-8`**. Combined L1d working set: **`1,661 B`** (`873 + 240 + 548 B`, 3.4% of one core's 48 KiB L1d). | **ACCEPTED** *(critical negative result: dense AVX2/VNNI INT8 activation quantization is slower and introduces `0.0255` error!)* |
| **H11** | Cache-line-isolated (`64 B`) per-core sketching reduces multi-threaded adversarial flood tail latency (`p99`) by `>= 3x` vs shared contended counters while maintaining `100%` retention of low-rate stealthy attacks. | `p99` reduction is `< 3x` at 6 cores, or stealth-signal retention is `< 100%`. | `p99_speedup >= 3x` AND `stealth_ret == 100%` | At **6 physical cores**: **23.57x** `p99` speedup vs `shared_mutex` (`171 ns` vs `4,030 ns`), **3.05x** vs `shared_atomic_packed` (`521 ns`), **1.15x** vs `per_thread_packed` (`196 ns`). At **12 threads**: **61.28x** vs mutex, **3.02x** vs atomic-packed. Paired `ShadowSketch` retains **100.0%** of low-rate stealthy lineages vs **0.0%** for bare 32-slot Space-Saving. | **ACCEPTED** *(note: `ShadowSketch` pairing is mandatory — bare Space-Saving alone retains 0.0% stealth under rotating fork floods)* |

---

## 2. Live Codebase Audit

The following live production files (strictly read-only during this research) were audited line-by-line:

| File | LOC | Key Algorithmic Structure & Compute Hotspots |
| :--- | ---: | :--- |
| [`HearthAV/src/immune/hearth_immune_ml.py`](../../../../HearthAV/src/immune/hearth_immune_ml.py) | 1,223 | `M10f` zero-equilibrium dual-scale Bateman 4-pillar sparse monotone NCP: `D_IN=16`, `H_FAST=8`, `H_SLOW=14` (`H_SLOW_DT=7`, `H_SLOW_EVT=7`, `k=1,2` exact Bateman integrators driven by `k=9`), `R_DIM=15`, **`150` non-zero UINT8 weights** (`27 + 27 + 31 + 65`, 81.48% sparse, `MODEL_INT8_BYTES=804`). All weights and `ALPHA_S`, `BETA_S`, `W_R2` verified `>= 0`. Pure-Python `_liquid_step` executes `24+` transcendental calls (`exp`, `log1p`, `tanh`, `pow`) plus Python dict/list allocations and `RLock` acquisition (`observe()` L901–1006). |
| [`HearthAV/src/monitoring/adaptive.py`](../../../../HearthAV/src/monitoring/adaptive.py) | 709 | Online `12 -> 5 -> 12` sigmoid bottleneck autoencoder (`D=12, H=5`, 137 weights/biases = `548 B` FP32 / `1,096 B` FP64). **Non-monotone** (signed weights in `[-8, 8]`). Uses Huber-weighted L2-clipped SGD with anchor & window L2-ball projections (`_project_l2_ball`, L220–229) and median/MAD window sorting (`robust_stats`, L348–363). |
| [`HearthAV/src/scanning/hearthprobe_ml.py`](../../../../HearthAV/src/scanning/hearthprobe_ml.py) | 476 | Stage-4B O(n) statistical obfuscation scorer (128 KiB cap). Already implements a syntactic early-exit gate at L267–272 (`if not (has_reflection or has_dyn_exec): return`). Linear-margin fusion (`max = 14.5`, threshold `7.5`, L360–403), **plus** two disjunctive convergence overrides (`converged_reflect_loader`, `converged_hex_xor_loader`) forcing `score = 8.0` at L439–440. |
| [`HearthAV/src/scanning/hearthprobe_deep_rules.py`](../../../../HearthAV/src/scanning/hearthprobe_deep_rules.py) | 1,553 | `compute_subjective_opinion()` (L1428–1483): Subjective Logic `omega = (b, d, u, a)`, dissonance, strictly monotone `risk_score_100 = 100 * w_mal / (w_mal + 2)`, and `e_deep = exp(min(2.15, 0.55 * w_mal))`. Note: [`hearthprobe_deep.py`](../../../../HearthAV/src/scanning/hearthprobe_deep.py#L995) triggers `microvm_rec` whenever `u >= 0.65`, even at `w_mal == 0`. |
| [`HearthAV/src/monitoring/hearth_mesh.py`](../../../../HearthAV/src/monitoring/hearth_mesh.py) & [`hearth_mesh_rules.py`](../../../../HearthAV/src/monitoring/hearth_mesh_rules.py) | 1,897 / 1,284 | Python parity mirror of `hearth-fusion::mesh`. `OP-eFuse v2` 8-plane convex mixture (`W_NULL=0.02`, `W_AVG=0.04`, `6 * W_PAIR=0.24`, `W_PROD=0.70`, exact sum `1.0`), `PER_PLANE_LOG_CAP=2.15`, `R1..R4 = (1.05, 1.95, 2.65, 3.95)`, `EVSI-Cue v2` smooth thermal/SoC shadow price `lambda_eff` (`shadow_price_lambda`, L1064–1088). |
| [`HearthAV/core/crates/hearth-fusion/src/mesh/{mod,efuse,voi,cluster}.rs`](../../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs) | 2,193 / 1,321 / 930 / 517 | Zero-`unsafe` Rust core (`<= 640 KiB` fixed budget). `CauseSlot` (`32 B`, 16 slots/entity, `MAX_SLOTS_PER_PLANE=6`), `PlaneEvidence` (`32 B`), `PrecedenceRecord` (`16 B`), `CTEG-2` `SessionCluster` (`64` hot + `64` cold, `16` contribs/cluster), `VoiGovernor` (`25 ms` Race-to-Idle coalescer, `<= 21 wakes/min` Battery ceiling, `CueKind::energy_cost` from `0.05` to `4.50`). Uses `BTreeMap` in `BoundedTable` (`mod.rs:312`) and `SessionClusterTable` (`cluster.rs:364`) — heap-node pointer chasing under high churn. |
| [`HearthAV/core/crates/hearth-wall/src/{flood,slots,queue}.rs`](../../../../HearthAV/core/crates/hearth-wall/src/flood.rs) & [`inbound/sketch.rs`](../../../../HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs) | 449 / 216 / 176 / 346 | `FloodAttributor`: L1-resident (`<= 2 KiB`) 32-slot Space-Saving heavy-hitter attributor (`flood.rs:62–67`). Single-threaded `&mut self` structure — requires external locking or per-core sharding when fed by multi-core eBPF/packet workers. `ShadowSketch` (`2 x 2048` cells = `64 KiB`, `sketch.rs:49–53`) and `PrefixSketch` (`64 KiB + 32 KiB = 96 KiB`) provide zero-eviction decaying stealth retention using SipHash-2-4. |

---

## 3. Exact Lossless Cascade & Branch-and-Bound Early-Exit Theorems (`H9`)

Let a detection pipeline consist of ordered stages $S_1, S_2, \dots, S_K$ with nonnegative compute/energy costs $c_1 \le c_2 \le \dots \le c_K$ and final binary predicate $D(z) = \mathbb{1}[f(z) \ge \tau \land g(z) \ge m]$, where $z = (z_1, \dots, z_K)$ is the vector of stage outputs. After evaluating prefix $S_{1..k}$, suppose every unevaluated output $z_j$ ($j > k$) is deterministically bounded inside a certified interval $[z_j^{\text{lo}}, z_j^{\text{hi}}]$.

**Meta-Theorem (Exact Zero-FN Pruning & Early Accept).** If $U_k \ge \sup_{z_{>k} \in [z^{\text{lo}}, z^{\text{hi}}]} f(z_{1..k}, z_{>k})$ and $G_k^{\text{hi}} \ge \sup g(z_{1..k}, z_{>k})$, then skipping $S_{k+1..K}$ whenever
$$U_k < \tau \quad \lor \quad G_k^{\text{hi}} < m$$
has strictly $P(\text{FN} \mid \text{skip}) = 0$ and $P(\text{FP} \mid \text{skip}) = 0$ (exact verdict equivalence). Dually, if $L_k \le \inf f(z_{1..k}, z_{>k})$ and $G_k^{\text{lo}} \le \inf g(z_{1..k}, z_{>k})$, then early-accepting whenever $L_k \ge \tau \land G_k^{\text{lo}} \ge m$ also has strictly zero error relative to exhaustive evaluation.

### 3.1 Theorem 1 — `OP-eFuse v2` Exact Convex-Mixture Early Exit

In [`efuse.rs:708–739`](../../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L708-L739) and [`hearth_mesh_rules.py`](../../../../HearthAV/src/monitoring/hearth_mesh_rules.py), let $\ell_p = \max(0, \ln e_p) \in [0, c_p]$ where $c_p = \text{PER\_PLANE\_LOG\_CAP} = 2.15$ for non-invariant planes ($p \ne \text{Integrity}$, and not a verified canary). Define:
$$F(\ell) = \max\!\left(0,\; \operatorname{LogSumExp}\!\Big(\ln W_{\text{null}},\; \ln W_{\text{avg}} + \ln\tfrac{1}{8}\textstyle\sum_{p=0}^7 e^{\ell_p},\; \{\ln W_{\text{pair}} + \ell_a + \ell_b\}_{(a,b)\in\mathcal{P}},\; \ln W_{\text{prod}} + \textstyle\sum_{p=0}^7 \ell_p\Big)\right)$$
with $W_{\text{null}} = 0.02$, $W_{\text{avg}} = 0.04$, $W_{\text{pair}} = 0.04$ ($|\mathcal{P}| = 6$), $W_{\text{prod}} = 0.70$, exact sum $1.00$.

**Proof.** For every coordinate $p \in \{0,\dots,7\}$:
1. $e^{\ell_p}$ is strictly increasing in $\ell_p$, so $\ln(\frac{1}{8}\sum e^{\ell_p})$ is strictly increasing in $\ell_p$.
2. Every pair term $\ell_a + \ell_b$ is non-decreasing in $\ell_p$.
3. The full product term $\sum \ell_p$ is strictly increasing in $\ell_p$.
4. $\operatorname{LogSumExp}$ is strictly increasing in every argument (since $\partial \operatorname{LSE}/\partial t_i = \operatorname{softmax}_i(t) > 0$).

Hence $F$ is **globally monotone non-decreasing** on $\mathbb{R}_{\ge 0}^8$. With active-plane count $G(\ell) = \sum_{p=0}^7 \mathbb{1}[\ell_p \ge 0.45]$ (also monotone non-decreasing), setting $\ell_p^{\text{hi}} = c_p^{\text{rem}}$ on unevaluated planes and $\ell_p^{\text{lo}} = 0$ yields exact bounds $U_k = F(\ell^{\text{hi}})$, $L_k = F(\ell^{\text{lo}})$, $G_k^{\text{hi}} = G(\ell^{\text{hi}})$, $G_k^{\text{lo}} = G(\ell^{\text{lo}})$. Hard invariants (`hard_integrity`, `hard_canary`) bypass pruning unconditionally. **Empirical verification:** `0 / 10,000` monotonicity violations; parity error vs live `hmr.convex_mixture_log_e` = **`3.55e-15`** (exact IEEE-754 machine epsilon). $\blacksquare$

### 3.2 Theorem 2 — Subjective Logic `(b, d, u, a)` Exact Risk & Projection Bounds

In [`hearthprobe_deep_rules.py:1428–1483`](../../../../HearthAV/src/scanning/hearthprobe_deep_rules.py#L1428-L1483), given malicious weight $w_m \ge 0$, benign weight $w_b \ge 0$, coverage $c \in [0,1]$, clarity $\kappa \in [0,1]$, base rate $a \in [0,1]$, and $u_{\text{cov}} = 1 - c\kappa$:
- $R(w_m) = \frac{100 w_m}{w_m + 2}$ has $\frac{\partial R}{\partial w_m} = \frac{200}{(w_m+2)^2} > 0$ and $\frac{\partial R}{\partial w_b} \equiv 0$ (provably **immune to benign padding**).
- $e_{\text{deep}}(w_m) = \exp(\min(2.15, 0.55 w_m))$ is non-decreasing in $w_m$ and invariant to $w_b$.
- Projected probability $P(w_m, w_b) = b + a u = (1 - u_{\text{cov}})\frac{w_m + 2a}{w_m + w_b + 2} + a u_{\text{cov}}$ satisfies $\frac{\partial P}{\partial w_b} \le 0$ and $\frac{\partial P}{\partial w_m} = (1 - u_{\text{cov}})\frac{w_b + 2(1-a)}{(w_m+w_b+2)^2} \ge 0$ for all $a \in [0,1]$. Therefore, over $w_m \le w_m^{\text{hi}}$ and $w_b \ge 0$, $P \le P(w_m^{\text{hi}}, 0)$ is an exact upper bound.

**Critical Safety Caveat (from live code).** [`hearthprobe_deep.py:995`](../../../../HearthAV/src/scanning/hearthprobe_deep.py#L995) triggers `microvm_rec` whenever $u \ge 0.65$ **even at $w_m = 0$** (observed in **3,631 / 5,000** sampled low-coverage opaque states). Therefore, early-exit skipping is lossless for `risk_score_100` and `e_deep` verdicts, and **must** additionally guard $u_{\min} < 0.65$ whenever `microvm_rec` routing is enabled. **Empirical verification:** `0 / 5,000` violations across `risk_score_100`, benign-padding invariance, `e_deep`, and `projected_ub`; `96.41%` stage skip with `0 / 175` FN at threshold `risk >= 50.0`. $\blacksquare$

### 3.3 Theorem 3 — `HearthProbe-ML` Syntactic & Disjunctive Gate Exactness

In [`hearthprobe_ml.py:229–473`](../../../../HearthAV/src/scanning/hearthprobe_ml.py#L229-L473), Stage 4B already executes an exact syntactic early exit at L267 (`if not (has_reflection or has_dyn_exec): return`). On 120 benign synthetic scripts, **`100 / 120` (83.33%)** exited early at **`25.05 us`** avg vs **`411.17 us`** avg for full obfuscated-script scoring (16.4x faster), with `0` FP and `10 / 10` detection on synthetic obfuscated fixtures. The Stage-6 linear margin sums to at most `14.5` (`2.5 + 3.0 + 2.5 + 2.5 + 2.0 + 2.0`) against convergence threshold `7.5`. **Subtle live-code caveat:** lines `439–440` force `score = 8.0` when `converged_reflect_loader` or `converged_hex_xor_loader` fires even if raw score `< 7.5`; hence exact Stage-6 pruning must evaluate all **three** convergence disjunctions, not only the additive margin upper bound.

### 3.4 Theorem 4 — `HearthImmune` Gate-Aware Monotone NCP Branch-and-Bound

All `150` NNZ weights in [`hearth_immune_ml.py`](../../../../HearthAV/src/immune/hearth_immune_ml.py#L115-L220) plus `_ALPHA_S`, `_BETA_S`, and `_W_R2` are strictly non-negative (`weights_nonnegative: true`), and `_project_phi(x)` (L337–373) is componentwise non-decreasing (`0 / 2,000` violations for random $x \le x'$).

**Subtle Decay Non-Monotonicity in the Fast-Reflex Gate.** For each fast unit $i \in \{0..7\}$ (`hearth_immune_ml.py:720–734`),
$$h_i^{\text{next}} = (1 - z_i)\, h_i^{\text{prev}} + z_i\, a_i^f, \qquad z_i = 1 - e^{-\min(25, \Delta t_w \operatorname{softplus}(z_i^a)/\tau_i^f)}.$$
Although both $a_i^f$ and $z_i$ are non-decreasing in $\phi$, the partial derivative $\partial h_i^{\text{next}} / \partial z_i = a_i^f - h_i^{\text{prev}}$ is **negative** whenever a previously hot unit is decaying ($a_i^f < h_i^{\text{prev}}$). Substituting $z_i^{\text{hi}}$ alone can therefore **under-estimate** $h_i^{\text{next}}$ and create false negatives! Because $h_i^{\text{next}}(z_i)$ is affine in $z_i \in [z_i^{\text{lo}}, z_i^{\text{hi}}]$, its exact supremum is attained at an endpoint:
$$h_i^{\text{hi}} = \max\!\big((1 - z_i^{\text{lo}})\, h_i^{\text{prev}} + z_i^{\text{lo}}\, a_i^{f,\text{hi}},\;\; (1 - z_i^{\text{hi}})\, h_i^{\text{prev}} + z_i^{\text{hi}}\, a_i^{f,\text{hi}}\big).$$
Slow units ($k \notin \{1,2\}$), exact Dual-Scale Bateman integrators (`u_mid`, `u_lat`), and the 4-pillar ReLU conjunction readout are unconditionally monotone in $\phi^{\text{hi}}$ and $h^{\text{hi}}$. **Empirical verification:** `0 / 2,000` gate-aware upper-bound violations across mixed growing & decaying hot states. Zero-$\phi$ cold-state probability is **`0.010889`** (`<< 0.35` M1 anchor), yielding **`95.22%`** exact zero-$\phi$ skip (`0 / 477` FN) on 95/4/1 and **`80.91%`** (`0 / 1,905` FN) on 80/15/5. Note that [`adaptive.py`](../../../../HearthAV/src/monitoring/adaptive.py) has **signed** weights in `[-8, 8]`, so monotone pruning does **not** apply there; exact pruning on `adaptive.py` requires Cauchy-Schwarz / Lipschitz bounds around a reference input. $\blacksquare$

*(Note on `naive_z_hi_only_violations_on_decay`: our specific `unit 0` probe at `p_dec_hi=[0.5]*16` recorded `0` violations because `unit 0`'s specific bias/weights drove `af_hi` high enough on that vector; the analytical counterexample holds strictly whenever $a_i^f(\phi^{\text{hi}}) < h_i^{\text{prev}}$ and $z_i^{\text{lo}} < z_i^{\text{hi}}$.)*

### 3.5 Empirical `OP-eFuse v2` Cascade Results (Cost Order from `voi.rs:326–337`)

Evaluation order: `Intent (0.05) -> Integrity (0.10) -> Kernel (0.05) -> Network (0.15) -> Deception (0.35) -> Immune (0.40) -> Memory (1.00) -> Static (2.20)`.

| Workload Mix | Bounds | $N$ | Positives | FN / FP | Avg Stages (of 8) | Stage Skip % | Cost-Weighted Reduction % |
| :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: |
| **95% benign / 4% grey / 1% mal** | Tight stage bounds | 10,000 | 97 | **0 / 0** | 0.40 | **94.99%** | **96.32%** |
| **95% benign / 4% grey / 1% mal** | Loose cap-only (`2.15`) | 10,000 | 97 | **0 / 0** | 7.04 | 12.00% | **49.04%** *(below 60% gate!)* |
| **80% benign / 15% grey / 5% mal** | Tight stage bounds | 10,000 | 478 | **0 / 0** | 1.34 | **83.30%** | **86.78%** |
| **50% benign / 25% grey / 25% mal** | Tight stage bounds (`R3`) | 10,000 | 2,475 | **0 / 0** | 3.45 | 56.92% | **61.51%** |
| **50% benign / 25% grey / 25% mal** | Tight + Early Accept (`R4`) | 10,000 | 1,785 | **0 / 0** | 2.15 | **73.13%** | **86.77%** |
| **100% Adversarial Borderline** | Tight (`R3`, worst case) | 5,000 | 0 | **0 / 0** | 8.00 | **0.00%** | **0.00%** *(graceful fallback)* |

**Key Insight.** Loose cap-only bounds (`<= 2.15` for every unrun plane) cut `OP-eFuse` savings nearly in half (`96.32% -> 49.04%`), because two unrun planes with unknown cap `2.15` can still exceed `R3 = 2.65`. **Tight cheap pre-screens** (e.g., checking whether a process touched any writable/downloaded file or anomalous VMA before paying `2.20` for `Static` or `1.00` for `Memory`) are what unlock the `96.32%` multiplier.

---

## 4. C11 / SIMD Edge-ML Microkernel Results (`H10`)

Exact live weights were extracted directly from `hearth_immune_ml.py` (150 NNZ UINT8 CSR + biases/taus/scales) and `adaptive.py` (`random.Random(760)` `12 -> 5 -> 12` weights) and benchmarked over 200 iterations × 1,000-step **unsaturated** trajectories covering the full sigmoid range (`[0.010889, 1.0]`).

### 4.1 `hearth_immune_ml` (`M10f` Dual-Scale Bateman 4-Pillar Sparse NCP)

| Implementation | p50 (ns) | p99 (ns) | Speedup vs Py `_liquid_step` | Speedup vs Py Active `observe()` | Max Abs Err vs Py | Model + State Bytes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python `_project_phi + _liquid_step` | 27,275.89 | 27,888.95 | 1.00x | — | 0 | — |
| Python `observe()` (active) | 57,982.69 | 58,392.59 | — | 1.00x | 0 | — |
| Python `observe()` (95% calm Delta-LIF) | 17,535.51 | 19,272.76 | — | — | 0 | — |
| **C11 `-O3` CSR Scalar (UINT8 w, FP32 act)** | **708.18** | 1,208.13 | **38.52x** | **81.88x** | **`8.0e-8`** | **`873 B` + `240 B` = `1,113 B`** |
| **C11 `-O3` CSR + Delta-LIF (95% calm)** | **83.74** | 90.79 | — | **209.40x** *(vs mixed Py)* | exact on skip | `1,113 B` |
| C11 `-O3 -mavx2 -mfma` INT8 Dense | 738.20 | 780.25 | 36.95x | 78.55x | **`0.0254854`** *(FAILS `<1e-5`!)* | `1,948 B` + `240 B` |
| C11 `-O3 -mavx512vnni` INT8 Dense | 724.56 | 789.05 | 37.64x | 80.03x | **`0.0254854`** *(FAILS `<1e-5`!)* | `1,948 B` + `240 B` |
| Python → C11 `ctypes` single-call FFI | 1,000.50 | 1,085.28 | 27.26x | 57.95x | `8.0e-8` | `1,113 B` |

**Why Scalar CSR Beats Dense AVX2 & AVX-512-VNNI Here.** With 81.48% structural sparsity (`1–7` NNZ per row), dense 32-lane SIMD wastes ~81% of lanes on zero multiplies, pays `lrintf()` activation quantization and horizontal `hadd` reductions on every row, more than doubles model bytes (`873 B -> 1,948 B`), **and** injects **`0.0254854`** recurrent quantization error across the sigmoid dynamic range (mean err `2.81e-5`). By contrast, compact **portable C11 scalar CSR** (works identically on x86_64, ARM64 Cortex-A72/A76, and RISC-V with zero ISA-specific flags!) wins on latency, accuracy, memory footprint, and universal Linux compatibility.

### 4.2 `adaptive.py` (`12 -> 5 -> 12` Online Autoencoder)

| Implementation | p50 (ns) | p99 (ns) | Speedup vs Py `fwd` | Speedup vs Py `observe()` | Max Abs Err vs Py | Weight Bytes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python `layer()` fwd + MSE | 18,073.90 | 18,623.14 | 1.00x | — | 0 | — |
| Python `Model.observe()` (train step) | 94,755.23 | 99,041.51 | — | 1.00x | 0 | — |
| C11 `-O3` FP64 | 176.66 | 267.72 | 102.31x | 536.37x | **`5.08e-11`** | `1,096 B` |
| **C11 `-O3` FP32 Scalar** | **157.94** | 227.53 | **114.43x** | **599.94x** | **`2.89e-8`** | **`548 B`** |
| C11 `-O3 -mavx2 -mfma` FP32 | 157.76 | 222.92 | 114.57x | 600.62x | **`2.89e-8`** | `548 B` |
| C11 `-O3` INT16 Q12 | 135.76 | 189.62 | 133.13x | 697.95x | **`4.34e-5`** *(> `1e-5`!)* | `274 B` |
| C11 `-O3` FP32 Forward+SGD Train | 239.90 | 262.40 | — | **394.98x** | — | `548 B` |

**Combined L1d Working Set:** `873 B` (`him` CSR model) + `240 B` (`him_state_t`) + `548 B` (`ae` FP32 weights) = **`1,661 B`** (`1.62 KiB`, **`< 4 KiB`** gate satisfied with 2.46× headroom, fitting inside 3.4% of a single i5-11600K 48 KiB L1d core cache).

**FFI Pitfall.** A single Python → C11 `ctypes` crossing measured **`1,000.50 ns`** total for `him_step_scalar` (`708.18 ns` compute + **`~292 ns` FFI overhead**). Calling C11 per event from Python works for `hearth_immune_ml` (~27× net speedup), but for the `158 ns` autoencoder, per-event `ctypes` crossing overhead exceeds the kernel itself by nearly **2×**! Therefore, production integration MUST keep the hot event loop inside Rust/C (`hearthd`) or batch vectors across FFI.

---

## 5. Cache-Line-Isolated (`64 B`) Per-Core Sketching Under AI-APT Flood (`H11`)

Benchmarked a C11 `pthreads` mirror of [`hearth-wall/src/flood.rs`](../../../../HearthAV/core/crates/hearth-wall/src/flood.rs) (32-slot `Slot` Space-Saving `FloodAttributor`, `32 B` slot) across `T = 1, 2, 4, 6, 12` threads × `200,000` ops/thread under a 48-lineage rotating ephemeral flood storm with 2 injected rare stealthy lineages (`1` event per `10,000` flood events each).

| Threads | `shared_mutex` (Mops/s · p99 ns) | `shared_atomic_packed` (Mops/s · p99 ns) | `per_thread_packed` (Mops/s · p99 ns) | **`per_thread_aligned64` (Mops/s · p99 ns)** | p99 Speedup vs Mutex | p99 Speedup vs Atomic-Packed | p99 Speedup vs Packed | Stealth Retained (SS-only / +Shadow) |
| ---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | :---: |
| 1 | 10.60 · 148 | 11.09 · 127 | 11.69 · 120 | **11.81 · 120** | 1.23x | 1.06x | 1.00x | 0.0% / **100.0%** |
| 2 | 3.42 · 846 | 19.98 · 137 | 21.22 · 136 | **22.88 · 122** | 6.93x | 1.12x | 1.11x | 0.0% / **100.0%** |
| 4 | 3.72 · 2,322 | 24.25 · 243 | 34.69 · 173 | **42.40 · 131** | 17.73x | 1.85x | 1.32x | 0.0% / **100.0%** |
| **6** | **2.99 · 4,030** | **24.60 · 521** | **40.53 · 196** | **45.90 · 171** | **23.57x** | **3.05x** | **1.15x** | **0.0% / 100.0%** |
| 12 | 2.72 · 10,724 | 35.11 · 528 | 59.88 · 220 | **68.50 · 175** | **61.28x** | **3.02x** | **1.26x** | 0.0% / **100.0%** |

**Two Critical Findings.**
1. **Linear scaling vs mutex collapse:** Under 6-core contention, `shared_mutex` drops from `10.60 Mops/s` to **`2.99 Mops/s`** (3.5× *slower* than 1 thread!) with `4,030 ns` p99 tail (`10,724 ns` at 12T, `p99.9 = 36,792 ns`). `_Alignas(64)` per-core state (`sizeof(aligned_worker_t) = 1,088 B`) scales cleanly to **`45.90 Mops/s`** at 6C (**15.34×** throughput, **23.57×** p99 reduction) and **`68.50 Mops/s`** at 12T (**25.17×** throughput, **61.28×** p99 reduction). Even uncontended non-atomic `per_thread_packed` counters sharing a cache line (16 B stride, 4 threads/line) incur a **15–32% p99 penalty** from MESI invalidation ping-pong (`196 ns` vs `171 ns` at 6C; `220 ns` vs `175 ns` at 12T).
2. **Rotating Fork-Storm Stealth Blindness:** Plain 32-slot Space-Saving retained **`0.0%` (`0/2`)** of the rare stealthy lineages at every thread count because 48 rotating flood lineages continuously evict every count-1 slot. Pairing Space-Saving with the fixed zero-eviction 2-row decaying `ShadowSketch` (modeled on [`hearth-wall/src/inbound/sketch.rs:49–53`](../../../../HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L49-L53)) retains **`100.0%`** of stealth hits (exact counts: `20/20`, `40/40`, `80/80`, `120/120`, `240/240`) inside the same `171 ns` p99 budget.

---

## 6. Malicious-AI vs Defender Compute Asymmetry Model

### 6.1 Model Basis & Explicit Disclaimers
- **Defender energy:** Derived from **measured `exp4` latencies** (naive Python: `py_him_obs_active + py_ae_obs_train + 250 us` regex/rule baseline = `402.74 us` base; optimized: `c11_csr_delta_lif + c11_fp32_ae + 250 us * (1 - 0.9632)` = `9.44 us` base — **`42.66×`** end-to-end event multiplier, **`631.98×`** ML-only multiplier) mapped through single-core active power $P_{\text{core}}$ and scalar IPC factor vs i5-11600K. Horowitz (ISSCC 2014) op energy from live `LiquidImmuneAdapter.op_profiles()` (`hearth_immune_ml.py:1184–1223`): **`1,406.7 pJ`** active vs **`193.4 pJ`** Delta-LIF skip (**`7.27×`** per-tick silicon energy reduction). Live `EVSI-Cue v2` shadow price `lambda_eff` (`hearth_mesh_rules.py:1064–1088`): `0.18` (AC), `0.376` (Battery 80% SoC), `0.766` (Battery 20% SoC).
- **Attacker energy *(parametric literature scenarios — NOT locally executed LLMs/malware)*:**
  - `local_7b_q4_gpu_turn`: `1.5 J`, `250 ms` (~30 tokens on 50 W GPU)
  - `cloud_frontier_llm_turn`: `3.0 J`, `800 ms` (~200 tokens amortized datacenter energy)
  - `scripted_polymorphic_burst`: `0.0005 J` (`500 uJ`), `0.5 ms` (non-LLM tight mutation loop)

### 6.2 Cross-Device Energy, Battery Drain & Asymmetry Ratio (1 Attacker Turn = 20 Defender Events)

| Device Profile | Naive / Opt (µJ/evt) | Power @ 50 eps (mW) | 8h Battery Drain @ 50 eps (Naive → Opt) | 8h Battery Drain @ 5k eps Storm (Naive → Opt) | $E_{\text{def}}/E_{\text{att}}$ (Opt, Local 7B) | Defender Cost Advantage (Local 7B / Cloud LLM) | $E_{\text{def}}/E_{\text{att}}$ (Opt, Scripted Loop) |
| :--- | :---: | :---: | :---: | :---: | ---: | :---: | ---: |
| **Desktop i5-11600K** (AC, 125 W TDP, 18 W core) | `7,249 → 170` | `362.5 → 8.50` | AC | AC | `0.00227` | **441× / 883×** | `6.80` *(inverts!)* |
| **Ultrabook** (15 W TDP, 50 Wh, 6.5 W core, 1.15× IPC) | `3,010 → 70.6` | `150.5 → 3.53` | `2.41% → 0.057%` | **`240.8% → 5.65%`** | `0.00094` | **1,063× / 2,125×** | `2.82` *(inverts!)* |
| **SteamOS Handheld** (15 W APU, 40 Wh, 5.5 W core, 1.40× IPC) | `3,101 → 72.7` | `155.1 → 3.64` | `3.10% → 0.073%` | **`310.1% → 7.27%`** | `0.00097` | **1,032× / 2,063×** | `2.91` *(inverts!)* |
| **ARM SBC** (7 W, 18.5 Wh ref, 2.2 W core, 2.85× IPC) | `2,525 → 59.2` | `126.3 → 2.96` | `5.46% → 0.128%` | **`546.0% → 12.80%`** | `0.00079` | **1,267× / 2,534×** | `2.37` *(inverts!)* |

**Strategic Takeaway.** Against **autonomous LLM-driven AI-APTs**, optimized HearthAV enjoys a **441× to 2,534× defender energy advantage** — the attacker burns **joules** per reasoning/mutation step while HearthAV burns **millijoules** (`1.2–3.4 mJ` per 20-event turn). Under a 5,000 events/s adversarial flood storm, naive Python burns **2.4×–5.5×** of a full laptop/handheld/SBC battery in 8 hours (instant thermal throttle + dead battery), whereas C11 + exact cascades + VoI drops 8-hour storm drain to **5.6%–12.8%**. **However**, against **scripted non-LLM polymorphic loops** (`500 uJ` per burst), the ratio inverts (`2.37×–6.80×` against the defender) if bursts ever reach full userspace ML — proving mathematically why kernel/eBPF fast-path filtering and per-lineage Space-Saving flood backpressure *must* absorb high-rate storms before userspace ML executes.

---

## 7. Pitfalls, Negative Results & Concrete Engineering Recommendations

1. **Pitfall — Dense SIMD & INT8 Activation Quantization on Tiny Sparse Models.** Do *not* convert `hearth_immune_ml` to dense AVX2/AVX-512-VNNI INT8: it is slower than scalar CSR (`738/725 ns` vs `708 ns`), doubles RAM (`1,948 B` vs `873 B`), and introduces **`0.0255`** max abs error. Ship portable **C11/Rust scalar CSR** (UINT8 weights + FP32 activations, `873 B`, `8.0e-8` err).
2. **Pitfall — INT16 Q12 for `adaptive.py`.** INT16 Q12 hits `4.34e-5` error (violating `< 1e-5`); ship **FP32 scalar** (`548 B`, `157.94 ns`, `2.89e-8` err) with optional FP64 (`1,096 B`, `5.08e-11`).
3. **Pitfall — Per-Event Python→C11 `ctypes` Calls.** FFI crossing (`~292 ns` overhead, `1,000.5 ns` total) exceeds the entire `158 ns` autoencoder kernel. Move hot loops into native `hearthd` Rust/C or pass batched slices.
4. **Pitfall — Naive Gate Monotonicity on Decaying Liquid Units.** Always compute the exact fast-reflex upper bound across **both** endpoints $[z^{\text{lo}}, z^{\text{hi}}]$ when $a_i^f < h_i^{\text{prev}}$; otherwise decaying hot units can violate monotonicity.
5. **Pitfall — `Subjective Logic` Early Exit Ignoring `microvm_rec`.** Guard $u_{\min} < 0.65$ before skipping `hearthprobe_deep` whenever `microvm_rec` routing matters.
6. **Pitfall — Bare Space-Saving Under Rotating Fork Floods.** Always pair Space-Saving flood attribution with a zero-eviction decaying `ShadowSketch`, aligned on `64 B` cache-line boundaries per CPU core.
7. **Pitfall — Loose Cap-Only Cascades.** Without cheap pre-screen stage bounds, `OP-eFuse` early exit drops from `96.32%` to `49.04%`. Implement cheap metadata/event pre-bounds ahead of `Memory` (`1.00`) and `Static` (`2.20`) stages.
8. **Concrete Next Steps (for future implementation PRs outside this read-only audit):**
   - Port `hearth_immune_ml.py` (`873 B` CSR) and `adaptive.py` (`548 B` FP32) into a single zero-`unsafe` Rust module (or C11 leaf library) linked directly into `hearthd`, eliminating Python interpreter & FFI overhead.
   - Shard `FloodAttributor` + `ShadowSketch` per core with `#[repr(align(64))]` (`64 B` isolation) and periodic lock-free merge snapshot.
   - Enforce cost-ordered exact branch-and-bound stage scheduling inside `hearth-fusion::mesh` (`Intent -> Integrity -> Kernel -> Network -> Deception -> Immune -> Memory -> Static`) with tight pre-screen upper bounds.
   - Replace `BTreeMap` in `BoundedTable` / `SessionClusterTable` with fixed-capacity open-addressed / 4-way set-associative tables matching `hearth-wall/src/slots.rs` to eliminate heap-node pointer chasing during AI-APT churn.
