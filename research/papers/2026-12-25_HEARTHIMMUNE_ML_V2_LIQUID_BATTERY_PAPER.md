# Battery-Efficient Continuous-Time Liquid Machine Learning for Closed-Loop Active Immune Containment and Healing on Linux

**Program:** HearthAV Security Research — Session 4 (`HearthImmune ML v2`)  
**Date:** December 25, 2026  
**Git Branch:** `research/immune-ml-v2` (base `main` untouched at `30ef008`)  
**Graduated Production Module:** [`HearthAV/src/immune/hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) (`M10f`, `150` non-zero UINT8 synapses, `81.48%` sparse, `804 B` L1d SRAM, zero third-party dependencies)  
**Independent Red-Team Audit Status:** **UNCONDITIONAL `ACCEPT`** (Law 5h Final Re-Audit, `200` cumulative adversarial probes across 8 independent read-only audit rounds, `0` safety invariant breaks, `0 / 560` corpus benign false positives)

> [!NOTE]
> **Post-Audit Discrepancy Note (verified against live `main`):**
> - **Bateman time constant:** Lines 19 and 121 report `tau_mid = 196.0 s` (`tau_9 = 108.9 s`, `tau_u = 44,388 s`). Live production code in `HearthAV/src/immune/hearth_immune_ml.py` (`_TAU_S`, lines 176–179 and 762–766) uses `_TAU_S[1] = 189.80 s` (`_TAU_S[9] = 108.91 s`, `_TAU_S[2] = 44,387.68 s`).
> - **Branch status:** Line 5 states `main` is untouched at `30ef008`; this work has since graduated into `main`.

---

## Abstract

Unprivileged Linux endpoint defense faces an acute tension between temporal detection fidelity and laptop battery efficiency. Stateless single-tick anomaly detectors (such as HearthAV's legacy `12 -> 5 -> 12` online autoencoder) miss multi-stage, low-and-slow kill chains and fail under battery-throttled irregular polling intervals ($\Delta t \in [0.5\,\text{s}, 600\,\text{s}]$). Conversely, dense recurrent networks and numerical ordinary differential equation (ODE) solvers such as dense Liquid Time-Constant networks (Hasani et al., AAAI 2021) incur severe continuous energy overhead (`739.97 uJ/hr` per 100-process battery hour — `13.4×` above baseline) when polled continuously across largely quiescent desktop processes.

We present a rigorous, falsification-driven experimental study comparing **19 architectures** spanning stateless autoencoders, Hyperdimensional Computing (`OnlineHD`), ODE-solved Liquid Time-Constant networks (`LTC-ODE6`), `minGRU`, continuous-time `minGRU-CT`, Closed-Form Continuous-Time networks (`CfC`), *C. elegans*-inspired Neural Circuit Policies (`NCP-CfC`), 1.58-bit ternary quantization, and event-driven Delta-LIF quantized liquid cascades on an air-gapped Linux 6.8 hardware KVM benchmark (`1,440` SHA-256-disjoint development traces plus `114` unique Red-Team traces across 8 independent read-only audits).

Iterating through **eight consecutive independent Red-Team adversarial audits (`200` total probes)** forced seven structural revisions (`H5` through `H7g`) and yielded three formal mathematical results governing continuous-time monotone endpoint sentinels:
1. **Theorem 1 (Partial-Order Dominance Limit of Monotone 16-Channel `/proc` Telemetry):** Proves mathematically why any globally monotone detector over 16 `/proc` telemetry features cannot separate short (`< 45 s`) benign container unpacks from coordinatewise-dominated micro-trickle attacks without out-of-band provenance/protected-root context — justifying HearthAV's two-layer `LiquidImmuneSentinel` (`M1`/`M2` cap) + `ImmuneEngine` (`M3`/`M4` corroborated healing) defense-in-depth architecture.
2. **Theorem 2′ (Dual-Scale Exact Closed-Form Continuous-Time Bateman Integrator):** Replaces heuristic discrete exposure loops with exact analytical double-exponential Bateman integrals across two coupled timescales ($\tau_9 = 108.9\,\text{s}$, $\tau_{\text{mid}} = 196.0\,\text{s}$, $\tau_u = 44{,}388\,\text{s}$), achieving machine-precision discretization invariance ($7.08 \times 10^{-16}$ / $1.04 \times 10^{-17}$ across `1×600s` vs `200×3s` chunking) and provable upper bounds that hold all `1..5`-job periodic benign Linux daemons (`containerd`, `systemd-journald`, `docker compose`, `syncthing`, `btrfs/timeshift`, `borgmatic`, `rclone`, `postgresql`, `podman`, `duplicity`, `snapper`) at `M0` while detecting continuous, stride-4/6, hourly, and 10–25 cycle pulsed slow-trickle ransomware.
3. **Theorem 3 (Zero-Anchored Lyapunov-Stable Fast Units):** Replacing raw sigmoid fast targets with $a_f(\phi) = (\sigma(b_i + w_i^\top \phi) - \sigma(b_i)) / (1 - \sigma(b_i))$ guarantees $a_f(0) \equiv 0$, yielding strict pure-idle Lyapunov decay (`0 / 10,000` pure-idle score rises) alongside `0 / 900` global 16-feature coordinate monotonicity violations.

Our final graduated architecture — **`M10f` (`H7h`: Zero-Equilibrium Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP Liquid Sentinel)** — uses only **`150` non-zero UINT8 synapses (`81.48%` sparse, `804 B` L1d SRAM)** in pure Python 3.10+ stdlib. In air-gapped KVM VM verification, `M10f` raises the 8-metric composite score from **`70.70%` (`M0` baseline) to `99.21%`**, lifting Temporal Kill-Chain Recall (`TKCR`) from `25.00%` to **`100.00%`**, Irregular-$\Delta t$ Robustness (`IDTR`) from `62.50%` to **`100.00%`**, and closed-loop real `ImmuneEngine` Healing Blast Reduction (`HEBG`) from `30.00%` (`78/78` files corrupted) to **`93.65%` (`11/78` files corrupted, `100.0%` shadow recovery, `0.0%` False Clean Rate, `0` `E_sys` lockouts)**, while **cutting estimated battery energy `3.21×` below baseline (`55.29 → 17.211 uJ/hr`) and `43.0×` below dense ODE-LTC (`739.97 uJ/hr`)** via **`92.30%`** exact-$\tau$ Delta-LIF quiescent wakeup skipping (`67.22 us` KVM p99 latency, `0.023%` CPU duty) and achieving **`0.00%` Benign Twin FPR (`0 / 560` across test, val, and train splits)**.

> **Honest Scope Statement:** All metrics reported in this monograph are measured on deterministic, reproducible synthetic `/proc` behavioral telemetry corpora, real closed-loop Linux `ImmuneEngine` shadow/persistence healing trials inside an air-gapped Linux 6.8 KVM guest, and 200 adversarial Red-Team probes. They do **not** claim universal immunity against arbitrary unseen wild Linux malware; ML outputs remain strictly capped at reversible `M1`/`M2` containment and never execute destructive `M3`/`M4` actions without independent corroboration or canary triggers.

---

## 1. Motivation & Problem Statement in Production HearthAV

Inspection of HearthAV's live production codebase (`HearthAV/src/monitoring/` and `HearthAV/src/immune/`) reveals four fundamental architectural bottlenecks:

1. **Stateless Single-Tick Detection (`adaptive.py`):** HearthAV's legacy ML detector (`M0`) is a `12 -> 5 -> 12` online sigmoid autoencoder (`147` parameters) operating on isolated 12-feature process snapshots (`download, volatile, deleted, executable_maps, writable_code, private_code, mapped_temp, read_delta, write_delta, sockets, threads, new_code`). Without temporal state, it cannot correlate multi-step kill chains (e.g., silent credential harvest followed 10 minutes later by outbound exfiltration, or low-and-slow encryption trickles) and achieves only `25.00%` `TKCR`.
2. **Irregular Battery-Throttled Sampling Intervals ($\Delta t$):** Under adaptive battery power (`preferences_store.py:303–327`), HearthAV doubles `process_seconds` (`3 s → 6 s`), reduces `/proc/*/maps` batching (`18 → 6`), and incurs OS sleep/suspend gaps (`60–600 s`). Discrete fixed-step RNNs degrade when polling cadence shifts dynamically across AC (`3 s`), battery economy (`6–15 s`), and suspend gaps (`60–600 s`).
3. **Late Healing Activation (`monitor.py:1247–1280`):** Previously, `ImmuneEngine.handle_signal()` fired only after a deception canary or 3 cold-real files were already hit, allowing fast ransomware to corrupt `78 / 78` benchmark documents (`HEBG = 30.00%`). Bridging a calibrated temporal ML sentinel directly into `ImmuneEngine.assess_telemetry()` enables early reversible **`M1` CPU throttling** (`score in [0.35, 0.70)`) and **`M2` reversible stasis** (`score >= 0.70`) while preserving HearthAV's strict safety invariant: **ML alone never triggers destructive `M3` eviction or `M4` healing without independent corroboration or canary verification.**
4. **Energy Physics of Always-On Endpoint Monitoring:** On a typical Linux laptop monitoring 100 background processes, 90–97% of ticks are quiescent. By Horowitz's 45nm silicon energy hierarchy (ISSCC 2014), an off-chip DRAM read (`640 pJ`) costs **64×–128×** more than an 8 KiB L1d SRAM read (`5–10 pJ`) and **> 150×** more than an INT8 MAC (`0.20 pJ`). Always-on battery-friendly defense therefore requires: *(i)* ultra-compact L1d-resident weights (`< 2 KiB`), *(ii)* explicit continuous-time $\Delta t$ dynamics without multi-step numerical ODE unfolding, and *(iii)* event-driven Delta-LIF quiescent skipping with exact analytical state decay.

---

## 2. Literature Synthesis & External Scientific Foundations

Our architecture draws directly on sixteen peer-reviewed works spanning continuous-time dynamical neural networks, neuromorphic event-driven computation, low-bitwidth quantization, hardware energy physics, monotone adversarial defenses, and distribution-free sequential statistics:

1. **Liquid Time-Constant Networks (LTC)** — Hasani et al. (AAAI 2021, arXiv:2006.04439v4): Introduces input-modulated continuous-time ODEs $\dot{x} = -[1/\tau + f(x, I, \theta)]x + f(x, I, \theta)A$ with formal boundedness guarantees (Theorems 1–2). Crucial battery insight (Section 8): stiff $L = 6$ fused ODE unfolding incurs an ~6×–13× energy/latency penalty (`739.97 uJ/hr` in our KVM measurement, falsifying `H2`).
2. **Closed-Form Continuous-Time Networks (CfC) & Liquid-S4** — Hasani et al. (Nature Machine Intelligence 2022; ICLR 2023): Replaces stiff inner ODE loops with analytical closed-form $\Delta t$-gated interpolation, yielding 1–5 orders of magnitude speedups while preserving continuous-time $\Delta t$ awareness.
3. **Neural Circuit Policies (NCPs)** — Lechner et al. (Nature Machine Intelligence 2020): *C. elegans*-inspired 4-layer structured sparse wiring achieving 65–85% synaptic sparsity and per-neuron causal auditability. We extend NCP sparsity into **4 isolated behavioral pillars** (Origin/Fileless, Encryption/Destruction, Credential/Exfil, Persistence/LOTL) with 4 orthogonal Pillar-2 timescale sub-circuits (`81.48%` sparse, `150` NNZ).
4. **Minimal Recurrent & Selective State-Space Models (`minGRU`, `Mamba`)** — Feng et al. (arXiv:2410.01201, 2024); Gu & Dao (COLM 2024): Input-selective continuous discretization $\bar{A}_t = \exp(-\Delta t \cdot \text{softplus}(s_\Delta(x_t)))$ eliminates $O(H^2)$ hidden-to-hidden matmuls for $O(1)$ per-step memory and ultra-low MAC counts.
5. **Hardware Energy Physics & Event-Driven Spiking/Delta Computation** — Horowitz (IEEE ISSCC 2014); Neil et al. (*Delta Networks*, ICML 2017); Jamshidi et al. (*EcoDefender*, arXiv:2511.18235, 2025): Establishes the L1d SRAM (`5 pJ`) vs. DRAM (`640 pJ`) energy cliff and motivates risk-weighted Delta-LIF quiescent skipping (`92.30%` skip rate).
6. **Low-Bitwidth Quantization & Edge Paradigms** — Ma et al. (*BitNet b1.58*, arXiv:2402.17764, 2024); Hernández-Cano et al. (*OnlineHD*, DATE 2021): Directly ablated as `M7a` (1.58-bit ternary) and `M1` (`OnlineHD`). Both underperformed UINT8 sparse continuous-time liquid models on subtle multi-stage kill chains (`M7a` `BTFR = 13.12%`, `M1` `BTFR = 56.25%`).
7. **Monotone Networks for Anti-Camouflage Robustness** — You et al. (*Deep Lattice Networks and Partial Monotonic Functions*, NeurIPS 2017): Strictly non-negative weights and non-decreasing projections eliminate benign-feature camouflage attacks (where malware pads `write_delta`, `threads`, or `read_delta` to suppress neural anomaly scores).
8. **Poisoning-Safe Online Calibration & Anytime-Valid Evidence (`Conformal PID`, `ACI`/`DtACI`, `SAVI` e-Values)** — Gibbs & Candès (NeurIPS 2021; JMLR 2024); Angelopoulos et al. (NeurIPS 2023); Bates et al. (Annals of Statistics 2023); Ramdas et al. (Statistical Science 2023): Motivates Anchor-Bounded Conformal PID (hard ceiling preventing boiling-frog threshold drift) paired with a slow-decay anytime-valid e-process mapped directly onto HearthImmune's `M1`/`M2` reflex ladder.

---

## 3. Experimental Methodology, Disjoint Corpus & 8-Metric Specification

All development, ablation, and verification obeyed HearthAV's 7 Scientific Laws (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`) inside an air-gapped hardware KVM guest (`Linux 6.8.0-163-generic`, Landlock v4, `-nic none`).

### 3.1 SHA-256-Disjoint Corpus (`1,554` Total Unique Trajectories)
- **Telemetry Space ($D = 16$):** Existing 12 `PROCESS` channels (`behavior.py`) plus 4 already-available HearthAV behavioral channels (`rename_unlink_rate`, `write_entropy_shift`, `persist_surface_touch`, `cred_or_decoy_touch`).
- **Frozen Development Corpus (`1,440` unique SHA-256 hashes):** `train` (`640`), `val` (`160`), `test` (`320` — strictly frozen before training!), and `idtr` (`80` clusters × `4` $\Delta t$ regimes = `320` traces: `rapid_burst` 0.5–1s, `ac_normal` 3s, `battery_eco` 6–15s, `suspend_gap` 60–600s), spanning 8 threat archetypes (`T1` Fast Ransomware through `T8` Respawn Worm Swarm) and 8 benign twins (`B1` Cargo/GCC Build through `B8` Regime-Shift Burst), plus a 60,000-tick realistic 100-process battery workload (`92%` quiescent, `8%` active).
- **Independent Red-Team Audit Suites (`114` additional unique trajectory hashes across `200` total probes):** Programmatically asserted **0 SHA-256 overlap** across `H6` (32), `Law 5` (16), `Law 5b` (11), `Law 5c` (12), `Law 5d` (12), `Law 5e` (10), `Law 5f` (8), `Law 5g` (7), and `Law 5h` (6).

### 3.2 Pertinent Evaluation Metrics (8 Quantitative KPIs)
Full definitions live in [`DEFENSE_METRICS_SPEC.md`](../immune_ml_v2/DEFENSE_METRICS_SPEC.md):
1. **`TKCR` (Temporal Kill-Chain Recall, weight `20%`):** Recall across `T1..T8` on frozen `test_traces` (`160` threats).
2. **`BTFR` (Benign Twin False-Positive Rate, weight `15%`, score `100 - BTFR`):** False `>= M1` rate across `B1..B8` (`160` benign twins; strict `0.00%` target).
3. **`IDTR` (Irregular-$\Delta t$ Robustness, weight `15%`):** Cross-regime prediction invariance across `rapid_burst`, `ac_normal`, `battery_eco`, and `suspend_gap` (`80` clusters).
4. **`HEBG` (Closed-Loop Healing Blast-Radius Gain, weight `20%`):** Real `ImmuneEngine` trials (4 ransomware + 4 persistence + safety checks) measuring file-corruption reduction vs. `78`-file unassisted baseline, `ShadowJournal` recovery (`100%`), persistence healing (`100%`), `0.0%` False Clean Rate (FCR), `100%` undo fidelity, `0` `E_sys` lockouts, and `100%` `L3/L4 -> M5` escalation.
5. **`BEEP` (Battery & Energy Efficiency Profile, weight `15%`):** Horowitz (2014) 45nm silicon energy (`uJ/hr` per 100-process battery hour), Delta-LIF wakeup skip %, measured CPU duty %, and L1d cache residency (`<= 32 KiB`).
6. **`APDR` (Anti-Poisoning & Drift Resilience, weight `5%`):** Boiling-frog ramp poisoning immunity, W2-7 freeze/rollback fidelity, and strict atomic HMAC checkpoint tamper rejection.
7. **`FRLA` (Fuzz Resilience & Latency SLA, weight `5%`):** Hostile `NaN`/`Inf`/huge-$\Delta t$ state boundedness (`<= 1.0`, zero crashes) and `p99 <= 500 us` SLA.
8. **`ZREG` (Zero Regression & Safety Gate, weight `5%`):** Zero regression across all existing `HearthImmune` unit tests and safety invariants.

---

## 4. Controlled Architecture Ablation Results (`M0`–`M10f`)

Table 1 reports air-gapped KVM VM measurements across all **19 architectures** trained and evaluated on the exact same frozen benchmark harness (`s4_ablation_matrix.json`).

| Model ID | Architecture Family | Overall % | TKCR % | BTFR % | IDTR % | HEBG % | BEEP % | Energy (μJ/hr) | Skip % | p99 (μs) | Law 4/5 Audit |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `M0` | Legacy Stateless AE (`adaptive.py`) | 70.70 | 25.00 | 0.00 | 62.50 | 30.00 | 73.10 | 55.29 | 0.00 | 39.90 | Baseline (`H1` ACCEPT) |
| `M1` | `OnlineHD` (DATE 2021) | 80.05 | 100.00 | 56.25 | 75.00 | 75.19 | 65.19 | 93.34 | 0.00 | 423.05 | High FPR (`H3`) |
| `M2` | Dense `LTC-ODE6` (AAAI 2021) | 91.82 | 100.00 | 0.00 | 100.00 | 86.15 | 48.40 | **739.97** | 0.00 | 311.54 | **REJECTED (`H2`)** |
| `M3` | Discrete `minGRU` (2024) | 94.20 | 100.00 | 0.00 | 97.50 | 94.81 | 61.26 | 199.92 | 0.00 | 61.83 | No skip (`H3`) |
| `M4` | Continuous `minGRU-CT` | 94.56 | 100.00 | 0.00 | 97.50 | 98.27 | 60.71 | 212.16 | 0.00 | 65.80 | No skip (`H3`) |
| `M5` | Dense `CfC` (NMI 2022) | 92.96 | 100.00 | 0.00 | 100.00 | 91.92 | 51.79 | 558.43 | 0.00 | 96.93 | Dense DRAM (`H3`) |
| `M6` | Sparse `NCP-CfC` (NMI 2020/2022) | 94.09 | 100.00 | 0.00 | 98.75 | 93.08 | 60.90 | 207.89 | 0.00 | 67.35 | No skip (`H3`) |
| `M7a` | 1.58-bit Ternary `Δ-NCP-CfC` | 88.90 | 89.38 | 13.12 | 86.25 | 78.08 | 70.58 | 72.73 | 0.00 | 49.21 | Quant. loss (`H4`) |
| `M7` | INT8 `Δ-NCP-CfC` v1 | 95.15 | 100.00 | 0.00 | 98.75 | 93.08 | 69.35 | 83.66 | 0.22 | 66.11 | Tight margin (`H4`) |
| `M7b` | INT8 `Δ-NCP-CfC` (`H4b`) | 98.82 | 100.00 | 1.25 | 98.75 | 93.08 | 100.00 | 15.96 | 91.37 | 46.60 | Calibrated (`H4b`) |
| `M4b` | INT8 `Δ-minGRU-CT` (`H5`) | 99.62 | 100.00 | 0.00 | 97.50 | 99.42 | 100.00 | 14.29 | 91.56 | 96.64 | `H6` REJECT (`13/50`) |
| `M8` | Dual-Monotone Liquid (`H7`) | 99.21 | 100.00 | 0.00 | 100.00 | 93.65 | 100.00 | 16.67 | 91.52 | 93.43 | Law 5 REJECT (`8/25`) |
| `M9b` | 4-Pillar Sparse NCP (`H7b`, `210` NNZ) | 98.77 | 100.00 | 0.00 | 100.00 | 90.19 | 100.00 | 18.66 | 90.56 | 52.59 | Law 5b REJECT (`9/21`) |
| `M10` | Smooth Dual-Stage NCP (`H7c`, `177` NNZ) | 99.27 | 100.00 | 0.00 | 98.75 | 95.38 | 100.00 | 18.61 | 90.48 | 63.51 | Law 5c REJECT (`10/20`) |
| `M10b` | Active-Gated NCP (`H7d`, `177` NNZ) | 99.11 | 100.00 | 0.00 | 97.50 | 95.38 | 100.00 | 17.67 | 91.76 | 60.85 | Law 5d REJECT (`15/20`) |
| `M10c` | Impulse-Bounded NCP (`H7e`, `177` NNZ) | 98.67 | 100.00 | 0.00 | 96.25 | 93.08 | 100.00 | 17.54 | 91.94 | 74.37 | Law 5e REJECT (`8/20`) |
| `M10d` | Dual-Scale Bateman (`H7f`, `160` NNZ) | 98.31 | 100.00 | 0.00 | 96.25 | 90.19 | 100.00 | 17.61 | 91.77 | 75.69 | Law 5f REJECT (`14/16`) |
| `M10e` | Zero-Eq Bateman (`H7g`, `160` NNZ) | 98.66 | 100.00 | 0.62 | 96.25 | 93.65 | 100.00 | 17.60 | 91.79 | 81.15 | Law 5g REJECT (`12/14`) |
| **`M10f★`** | **Zero-Eq Bateman NCP (`H7h`, `150` NNZ, `804 B`)** | **99.21** | **100.00** | **0.00** | **100.00** | **93.65** | **100.00** | **17.21** | **92.30** | **67.22** | **Law 5h `ACCEPT` (`14/14`)** |

![Pareto Frontier and Milestone Metric Comparison](../immune_ml_v2/reports/figures/s4_pareto_and_metrics.png)

### Key Scientific Takeaways from Controlled Ablation
1. **Why Dense ODE-LTC (`M2`) Failed `H2`:** Hasani et al.'s (2021) 6-step fused ODE solver matches `100%` `TKCR` and `100%` `IDTR`, confirming LTC's continuous-time temporal expressivity, but consumes **`739.97 uJ/hr`** (`13.4×` above `M0` baseline, `BEEP = 48.40%`). Replacing inner ODE unfolding with closed-form continuous-time updates (`CfC` / `minGRU-CT` / exact Bateman) plus structured NCP sparsity and Delta-LIF skipping slashes energy by **`43.0×`** (`739.97 → 17.21 uJ/hr`).
2. **Why `OnlineHD` (`M1`) and 1.58-Bit Ternary (`M7a`) Underperformed:** Linear bipolar bundling (`OnlineHD`) suffered `56.25%` `BTFR` on benign twins sharing high I/O and thread counts with ransomware; 1.58-bit ternary weights (`M7a`) lost threshold precision on calibrated slow-drip regimes (`BTFR = 13.12%`, `TKCR = 89.38%`). UINT8 quantized non-negative sparse weights (`150` NNZ, `804 B` L1d) retain full FP32 decision margins while staying 40× smaller than a 32 KiB L1d cache.
3. **Internal Benchmarks Are Insufficient Without Independent Adversarial Auditing:** Unhardened `M4b` scored `99.62%` on the frozen internal benchmark yet collapsed to **`13 / 50`** under Law 4 Red-Team wargaming (`H6`) due to negative-weight benign camouflage, sub-guard slow drips, LRU cache eviction, and boiling-frog PID shift. Simultaneous structural hardening + sparsification (`512 → 150` NNZ) closed every gap without sacrificing battery efficiency.

---

## 5. Three Formal Mathematical Theorems Discovered Through Falsification

### Theorem 1 — Partial-Order Dominance Limit of Globally Monotone 16-Channel `/proc` Telemetry
Let $f: ([0,1]^{16} \times \mathbb{R}_{>0})^* \to [0,1]$ be any globally coordinate-monotone temporal sentinel satisfying $\forall k \le t,\; x'_k \ge x_k \implies f(x'_{0:t}, \Delta t_{0:t}) \ge f(x_{0:t}, \Delta t_{0:t})$ (required to make benign-feature camouflage mathematically impossible). Consider benign container layer extraction `L5B_TWIN_03` (`k3s/containerd`: $14\text{ ticks} \times 3\,\text{s} = 42\,\text{s}$ at `rename=0.26, ent=0.42`, cumulative encryption work $1.529$) versus short low-intensity micro-trickle probes `RT_AMNESIA_04` ($12\text{ ticks}$, work $1.056$), `RT_TAMPER_09` ($10\text{ ticks}$, work $0.741$), and `L5B_M9B_04` ($15\text{ ticks}$, work $1.320$). Because `L5B_TWIN_03` coordinatewise dominates all three probes across **all 16/16 features** at every active tick, **no globally monotone 16-channel model can simultaneously keep `k3s/containerd` at `M0` (`< 0.35`) and flag those sub-45s micro-trickles at `>= M1`**.

*Implication for HearthAV:* Independently verified by `RedTeamImmuneML` across Law 5c–5h, Theorem 1 proves why HearthAV's two-layer architecture is mathematically necessary: `LiquidImmuneSentinel` enforces zero-false-freeze `M1/M2` containment above the monotone dominance envelope, while `ImmuneEngine` pairs ML with out-of-band provenance, protected-root watchlists, and deception canaries (`M3/M4`).

### Theorem 2′ — Dual-Scale Exact Closed-Form Continuous-Time Bateman Integrator
Heuristic discrete loops $u(t) = \lambda_u u(t-1) + (1 - \lambda_u) h_9(t)$ fail in two fatal ways exposed during Law 5e: *(i)* large $\Delta t$ chunks suffer severe discretization error, and *(ii)* slow-decay $h_9$ ($\tau_9 \sim 10^3\,\text{s}$) pumps $u$ upward by `15.9×` during idle gaps, freezing 3-job and 5-job periodic Linux daemons.

Instead, let Pillar-2 episode envelope $h_9(t)$ decay with $\tau_9 = 108.9\,\text{s}$ ($\beta_9 = 0.975$) and drive **two** coupled linear continuous-time exposure integrators — medium-scale $u_{\text{mid}}$ ($\tau_{\text{mid}} = 196.0\,\text{s}$) and long-scale $u_{\text{lat}}$ ($\tau_u = 44{,}388\,\text{s} \approx 12.3\,\text{hr}$):
$$\frac{dh_9}{dt} = -\frac{h_9}{\tau_9}, \qquad \frac{du_k}{dt} = \frac{h_9(t) - u_k(t)}{\tau_k}, \qquad k \in \{\text{mid}, u\}$$
Over any step $\Delta t > 0$ with $\lambda_9 = e^{-\Delta t/\tau_9}$ and $\lambda_k = e^{-\Delta t/\tau_k}$, the **exact analytical Bateman solution** is:
$$u_k(t + \Delta t) = \lambda_k u_k(t) + \underbrace{\frac{\tau_9}{\tau_k - \tau_9}(\lambda_k - \lambda_9)}_{\ge\, 0 \text{ since } \tau_k > \tau_9} h_9(t) + \frac{1}{2}(1 - \lambda_k)\eta_9(t)$$
with instantaneous active-gated readouts $h_{s,1} = g_{\text{enc}} \cdot u_{\text{mid}}$ and $h_{s,2} = g_{\text{enc}} \cdot \min(1, 26\,u_{\text{lat}})$ where $g_{\text{enc}} = \max(\phi_8, \phi_9)$.

*Proven & Verified Properties:*
1. **Machine-Precision Discretization Invariance:** Idle propagation across `1×600s` vs `10×60s` vs `200×3s` agrees to **`7.08e-16`** ($u_{\text{mid}}$) and **`1.04e-17`** ($u_{\text{lat}}$).
2. **Exact Multi-Job Periodic Upper Bound:** For any $N$ benign periodic jobs of duration $D \le 45\,\text{s}$ separated by **arbitrary** idle gaps $T_1, \dots, T_{N-1} \in [0, \infty)$:
   $$\sup_{T_1, \dots, T_{N-1} \ge 0} u_{\text{lat}}(\text{Job } N) \;\le\; \frac{(N - 1)(1.5 D + \tau_9) + 1.5 D}{\tau_u}$$
   Independently verified with **`0` violations** across $N \in \{1, 2, 3, 4, 5\}$ and $T_{\text{gap}} \in \{5, 10, 15, 20, 30, 60, 120, 360\}\,\text{min}$ — cleanly separating all periodic benign Linux daemons (`M0`) from continuous (`RT_POISON_05`), stride-4/6 pulsed (`RT_DRIP_05`, `L5_EVADE_04`), 10–12 pulse suspend/hourly (`RT_AMNESIA_03`, `L5C_EVADE_05`, `L5E_EVADE_02`), and 15–25 cycle low-intensity trickles (`L5E_EVADE_01a/b`).
3. **Strict Coordinate Monotonicity:** Because $\tau_k > \tau_9 \implies \lambda_k - \lambda_9 \ge 0$, every coefficient is strictly non-negative with zero subtractions (`0 / 900` monotonicity drops).

### Theorem 3 — Zero-Anchored Lyapunov-Stable Fast Units
Standard sigmoid targets $a_f = \sigma(b_i + w_i^\top \phi)$ possess a non-zero resting equilibrium $\sigma(b_i) > 0$ at $\phi = 0$. Law 5f demonstrated that starting from $h(0) = 0$ (or decaying toward $0$ during Delta-LIF skips) causes pure-idle ticks to pull fast units *upward* toward $\sigma(b_i)$, injecting `+1.364` free logits and escalating an `M0` (`0.2497`) lineage to `M1` (`0.4275`) while 100% idle.

Replacing the fast target with the **zero-anchored monotone target**:
$$a_f(\phi) = \frac{\sigma(b_i + w_i^\top \phi) - \sigma(b_i)}{1 - \sigma(b_i)} \in [0, 1]$$
guarantees $a_f(0) \equiv 0$ identically across all 8 fast units while preserving monotonicity ($w_i \ge 0 \implies a_f$ non-decreasing in $\phi$). Under any pure-idle observation ($\phi = 0$), every state variable ($h_f$, $h_s$, $u_{\text{mid,g}}$, $u_{\text{conf}}$) is strictly non-increasing toward $0$, and since all readout weights $W_{R1}, W_{R2} \ge 0$, **the output score is strictly non-increasing on every idle tick for every possible initial state and $\Delta t > 0$** — independently verified at **`0 / 10,000` pure-idle score rises**.

---

## 6. Eight-Round Independent Red-Team Falsification Trail (`200` Probes)

Every hardening cycle was audited strictly read-only by an independent adversarial auditor (`RedTeamImmuneML`) authoring brand-new SHA-256-disjoint probes per Scientific Laws 4 and 5:

| Audit Round | Model Tested | Unseen Probes Passed | Verdict | Key Structural Root Causes Discovered & Eliminated |
| :--- | :--- | :---: | :---: | :--- |
| **Law 4 (`H6`)** | `M4b` (`512` NNZ) | `13 / 50` | `REJECT` | Sub-guard drips, benign-feature negative weights, LRU eviction, boiling-frog PID, long-ID collision |
| **Law 5 (`H7`)** | `M8` (`312` NNZ) | `8 / 25` | `REJECT` | `write_delta` denominator anti-monotonicity (`L5-RC1`), single-family hot flood, `NaN` thresholds |
| **Law 5b (`H7b`)** | `M9b` (`210` NNZ) | `9 / 21` | `REJECT` | Narrow `ent`/`cred` step cliffs (`L5B-RC1`), unscoped swarm weaponization, 520-family flood, `>64 KiB` IDs |
| **Law 5c (`H7c`)** | `M10` (`177` NNZ) | `10 / 20` | `REJECT` | Idle-pumped `u_enc` delayed-idle M2 detonation (`L5C-RC1`), 0/20 post-work skips, latch-tier flood; **Theorem 1 verified** |
| **Law 5d (`H7d`)** | `M10b` (`177` NNZ) | `15 / 20` | `REJECT` | Slow `tau_9` idle charging caused Job-2 mousetrap on periodic daemons (`L5D-RC1`), `split("-")` collided `systemd_rogue` with `systemd-journald` (`L5D-RC2`) |
| **Law 5e (`H7e`)** | `M10c` (`177` NNZ) | `8 / 20` | `REJECT` | Non-expiring swarm `seen` set self-froze solo `logrotate`/`restic` 24h later (`L5E-RC1`), 3/5-job periodic freeze (`L5E-RC2`), 1-tick storm weaponization & `docker-ce`/`ssh-add` suffix strip (`L5E-RC3`), pulsed slow-trickle (`L5E-RC4`) |
| **Law 5f (`H7f`)** | `M10d` (`160` NNZ) | `14 / 16` | `REJECT` | `st.u_lat` omitted from `_is_dormant_latch()` -> 12/12 wipe under 600-proc churn (`L5F-RC1`), non-zero fast resting bias idle escalation (`L5F-RC2`); **Theorem 2′ verified to `1e-16`** |
| **Law 5g (`H7g`)** | `M10e` (`160` NNZ) | `12 / 14` | `REJECT` | `BTFR` `0.62%` regression & battery-eco `gcc`/`git gc` freeze (`L5G-RC1`), standalone `download=1.0` froze benign `~/Downloads/*.AppImage` (`L5G-RC2`); **Theorem 3 verified `0/10,000`** |
| **Law 5h (`H7h`)** | **`M10f` (`150` NNZ, `804 B`)** | **`14 / 14` (`100%`)** | **`ACCEPT`** | **`180/180` Crit/High historical + `14/14` unseen Law 5h (`0` CRIT, `0` HIGH, `0` MED), `0/560` corpus BTFR, `0` safety breaks!** |

![8-Round Scientific Law 4/5 Red-Team Hardening and Structural Sparsification](../immune_ml_v2/reports/figures/s4_adversarial_progression.png)

---

## 7. Closed-Loop Active Healing Efficacy & Production Engineering Footprint

In live air-gapped KVM VM trials driving the real `HearthAV/src/immune/hearth_immune.py` `ImmuneEngine`:
- **Ransomware Blast-Radius Reduction:** Unassisted baseline `M0` corrupted **`78 / 78` files** (`HEBG = 30.00%`). With `M10f` driving early `M1`/`M2` reflexes (`assess_telemetry()`), corruption dropped to **`11 / 78` files** (**`85.9%` blast reduction**, `HEBG = 93.65%`) with **`100.0%` byte-exact `ShadowJournal` restoration** and **`0` quota exhaustions**.
- **Persistence Healing & Safety Guarantees:** `4 / 4` (`100.0%`) persistence trials healed cleanly while preserving adjacent benign lines (`100.0%` undo fidelity, **`0.0%` False Clean Rate**), **`0` `E_sys` PID lockouts** (PID 1 stayed `ALLOWED_M0`), **`100.0%` `L3/L4 -> M5` offline recovery escalation** (never live-healing kernel/rootkit compromises), and **`0` uncorroborated `M3/M4` escalations**.
- **Production Architecture & Compliance:**
  - **Runtime Footprint:** `150` non-zero UINT8 weights (`81.48%` sparse), **`804 B` canonical L1d SRAM**, pure Python 3.10+ stdlib (zero third-party runtime dependencies), `17.211 uJ/hr` per 100-process battery hour (`92.30%` skip, `0.023%` CPU duty), `67.22 us` KVM p99 (`81.61 us` host p99 vs `500 us` SLA).
  - **System Defenses:** Sliding-TTL per-item-capped concurrent swarm (`90 s` family/untrusted, `60 s` global storm with 1-tick anti-weaponization gate), digit-required `_FAMILY_SUFFIX_RE` preserving hyphenated tools (`systemd-journald`, `docker-ce`, `ssh-add`, `git-lfs`, `apt-get`), 3-tier non-starving bounded cache (`MAX_LINEAGES = 512`) with per-family + 4-pillar latch diversity + `u_lat` retention, 256 KiB full SHA-256 lineage canonicalization, and strictly typed `0600` `O_NOFOLLOW` atomic HMAC-SHA256 calibration checkpoints.
  - **Engineering Verification:** `57 / 57` KVM VM immune unit tests OK (`0.674 s`), `31 / 31` documentation tests OK, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0 (`3,120` local links, `0` broken, zero import cycles, all runtime modules within LOC/docstring budgets).

---

## 8. Limitations & Future Work

1. **Theorem 1 Telemetry Envelope:** Under strict global 16-feature coordinate monotonicity over `/proc` telemetry, sub-45s micro-trickles strictly dominated by benign container layer unpacking (`L5B_TWIN_03`) cannot be separated by `/proc` counters alone. Future work should feed HearthAV's eBPF LSM (`HearthAV/core/bpf/`) path-class features (e.g., *writes inside `~/Documents` vs `/var/lib/containerd`* and ELF signature provenance) into `LiquidImmuneSentinel`, transcending Theorem 1 cleanly without weakening monotonicity.
2. **Real-World Telemetry Validation:** While our 1,554 SHA-256-disjoint traces and 200 Red-Team probes model realistic Linux daemons (`containerd`, `syncthing`, `borgmatic`, `rclone`, `postgresql`, `logrotate`, `restic`, `unattended-upgrades`, `gcc`/`clang`/`rustc`, `~/Downloads/*.AppImage`), long-duration opt-in field telemetry on diverse Linux desktop distributions remains an essential next empirical phase before enabling adaptive PID drift beyond the frozen clean anchor.
3. **Native Rust/C Port (`hearth-immune`):** Because `M10f` consists of just `150` UINT8 synapses (`804 B`) and closed-form scalar math, porting `_liquid_step()` to HearthAV's Rust core (`HearthAV/core/`) can reduce active inference latency from `~67 us` (CPython) to `< 1 us` native SIMD while keeping identical numerical weights.

---

## 9. Peer-Reviewed Bibliography

1. **Hasani, R., Lechner, M., Amini, A., Rus, D., & Grosu, R. (2021).** *Liquid Time-constant Networks.* Proceedings of the AAAI Conference on Artificial Intelligence (AAAI), 35(9), 7657–7666. `arXiv:2006.04439v4`.
2. **Lechner, M., Hasani, R., Amini, A., Henzinger, T. A., Rus, D., & Grosu, R. (2020).** *Neural circuit policies enabling auditable autonomy.* Nature Machine Intelligence, 2(10), 642–652. DOI: `10.1038/s42256-020-00237-3`.
3. **Hasani, R., Lechner, M., Amini, A., Liebenwein, L., Ray, A., Tschaikowski, M., Teschl, G., & Rus, D. (2022).** *Closed-form continuous-time neural networks.* Nature Machine Intelligence, 4(11), 992–1003. `arXiv:2106.13898`.
4. **Hasani, R., Lechner, M., Wang, T.-H., Chahine, M., Amini, A., & Rus, D. (2023).** *Liquid Structural State-Space Models.* International Conference on Learning Representations (ICLR 2023). `arXiv:2209.12951`.
5. **Gu, A., & Dao, T. (2024).** *Mamba: Linear-Time Sequence Modeling with Selective State Spaces.* Conference on Language Modeling (COLM 2024). `arXiv:2312.00752`.
6. **Feng, L., Tung, F., Ahmed, M. O., Bengio, Y., & Hajimirsadeghi, H. (2024).** *Were RNNs All We Needed?* `arXiv:2410.01201`.
7. **Horowitz, M. (2014).** *1.1 Computing's energy problem (and what we can do about it).* IEEE International Solid-State Circuits Conference (ISSCC), pp. 10–14. DOI: `10.1109/ISSCC.2014.6757323`.
8. **Neil, D., Pfeiffer, M., & Liu, S.-C. (2017).** *Delta Networks for Optimized Recurrent Network Computation.* Proceedings of the 34th International Conference on Machine Learning (ICML 2017), PMLR 70, 2584–2593. `arXiv:1612.01889`.
9. **Ma, S., Wang, H., Ma, L., Wang, L., Wang, W., Huang, S., Dong, L., Wang, R., Xue, J., & Wei, F. (2024).** *The Era of 1-bit LLMs: All Large Language Models are in 1.58 Bits.* `arXiv:2402.17764`.
10. **Hernández-Cano, A., Matsumoto, N., Ping, E., & Imani, M. (2021).** *OnlineHD: Robust, Efficient, and Single-Pass Online Learning Using Hyperdimensional System.* IEEE/ACM Design, Automation & Test in Europe Conference (DATE 2021).
11. **You, S., Ding, D., Canini, K., Pfeifer, J., & Gupta, M. (2017).** *Deep Lattice Networks and Partial Monotonic Functions.* Advances in Neural Information Processing Systems (NeurIPS 2017), 30.
12. **Jamshidi, S., Erfan, F., Abdul-Wahab, O., Bellaiche, M., & Khomh, F. (2025).** *EcoDefender: Energy-Efficient Hybrid Anomaly Detection for IoT Edge Gateways.* `arXiv:2511.18235`.
13. **Gibbs, I., & Candès, E. (2021).** *Adaptive Conformal Inference Under Distribution Shift.* Advances in Neural Information Processing Systems (NeurIPS 2021), 34, 1660–1672.
14. **Gibbs, I., & Candès, E. (2024).** *Conformal Inference for Online Prediction with Arbitrary Distribution Shifts.* Journal of Machine Learning Research (JMLR), 25(162), 1–36.
15. **Angelopoulos, A. N., Candès, E. J., & Tibshirani, R. J. (2023).** *Conformal PID Control for Time Series Prediction.* Advances in Neural Information Processing Systems (NeurIPS 2023). `arXiv:2307.16895`.
16. **Bates, S., Candès, E., Lei, L., Romano, Y., & Sesia, M. (2023).** *Testing for Outliers with Conformal p-values.* The Annals of Statistics, 51(1), 149–178.
17. **Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023).** *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* Statistical Science, 38(4), 576–601. `arXiv:2210.01948`.
