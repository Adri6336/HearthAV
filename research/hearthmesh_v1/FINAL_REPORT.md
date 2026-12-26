# HearthMesh v1 (Session 7) — Final Research & Graduation Report

- **Branch:** `research/hearthmesh-v1` (`main` untouched at `0dae494`)
- **Date:** December 26, 2026
- **Final Graduated Architecture:** **`HearthMesh v1` (`H13★`, commit `7ff2b2f`)** — Cross-Subsystem Causal Cohesion, Anytime-Valid Orthogonal Evidence Fusion (`OP-eFuse`), Dormant-Until-Cued Value-of-Information (`VoI-Cue`) Active Sensor Orchestration & Conformal-Risk-Controlled (`CRC-Mesh`) Response Architecture uniting all **8 HearthAV defense systems** (`HearthShell`, `HearthProbe`/`HearthGate`, `eBPF Sensor`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune ML v2`, and `HearthBoot`/`CrossView`):
  - **Pillar 1 — Bounded 8-Plane Causal Tactical Evidence Graph (`CTEG`) & NODLINK 2-Tier Cache (`<= 512 KiB` L2 SRAM):** Four canonical non-PII join keys (`lineage_id`, `(pid, start_ns)` with full 64-bit SplitMix64 synthetic isolation + 3-second bare-PID TTL enforced regardless of `is_synthetic`, `(dev, ino)` 24-hour staged-artifact bridge, and keyed `peer_hash` 120s/300s clipboard & inbound-service bridges) with 3-hop attenuated handoff ($\gamma_{\text{hop}} = 0.72$), `50 ms` multi-CPU TSC skew tolerance, priority-tiered `latch (256)` + `cold (176)` entity store, bounded priority-ordered `pid_index_latch (256, <= 16/lineage)` + `pid_index_cold (512)`, and exact `514,560 B` (`502.50 KiB <= 512 KiB`) fixed Rust memory ceiling.
  - **Pillar 2 — Unified Exact-`f64` Cause-Sourced Orthogonal-Plane e-Fusion (`OP-eFuse`):** Stores every keyed observation directly in a 16-slot exact-`f64` `CauseSlot` ledger (`MAX_SLOTS_PER_PLANE = 6`, monotonic fail-closed admission, specialized-plane specificity against generic `Plane::Kernel`/`fusion.major` overwrites, dual-scale continuous-time decay $\tau_{\text{fast}} = 120\text{ s}$, $\tau_{\text{slow}} = 24\text{ h}$, pure analytical non-mutating reads, and plane-bound decaying tactics). Solves the EDR double-counting bug via Vovk–Wang dependence-safe within-plane/same-cause merging + multiplicative orthogonal cross-plane fusion ($\sum_{p \in \mathcal{P}} \min(\ln E_p(t), 2.15)$) + `cue_nonce` & `!independent_physical` anti-echo immunity.
  - **Pillar 3 — Dormant-Until-Cued `VoI-Cue` Attentional Cascade (`0` Idle Wakeups/hr):** Eliminates fixed periodic polling (`810 -> 0` idle wakes/hr vs `M0` silos; `3,600 -> 0` vs `M1` eager EDR) by waking deep sensors (`HearthMem` 1 PID, `HearthProbe` 1 binary, `HearthWall` egress scrutiny/hold/IOC watch, `Deception` transient lure, `HearthImmune` pre-write CoW shadow, host-global `FreezeLearners`) ONLY when myopic Value of Information exceeds battery-aware marginal price $\lambda(\text{power})$, coalesced into `25 ms` Race-to-Idle bursts under a single unified `0.35 wakes/s` (`<= 21 wakes/min`) Battery pool with a protected `2.0`-token (`6.0` AC) crisis emergency reserve floor.
  - **Pillar 4 — Conformal-Risk-Controlled (`CRC-Mesh`) `R0`–`R5` Response Ladder & Verified Exec Provenance:** Silent cueing (`R1`) and silent defensive prep (`R2`) before any reversible stasis (`R3`, requiring $\ge 2$ orthogonal planes or verified canary), verified `Kind::Exec | Kind::Execveat` & `Kind::Exit` provenance split across a dedicated `64`-slot `E_sys` tier (`gnome-shell`, `pipewire`, `Xorg`, `dbus-daemon`, `hearthd` immune to compiler/build churn) + `192`-slot benign-role tier with exact `(last_pid, last_start_ns)` anti-laundering guards, `third_plane_compromise` (`is_new_plane`) & extreme-memory bypass preventing compromised benign tools from suppressing APT detection, synchronous `R5` `hard_integrity_frozen` across `hearthd` (including root-UID `protect.rogue_bpf` & `coverage.cross_view`) and desktop `monitor.py`, and instant `Off`/`Shadow` rollback.
- **Independent Read-Only Red-Team Audit Verdict:** **UNCONDITIONAL `ACCEPT`** (Round 6 **Law 5e Final Sign-Off** on `7ff2b2f` — **`100` brand-new SHA-256-disjoint unseen adversarial & benign-twin probes** across **6 independent read-only rounds** [`28` Law 4 + `18` Law 5 + `16` Law 5b + `16` Law 5c + `12` Law 5d + `10` Law 5e], **`0` SHA-256 overlap** across all `116` prior digests, **`100 / 100` exact Rust↔Python `EQ` parity** on `7ff2b2f`, **all `36` root causes `RC-01`–`RC-36` cleanly closed**, `0.00%` unseen `Strict`-mode benign disruption, `0` privacy canary leaks, `git status --short HearthAV/` verified empty after every single round).
- **Formal Research Monograph:** [`../papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md`](../papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md)

---

## 1. Headline Air-Gapped KVM & Release Rust Results (`M0` → `M6 / H13★`)

| Metric | Uncoupled Silos (`M0`, `H1` ACCEPTED) | Naive Eager EDR (`M1`, `H2` REJECTED) | Naive Bayes Product (`M2`, `H3` REJECTED) | Uncued OP-eFuse (`M4`, `H5` REVISED) | Coalesced Python (`M5b`, `H7` REVISED) | Final Graduated Rust/Py (`M6 / H13★`, ACCEPTED) | Improvement vs. `M0` / `M1` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **8-Metric Composite Score** | `67.80%` | `67.97%` | `66.09%` | `86.82%` | `100.00%` | **`100.00%`** | **`+32.20 pp` vs `M0`** |
| **Cross-Plane AI-APT Recall (`CPDR`)** | `21.43%` (`3/14`) | `100.00%` (`14/14`) | `64.29%` (`9/14`) | `92.86%` (`13/14`) | `100.00%` (`14/14`) | **`100.00%` (`14/14`)** | **`+78.57 pp` vs `M0`** |
| **Benign-Twin FPR (`BTFR`, lower=better)** | `0.00%` (`0/12`) | `33.33%` (`4/12`) | `33.33%` (`4/12`) | `0.00%` (`0/12`) | `0.00%` (`0/12`) | **`0.00%` (`0/12`)** | **Zero user disruption** |
| **Mutual-Cueing Efficacy (`CUEE`)** | `0.00%` (`0/8`) | `75.00%` (`6/8`) | `0.00%` (`0/8`) | `12.50%` (`1/8`) | `100.00%` (`8/8`) | **`100.00%` (`8/8`)** | **`+100.00 pp`, `23.0×` faster TTD** |
| **Mean Time-to-Detect (`TTD`)** | `47,507 ms` | `1,411 ms` | `23,786 ms` | `6,375 ms` | `2,065 ms` | **`2,064.9 ms`** | **`23.01×` faster than `M0`** |
| **Adversarial Cohesion (`AERS`)** | `57.14%` (`4/7`) | `14.29%` (`1/7`) | `28.57%` (`2/7`) | `100.00%` (`7/7`) | `100.00%` (`7/7`) | **`100.00%` (`7/7`)** | **+ `100` unseen Law 4–5e probes** |
| **Battery & Wakeup Efficiency (`BEEP`)** | `83.79%` | `7.79%` | `89.19%` | `89.19%` | `99.99%` | **`100.00%`** | **`+16.21 pp` vs `M0`** |
| **1-Hour Laptop Energy** | `1.6700 J/hr` | `96.5460 J/hr` | `1.3128 J/hr` | `1.4270 J/hr` | `0.4492 J/hr` | **`0.07346 J/hr`** | **`22.7×` below `M0`, `1,314.9×` below `M1`** |
| **Idle Polling Wakeups / hr** | `810` | `3,600` | `540` | `540` | `0` | **`0`** | **0.0 Hz idle polling** |
| **Per-Event Latency (`p50` / `p99`)** | `—` / `1.454 µs` | `—` / `3.459 µs` | `—` / `1.725 µs` | `—` / `7.278 µs` | `—` / `7.771 µs` | **`0.020 µs` / `0.890 µs`** | **`11.2×` below `10 µs` Rust SLA** |
| **Fixed Pre-Allocated Memory** | `310.0 KiB` | `1,480.0 KiB` | `420.0 KiB` | `384.0 KiB` | `436.0 KiB` | **`502.5 KiB`** | **`514,560 B <= 512 KiB` L2 cap** |
| **Privacy, Non-Lockout & Rollback (`PRVS`)** | `80.00%` | `80.00%` | `80.00%` | `100.00%` | `100.00%` | **`100.00%`** | **`0` leaks, `0` `E_sys` lockouts** |
| **Zero-Regression Gate (`ZREG`)** | `100.00%` | `100.00%` | `100.00%` | `100.00%` | `100.00%` | **`100.00%`** | **`94/94` Rust, `29/29` Py/doc, `gen_docs` EXIT 0** |

![Security–Energy Pareto Frontier & 8-Metric Breakdown](reports/figures/s7_pareto_and_ablation.png)

---

## 2. Complete Hypothesis & Scientific Falsification Ledger (`H1`–`H13★`)

Every hypothesis recorded a falsifiable null hypothesis (`H0`) before code was written and preserved honest `REJECTED` / `REVISED` verdicts (Law 1 & Law 2):

| ID | Cycle | Verdict | Verified Quantitative Evidence & Scientific Lesson |
| :--- | :---: | :---: | :--- |
| **`H1`** | `S7-C0` | **ACCEPTED** | Quantified uncoupled 8-subsystem silos (`M0`) in air-gapped Linux 6.8 KVM: `CPDR = 21.43%` (`3/14`), `CUEE = 0.00%`, `TTD = 47,507 ms`, `energy = 1.6700 J/hr` (`810` idle wakes/hr), `Overall = 67.80%`. |
| **`H2`** | `S7-C1` | **REJECTED** | Naive always-on all-to-all eager EDR (`M1`, 1 Hz sync) exploded battery energy to **`96.5460 J/hr`** (`57.8×` worse than `M0`, `3,600` idle wakes/hr, `1,480 KiB` DRAM spill), caused **`33.33%` benign workflow FPR**, and failed `6/7` AERS checks (`14.29%`). Established empirical `E_ref_naive`. |
| **`H3`** | `S7-C1` | **REJECTED** | Naive independent Bayesian / Fisher product fusion (`M2`) double-counted correlated same-cause alerts (`B01/B03/B08/B12 -> 33.33% BTFR`) and circular echo loops (`AERS = 28.57%`, `Overall = 66.09%`), empirically validating Vovk & Wang (AoS 2021). |
| **`H4`** | `S7-C1` | **REJECTED** | Single-PID 5-minute fixed-window threshold union (`M3`) missed `10/14` cross-plane AI APTs (`CPDR = 28.57%`, incl. 18h `T07`, cross-PID `T06`, flash-and-vanish `T04`, Goyal mimicry `T08`) while still triggering `16.67%` benign disruption (`B03/B12`). |
| **`H5`** | `S7-C2` | **REVISED** | Uncued `OP-eFuse` + 3-Hop `CTEG` + NODLINK 2-tier cache + `CRC-Mesh` (`M4`) achieved **`0.00% BTFR`**, **`100.00% AERS`**, and `92.86% CPDR` (`13/14`), proving Pillars 1, 2 & 4, but without Pillar 3 VoI cueing missed memory-only RCE (`T03`), failed `7/8` early intercepts (`CUEE = 12.50%`), and burned `1.4270 J/hr` (`540` idle wakes/hr). |
| **`H6`** | `S7-C2` | **REVISED** | Adding Pillar 3 dormant-until-cued VoI cueing (`M5`) hit `100%` `CPDR`/`CUEE`, `0%` `BTFR`, `23.0×` faster TTD, and `0` idle wakes/hr (`0.4399 J/hr`), but without token-bucket governance failed `AERS-4` 5,000-event cue-storm battery DoS (`AERS = 85.71%`). |
| **`H7`** | `S7-C2` | **REVISED** | Adding `25 ms` Race-to-Idle coalescing + battery-aware VoI token buckets (`M5b`) hit `100.00%` in Python (`0.4492 J/hr`, `215×` vs `M1`), revealing that `88.0%` (`0.3952 J/hr`; `p99 = 7.77 µs`) was irreducible CPython bytecode overhead — proving zero-unsafe Rust (`H8`) yields an order-of-magnitude further leap. |
| **`H8`** | `S7-C3` | **REVISED** | Graduated `M6` into `#![forbid(unsafe_code)]` Rust (`hearth-fusion::mesh` + `hearthd`) & flat Python (`hearth_mesh_rules.py`, `hearth_mesh.py`, `monitor.py`, `behavior.py`, `core_alerts.py`) at `1464604` (`100.00%` internal M6, `0.0683 J/hr`, `0.243 µs` p99). Independent Read-Only **Round 1 Law 4 Wargame** (`28` disjoint probes) returned **`REJECT`** (`4/28` PASS, `24/28 EQ`), uncovering **`RC-01`–`RC-12`**. |
| **`H9`** | `S7-C4` | **REVISED** | Remediated `RC-01`–`RC-12` (`36cfb0e`, `0.0711 J/hr`, `494.5 KiB`). Independent **Round 2 Law 5 Audit** verified **`28/28` PASS (`28/28 EQ`)** on Law 4, but returned **`REJECT`** on `18` brand-new disjoint probes (`3/18` PASS, `14/18 EQ`), exposing **`RC-13`–`RC-21`**. |
| **`H10`** | `S7-C5` | **REVISED** | Unified exact-`f64` cause-sourced `OP-eFuse`, separated per-entity vs global VoI clocks, unified `21/min` Battery wakeup pool with reserve floor, and closed `RC-13`–`RC-21` (`6aca988`, `0.0741 J/hr`, `498.5 KiB`). Independent **Round 3 Law 5b Audit** verified **`46/46` PASS** on Rounds 1+2 and **`62/62` (`100%`) EQ parity**, returning **`REJECT`** on `16` new probes (`9/16` PASS) for **`RC-22`–`RC-27`**. |
| **`H11`** | `S7-C6` | **REVISED** | Closed `RC-22`–`RC-27` (`ce32210`, `0.0739 J/hr`, `502.5 KiB`). Independent **Round 4 Law 5c Audit** verified all `27` prior RCs closed on live code and **`78/78` (`100%`) EQ parity**, returning **`REJECT`** on `16` new probes (`10/16` PASS) for **`RC-28`–`RC-33`**. |
| **`H12`** | `S7-C7` | **REVISED** | Closed `RC-28`–`RC-33` (`ae318fe`, `0.0734 J/hr`, `502.5 KiB`). Independent **Round 5 Law 5d Audit** verified all `33` prior RCs on direct paths and **`90/90` (`100%`) EQ parity**, returning **`REJECT`** on `12` new probes (`9/12` PASS) for 3 fifth-order edge cases **`RC-34`–`RC-36`**. |
| **`H13★`** | `S7-C8` | **ACCEPTED** | **Closed `RC-34`–`RC-36` (`7ff2b2f`): `100.00%` `M6` (`0.07346 J/hr` = `1,314.9×` vs `M1` & `22.7×` below `M0`, `p50 = 0.020 µs`, `p99 = 0.890 µs`, `502.5 KiB <= 512 KiB`), `94/94` offline Rust tests, `0` Clippy/rustdoc warnings, `29/29` Python/doc/bundle tests, `gen_docs --check` EXIT 0, AND UNCONDITIONAL Round 6 Law 5e `ACCEPT` (`10/10` PASS, `100/100 EQ` parity, `0` overlap vs `116` prior digests, all `36` root causes `RC-01`–`RC-36` closed)!** |

![Per-Event Tail Latency p99 & Six-Round Independent Read-Only Audit Convergence](reports/figures/s7_redteam_and_latency.png)

---

## 3. Six-Round Independent Read-Only Red-Team Audit Summary (`100` Unseen Probes, `RC-01`–`RC-36`)

Every round ran from an independent read-only auditor with programmatic `overlap_count == 0` SHA-256 disjointness verification across both live Python and live compiled Rust (`hearthav-lab:phase3`, `--network none`, `/repo:ro`) and verified `git status --short HearthAV/` empty upon exit:

| Round | Target Commit | New Disjoint Probes (Overlap vs Prior) | Prior Closure Verified | New Probes Held | Rust↔Python Parity | Verdict & Root Causes Found | Audit Report |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Round 1 (Law 4)** | `1464604` (`H8`) | `28` (`0` vs `26`) | — | `4 / 28` (`14.3%`) | `24 / 28 EQ` | **`REJECT`** (`RC-01`–`RC-12`, 12 RCs) | [`H8_LAW4_AUDIT.md`](redteam/H8_LAW4_AUDIT.md) |
| **Round 2 (Law 5)** | `36cfb0e` (`H9`) | `18` (`0` vs `54`) | **`28 / 28` Law 4 PASS** | `3 / 18` (`16.7%`) | `14 / 18 EQ` | **`REJECT`** (`RC-13`–`RC-21`, 9 RCs) | [`H9_LAW5_AUDIT.md`](redteam/H9_LAW5_AUDIT.md) |
| **Round 3 (Law 5b)** | `6aca988` (`H10`) | `16` (`0` vs `72`) | **`46 / 46` R1+R2 PASS** | `9 / 16` (`56.3%`) | **`16 / 16 EQ`** | **`REJECT`** (`RC-22`–`RC-27`, 6 RCs) | [`H10_LAW5B_AUDIT.md`](redteam/H10_LAW5B_AUDIT.md) |
| **Round 4 (Law 5c)** | `ce32210` (`H11`) | `16` (`0` vs `88`) | **`RC-01..27` LIVE CLOSED** | `10 / 16` (`62.5%`) | **`16 / 16 EQ`** | **`REJECT`** (`RC-28`–`RC-33`, 6 RCs) | [`H11_LAW5C_AUDIT.md`](redteam/H11_LAW5C_AUDIT.md) |
| **Round 5 (Law 5d)** | `ae318fe` (`H12`) | `12` (`0` vs `104`) | **`RC-01..33` LIVE CLOSED** | `9 / 12` (`75.0%`) | **`12 / 12 EQ`** | **`REJECT`** (`RC-34`–`RC-36`, 3 RCs) | [`H12_LAW5D_AUDIT.md`](redteam/H12_LAW5D_AUDIT.md) |
| **Round 6 (Law 5e)** | `7ff2b2f` (`H13★`) | `10` (`0` vs `116`) | **`RC-01..36` LIVE CLOSED** | **`10 / 10` (`100.0%`)** | **`10 / 10 EQ`** | **UNCONDITIONAL `ACCEPT`** (`0` open) | [`H13_LAW5E_AUDIT.md`](redteam/H13_LAW5E_AUDIT.md) |

---

## 4. Production Changes & Instant Revertibility Map

All graduated production files strictly satisfy `DEVELOPMENT.md` and `AGENTS.md` (`#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, Rust `.rs <= 2,500` LOC, Python `<= 2,000` LOC & functions `< 300` LOC & `100%` docstrings, zero import cycles, `gen_docs.py --check` EXIT 0):

| File | LOC | Role & Revertibility |
| :--- | :---: | :--- |
| [`HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs) | `1,663` | Zero-unsafe `MeshEngine` facade: 4-key `CTEG` (`latch 256` + `cold 176`), `PriorityBridgeTable` (inode/peer/clipboard), 64-bit SplitMix64 synthetic PID keys + 3s bare-PID TTL, dedicated `esys_exec_roles(64)` + `exec_roles(192)` with exact `(last_pid, last_start_ns)` anti-laundering guards, `is_scoring_primary_card()`, `514,560 B` (`502.5 KiB`) fixed RAM. |
| [`HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs) | `834` | Unified exact-`f64` 16-slot cause-sourced `OP-eFuse` engine (`MAX_SLOTS_PER_PLANE = 6`, monotonic no-op on rejected cross-plane move, specialized plane specificity vs `Plane::Kernel`, dual-scale continuous decay `120s/24h`, pure analytical reads, `CRC-Mesh` `R0`–`R5`). |
| [`HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs) | `414` | Dormant-until-cued `VoI-Cue` governor: `25 ms` Race-to-Idle coalescing, single unified `0.35/s` (`<= 21/min`) Battery pool with `2.0`-token (`6.0` AC) crisis reserve floor, `64`-slot issued-nonce anti-echo ring, `0` idle polling wakeups. |
| [`HearthAV/core/crates/hearth-fusion/src/mesh/tests.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/tests.rs) | `1,144` | Permanent offline Rust regression suite (`M6` invariants + `RC-01`–`RC-36`, `94/94` `hearth-fusion` + `hearthd` tests PASS). |
| [`HearthAV/core/bins/hearthd/src/service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs) | `1,906` | Live kernel daemon integration: `Kind::Exec | Kind::Execveat` & `Kind::Exit` provenance sync, `is_scoring_primary_card()` `fusion.major` dedup, root-UID `protect.rogue_bpf` + `coverage.cross_view` synchronous `R5` freeze, and `maybe_recover_degraded()` `!mesh.learning_frozen()` guard. |
| [`HearthAV/src/monitoring/hearth_mesh_rules.py`](../../HearthAV/src/monitoring/hearth_mesh_rules.py) | `465` | Pure leaf data models, `100%` Rust↔Python rule & cue catalogs, verified executing-binary path classifier, `O_NOFOLLOW`/`O_NONBLOCK` sysfs power detector, and BigInt-safe zero-PII redaction. |
| [`HearthAV/src/monitoring/hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py) | `1,693` | Bit-exact Python mirror of Rust `MeshEngine` (`100/100 EQ` parity across Rounds 1–6) + fail-closed `observation_from_alert()`, `sync_learning_state()`, `dispatch_monitor_signal()`, and `status_snapshot()`. Registered in `subsystems.json` and `guard.py` `SOURCES`. |
| [`HearthAV/src/monitoring/monitor.py`](../../HearthAV/src/monitoring/monitor.py) | `1,999` | Live session monitor hookup: `self.mesh` (default `shadow`), `sync_learning_state()` gating `self.profile.pause()` & `allow_adapt`, live `corroborated = self.mesh.is_pid_corroborated(...)` feeding `LiquidImmuneSentinel`, and `status_snapshot()` export. |
| [`HearthAV/src/monitoring/behavior.py`](../../HearthAV/src/monitoring/behavior.py) | `1,383` | Truncation-safe `cue_pid()` entry point enabling `VoI-Cue` surgical 1-PID `HearthMem` wakeups without periodic full-host sweeps. |
| [`HearthAV/src/audit_policy/core_alerts.py`](../../HearthAV/src/audit_policy/core_alerts.py) | `172` | Forwards kernel `hearthd` alerts into `monitor` signal dispatch so `hearthd` alerts corroborate desktop sensors cleanly. |
| [`HearthAV/tests/monitoring/test_hearth_mesh.py`](../../HearthAV/tests/monitoring/test_hearth_mesh.py) | `375` | Permanent offline Python regression tests covering `M6` invariants, catalog parity, sysfs power safety, zero PII leaks, and `RC-01`–`RC-36` (`29/29` Python/doc/bundle tests PASS). |

**Instant Revertibility:** `MeshMode::Shadow` (default in desktop `monitor.py`) and `MeshMode::Off` disable all enforcement and cue dispatch while clearing ephemeral bridges in $O(1)$ without disturbing any existing subsystem; reverting the `HearthAV/` diff cleanly restores `main` (`0dae494`).

---

## 5. Research Artifact Inventory

- Peer-reviewed survey (26 verified citations): [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)
- Formal 8-metric specification: [`DEFENSE_METRICS_SPEC.md`](DEFENSE_METRICS_SPEC.md)
- Chronological lab notebook & atomic state: [`LAB_NOTEBOOK.md`](LAB_NOTEBOOK.md), [`state/STATE.json`](state/STATE.json), [`state/hypotheses.json`](state/hypotheses.json), [`state/benchmarks.json`](state/benchmarks.json)
- Air-gapped KVM & native Rust corpora/runners: [`corpus/`](corpus/) (`energy_model.py`, `mesh_corpus.py`, `mesh_architectures.py`, `mesh_benchmark_runner.py`, `rust_bench_m6.py`)
- Live GTK 3 Scientific Research Viewer: [`gui/research_viewer_mesh.py`](gui/research_viewer_mesh.py)
- All 6 immutable Independent Read-Only Red-Team audits & harnesses (`100` disjoint probes): [`redteam/`](redteam/) (`H8_LAW4_AUDIT.md`, `H9_LAW5_AUDIT.md`, `H10_LAW5B_AUDIT.md`, `H11_LAW5C_AUDIT.md`, `H12_LAW5D_AUDIT.md`, `H13_LAW5E_AUDIT.md`, plus all `.py` harnesses & `.json` reports)
- Captured benchmark JSONs & publication PNG figures: [`reports/`](reports/), [`reports/figures/s7_pareto_and_ablation.png`](reports/figures/s7_pareto_and_ablation.png), [`reports/figures/s7_redteam_and_latency.png`](reports/figures/s7_redteam_and_latency.png)
- Formal dated research paper: [`../papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md`](../papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md)
