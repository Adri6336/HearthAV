# HearthMesh v2: Battery-Optimal, Anytime-Valid Cross-Subsystem Orchestration Against Autonomous AI APTs, Confused-Deputy Agents, and Novel Malware

**Date:** December 27, 2026  
**Program:** HearthAV Extended Scientific Research — Session 14 (`research/hearthmesh-v2`)  
**Status:** Graduated Branch Candidate (`main` untouched at `f077688`) · Independent Law 5 **UNCONDITIONAL `ACCEPT`**  
**Companion Artifacts:** [`FINAL_REPORT.md`](../hearthmesh_v2/FINAL_REPORT.md) · [`DESIGN_CONTRACT.md`](../hearthmesh_v2/DESIGN_CONTRACT.md) · [`DEFENSE_METRICS_SPEC.md`](../hearthmesh_v2/DEFENSE_METRICS_SPEC.md) · [`LITERATURE_REVIEW.md`](../hearthmesh_v2/LITERATURE_REVIEW.md)

---

## Abstract

Consumer Linux endpoints face a converging threat landscape: autonomous AI-driven advanced persistent threats (APTs) that fragment reconnaissance, credential harvesting, persistence, and exfiltration across many short-lived child processes; prompt-injected *confused-deputy* coding and browser agents operating within trusted developer tools; weaponized machine-learning artifacts; flash-and-vanish credential thieves shorter than typical battery polling intervals; and low-and-slow multi-hour drips spanning laptop suspend and reboot cycles. Traditional endpoint detection and response (EDR) agents confront these threats either with static silos that miss cross-plane correlation or with eager 1 Hz polling that drains laptop batteries and breaks developer workflows.

We present **HearthMesh v2**, a zero-unsafe Rust (`hearth-fusion::mesh` + `hearthd`) and bit-exact Python (`hearth_mesh*.py`) cross-subsystem orchestrator grounded in **34 peer-reviewed works** (plus deception game-theory horizon grounding) and five novel syntheses: (1) **`CTEG-2`**, a fixed-memory (`<= 32 KiB` incremental) two-tier `SessionCluster` (64 hot + 64 cold slots) with per-PID capping and cause deduplication; (2) **`OP-eFuse v2`**, pairing within-plane directional shrinkage betting e-detectors ($\beta_{\text{fwd}}=0.30, \beta_{\text{rev}}=0.08$) with a Ville-valid log-sum-exp convex subset mixture and a `learning_frozen`-locked $\pm 15\%$ anchor calibrator; (3) **`EVSI-Cue v2`**, a Subjective-Logic Value-of-Information governor driven by live `(b, d, u)`, dissonance, boundary uncertainty $4p(1-p)$, and smooth thermal/SoC/`C0`-piggyback shadow pricing; (4) **Confused-Deputy OS Capability-Envelope Revocation** for `Ide`, `Build`, `Browser`, and `Container` roles; and (5) **Zero-Wakeup Push-Wake + eBPF `BPF_RB_NO_WAKEUP` Watermark Coalescing** wired to `< 1 ms` reversible kernel "Cut the Fuse" containment and zero-PII HMAC-SHA256 `CLOCK_BOOTTIME` checkpoints (`<= 32 KiB`).

Evaluated inside an air-gapped QEMU/KVM lab and `--network none` Rust 1.95.0 / Clang 18.1.3 CO-RE build container across a SHA-256-disjoint corpus (24 synthetic AI-APT scenarios, 18 minimal-pair benign twins, 10 adversarial checks, 260 fuzz probes, and 10,000-trial $H_0$ Monte Carlo tests), HearthMesh v2 raises the 10-KPI composite score from **`34.37%` (`M0`) to `98.44%` (`M6★`)**, lifts swarm/deputy recall from **`4.17%` to `95.83%`**, reduces benign-twin false positives from **`11.11%` to `0.00%`**, cuts flash-and-vanish time-to-detect **`12,019×`** (`12,500 ms → 1.04 ms`), cuts idle system wakeups **`22.5×`** (`5,400 → 240/hr`), lowers modeled energy to **`0.732 J/hr` (KVM)** / **`1.142 J/hr` (Rust)** (**`35.25×`** / **`22.59×`** below eager polling EDR `M1`), achieves **`100.00%` Ville validity** ($\hat{\alpha}_{20}=0.0051 \le 0.05$), **`100.00%` Rust↔Python `EQ` parity** (`42/42` corpus, `70/70` `EVSI-Cue v2` matrix, `max |Δlog_e| = 0.0000`), **`p50 = 0.024 µs` / `p99 = 1.849 µs`** (`3.34 µs` under mixed 5,000-event storm), and **`603,392 B` (`589.25 KiB <= 640 KiB`)** fixed memory. Across three independent read-only Red-Team audit rounds plus final sign-off (`74` disjoint probes, `0` SHA-256 overlap, `23` root causes closed), HearthMesh v2 achieved **UNCONDITIONAL `ACCEPT`**.

---

## 1. Introduction & Empirical Gap Audit

HearthMesh v1 (Session 7) established a mathematically sound, fixed-memory (`502.5 KiB`), sub-microsecond (`0.890 µs` p99) fusion core across HearthAV's eight defense planes (`static`, `kernel`, `memory`, `network`, `deception`, `intent`, `immune`, `integrity`). Yet an empirical live-code audit immediately prior to Session 14 (`f077688`) exposed **13 concrete wiring, calibration, energy, and threat-model gaps**:

1. **Dark causal bridges:** `Plane::Intent` (HearthShell clipboard), `(dev, ino)` inode propagation, `Spawn` taint lineage, `IoUring` edges, and `run_wall_xdp` (`InboundSrv`) were unwired or partially connected.
2. **Flash-and-vanish latency gap:** On battery, a 2 s IPC poll plus 6–20 s `sample_processes` sweep created an `8–22 s` blind spot while `cue.*` alerts could echo back into the fusion engine.
3. **Unconnected containment ("Cut the Fuse"):** `quarantine_lineage_map` had zero live `hearthd` callers; `WallEgressHold` fired only on `Plane::Immune`; desktop `R3`/`R4` never triggered `HearthImmune`.
4. **Power bugs & idle polling floors:** A Python `or` short-circuit (`monitor.py:1409`) and hardcoded `Battery` mode (`service.rs:1528`) froze power telemetry; 1–2 s poll floors plus `flags = 0` eBPF ring-buffer outputs caused `~5,400 idle wakes/hr`.
5. **Post–HearthProbe Deep v1 dead-zones:** `core_alerts.py` rejected `"cue.deep_probe"`; hardcoded `(u_fast=0.8, delta_u_exp=0.8)` forced `e > 6.13` on Adaptive Battery (impossible under the `e < 5.0` gate); `hearth_mesh.py` sat at `1,998/2,000` LOC; and two `hearth-fusion` tests failed on `EntityState` size (`880 != 864`).

Meanwhile, the adversary evolved. Autonomous agents built on frameworks like PentestGPT [24] and LLM exploit runners [25] split kill chains across ephemeral child processes and piggyback on trusted developer tools via indirect prompt injection [23], breaking single-PID heuristics and naive benign-role allowlists.

---

## 2. Threat Model & Safety Invariants

We evaluate strictly benign synthetic equivalents of five modern attacker classes:
1. **Multi-PID AI-APT Tool-Call Swarms:** 4–10 short-lived processes (`recon`, `credential`, `persistence`, `exfil_c2`) executing within a shared `(uid, cgroup_id, session_root_hash)` backbone so no single PID crosses `R3`.
2. **Confused-Deputy Prompt-Injected Agents:** Legitimate `Ide`, `Build`, `Browser`, or `Container` processes coerced into crossing capability envelopes (reading `~/.ssh`/`~/.aws`/browser credentials, executing `memfd` payloads, invoking unprivileged `io_uring`, or exfiltrating over trusted LLM/HTTPS turn-taking channels) [22, 23, 26, 27].
3. **Flash-and-Vanish Credential Thieves:** Sub-100 ms spawn → credential read → network burst → exit sequences designed to disappear between periodic battery scans.
4. **Weaponized ML & Chameleon Static Artifacts:** Ambiguous/high-entropy files (`1.0 <= e < 5.0`, high epistemic uncertainty `u >= 0.60`) attempting to exploit Battery-mode `DeepProbe` dead-zones.
5. **Suspend/Reboot Slow-Drips:** Low-rate multi-hour attacks attempting to reset volatile RAM or abuse `CLOCK_MONOTONIC` freeze across laptop suspend.

**Hard Non-Disruption & Safety Invariants:**
- **`E_sys` non-lockout:** Verified core desktop/system daemons (`pid <= 1`, `gnome-shell`, `dbus-daemon`, `systemd-journald`, `hearthd`) are capped at advisory `<= R2` and excluded from `SessionCluster` sibling laundering.
- **Mode discipline:** `Off` clears transient clusters/cues and emits `L0 []`; `Shadow` caps all verdicts at `<= R2` and blocks enforcement/confused-deputy egress-scrutiny cues.
- **Anti-echo & provenance:** Synthetic `cue.*` / `mesh.*` alerts and `independent_physical=False` events never fabricate physical evidence; `cue_nonce` forgery is rejected fail-closed.
- **Memory & unsafe-free bounds:** `#![forbid(unsafe_code)]`, `EntityState = 896 B`, `CauseSlot = 32 B`, `MeshEngine::fixed_memory_bytes() = 603,392 B <= 655,360 B (640 KiB)`.

---

## 3. Architecture & Mathematical Formulation

### 3.1 `CTEG-2` Two-Tier `SessionCluster` (Swarm Segmentation)

Inspired by NODLINK [16], ORTHRUS [19], TAPAS [20], and FIDES [27], `CTEG-2` adds a fixed-memory level-2 session graph (`64` hot + `64` cold slots, `16` bounded contribution records per cluster) keyed by `session_key = H(uid, cgroup_id, session_root_hash)`. To defeat Goyal-style mimicry [14] and `E_sys` laundering:
- Only **high-salience tactics** (`initial_access`, `persistence`, `priv_esc`, `defense_evasion`, `credential`, `lateral`, `exfil_c2`, `impact`) from processes with `pid > 1` and `!ent.esys_protected` enter a cluster.
- Each PID's contribution is capped at `MAX_CLUSTER_CONTRIB_PER_PID = 2.0` (`log_e`), deduplicated by `cause_key` (rejecting equal-value TTL-refresh hijacks).
- Cluster records decay continuously under `TAU_SLOW_SECS` over `CLUSTER_TTL_NS = 24 h`.
- Hot-tier eviction ranks victims identically in Rust and Python by `(!expired, is_escalated, log_e_q, last_seen_ns, session_key)`, preventing weak dummy floods from evicting latched `R3` swarms while letting expired (`> 24 h`) clusters be reclaimed against permanent pinning DoS.
- `SessionCluster::evaluate` uses the **exact same Ville-valid `convex_mixture_log_e`** over max per-plane log-e (never summing raw per-plane log-e).
- Taint-conditioned `Spawn` hop attenuation keeps $\gamma = 0.90$ across tainted chains (`MEMFD`, `DOWNLOAD`, `AGENT`) versus $\gamma = 0.78$ on clean forks.

### 3.2 `OP-eFuse v2`: Directional Betting & Convex Subset Mixture

To restore exact anytime-validity under optional stopping (Ville's inequality [3]: $\mathbb{P}_{H_0}(\exists t : E_t \ge 1/\alpha) \le \alpha$) while respecting causal kill-chain direction [4, 5], each orthogonal plane $p \in \mathcal{P}$ maintains a within-plane sequential shrinkage betting e-detector over distinct-tactic, distinct-`cause_key` slots grouped by tactic (gated at $e_{\text{eff}} \ge 1.75$ and bounded by `TAU_SLOW_SECS` gap without `A→B→A` double-betting):

$$
m_{p,k} = \max\!\Bigl(m_{p,k-1} \cdot \bigl(1 + \beta_{\text{dir}} \cdot (e_{p,k} - 1)\bigr),\; e_{p,k}\Bigr), \quad
\beta_{\text{dir}} = \begin{cases} 0.30 & \text{if forward causal step} \\ 0.08 & \text{if reverse / unordered} \end{cases}
$$

Across orthogonal planes, HearthMesh v2 replaces v1's additive bonuses with an exact log-sum-exp **convex subset mixture** [1]:

$$
E_{\text{mix}} = 0.70 \prod_{p \in \mathcal{P}} e_p \;+\; 0.04 \sum_{i=1}^{6} \prod_{p \in S_i} e_p \;+\; 0.04 \cdot \frac{1}{|\mathcal{P}|} \sum_{p \in \mathcal{P}} e_p \;+\; 0.02 \cdot 1
$$

whose weights sum exactly to $1.00$. Over $10{,}000$ $H_0$ trials (6 sequential steps), this drives empirical Type-I error at $\tau = 20$ from **`0.9906` (`M2` naive additive, $\bar{E} = 13{,}315.6$)** down to **`0.0051` ($\le 0.05$, $\bar{E} = 0.9908$)**, with **`100.0%` forward-over-reverse separation**. The `Deception` plane additionally uses a zero-RAM `TAU_DECEPTION_SLOW_SECS = 72 h` slow decay horizon, grounded in deception game theory (Pawlick et al., *ACM CSUR* 2019), while preserving `R3_LOG_THRESH = 2.65` (`Strict: 2.30`) for Session 7 `RC-15` compatibility.

Finally, inspired by CAPTAIN [18], an anchor-bounded per-plane `RuleCalibrator` scales raw scores strictly inside `[0.85, 1.15]` (exempting `hard_invariant`, `Integrity`, and verified `Deception`), freezing unconditionally whenever `learning_frozen` is active to block adversarial drift poisoning.

### 3.3 `EVSI-Cue v2`: Subjective-Logic & `C0`-Piggyback Governor

Following Howard [28], Raiffa–Schlaifer [29], Jøsang [30], Krause–Guestrin [31], and Le Sueur–Heiser [33], `EVSI-Cue v2` consumes real epistemic vacuity $u$, expected uncertainty drop $\Delta u_{\text{exp}}$, and dissonance from `HearthProbe Deep v1`:

$$
\text{EVSI}(c) = g \cdot \bigl(0.35 + 0.65 \cdot 4p(1-p)\bigr) \cdot \text{MI}(c, p_{\text{plane}}) \cdot \text{novelty}(c) \cdot \bigl(0.45 + 0.55 u\bigr) - \lambda_{\text{eff}} \cdot \text{cost}(c)
$$

where $\lambda_{\text{eff}}$ increases smoothly with discharging SoC, CPU temperature (sanitized to default `45°C` outside `[-20, 120]°C` to prevent wraparound thermal panic), NVMe temperature (`38°C` outside `[-20, 110]°C`), and discounts by **`0.20×` (`c0_piggyback=True`)** whenever the CPU package is already awake inside a coalesced 25 ms burst. A bounded `DeepProbeWorker` (`maxlen=16`, dedup by `(dev, ino)`) closes the feedback loop back into `MeshObservation`. Across the entire `5 × 7 × 2 = 70` `(CueKind × Plane × AC/Battery)` matrix, Rust and Python agree to **`max |Py - Rs| = 0.000000`**.

### 3.4 Confused-Deputy Capability-Envelope Revocation

Grounded in Hardy [22], CaMeL [26], and FIDES [27], `BenignRole` discounts for `Ide`, `Build`, `Browser`, and `Container` are monotonically revoked the moment a process exhibits `out_of_envelope`, `Credential` + `agentic_turn_taking`, `memfd`, or `TAINT_IO_URING` (with an `e_raw >= 1.5` noise floor on un-enveloped `io_uring` triggers). Confused-deputy cues bypass EVSI in `Adaptive`/`Strict` modes for non-`esys_protected` processes and are strictly blocked in `Shadow`/`Off` modes.

### 3.5 Pillar 5: Zero-Wakeup Push-Wake, `BPF_RB_NO_WAKEUP` & Cross-Reboot Continuity

- **eBPF ring-buffer coalescing [34]:** `sensor.bpf.c` and `wall_packets.bpf.c` (compiled in CO-RE `plane.bpf.c` with Clang 18 `-Werror -Wframe-larger-than=512`) batch routine frames with `BPF_RB_NO_WAKEUP` (`16 KiB` / `25 ms` watermark) while forcing immediate `BPF_RB_FORCE_WAKEUP` on `rb_priority`.
- **Idle poll relaxation + `< 1 ms` push-wake:** `readiness.rs` idle poll relaxed `1 s → 15 s`; desktop monitor relaxed to `30 s`; `MeshPushWake` non-blocking pipe wakes `Processes.inspect_cued_now(pid)` in **`1.04 ms`**, cutting idle wakeups from **`5,400` to `240/hr`**.
- **Reversible "Cut the Fuse" [21]:** `hearthd/mesh_orch.rs` wires `R3`/`R4` corroborated verdicts to `quarantine_lineage_map`, `WallEgressHold`, and `HearthImmune` M2 stasis with safe reversible thaw and `E_sys` immunity.
- **`CLOCK_BOOTTIME` zero-PII HMAC-SHA256 checkpoints:** Both pure-Rust (FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256, verified against RFC 4231 TC2, zero new dependencies) and Python persist hot **and** cold entities (`esys_protected` bit packed in existing flags, `primary_tactic` packed in unused bits `12..16` of `tactics_mask: u16` — zero extra wire bytes), `CAUSE_RING_SLOTS = 16`, inodes, and `<= 128` clusters (`hot <= 64, cold <= 64`) inside `<= 32 KiB`, failing closed on `< 16 B` keys, `pid <= 1`, `log_e > 2.0`, `saved_boottime_ns > now + 60 s`, reserved bits `0x0C00`, tamper, truncation, version downgrade, and symlinks.

---

## 4. Experimental Methodology

- **Corpus Disjointness:** 24 synthetic AI-APT scenarios (`T2_01..T2_24`), 18 minimal-pair benign twins (`B2_01..B2_18`), 10 adversarial checks (`A2_01..A2_10`), and 260 deterministic fuzz probes — **0 internal duplicates** and **0 SHA-256 overlap** vs. HearthMesh v1 (`26` scenarios). All fixtures are benign synthetic data (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs, mock tokens).
- **Execution Environments:** Air-gapped QEMU/KVM (`-nic none`, guest kernel `6.8.0-163-generic`, Landlock ABI v4, ephemeral overlay reset) for Python `M0`/`M1`/`M2`/`V2_PY_pre`/`C2`/`M6★`, and `--network none hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`) for compiled `--release` Rust parity, tests, clippy, rustdoc, and CO-RE eBPF compilation.
- **Silicon Energy Model v2:** Deterministic model grounded in Le Sueur & Heiser [33] accounting for `PC10→C0` wakeup overhead, burst compute (`p50_us`), active probe/DeepProbe scans, IPC messages, NVMe syncs, and fixed-RAM leakage.

---

## 5. Empirical Results & Ablation

HearthMesh v2 achieves decisive Pareto dominance across detection effectiveness, false-positive control, flash-and-vanish latency, idle wakeups, energy, and formal anytime-validity (Figure 1, Figure 2, Figure 3):

![Pareto frontier: wakeups vs. flash TTD and hourly energy](../hearthmesh_v2/reports/figures/s14_pareto_wakeups_ttd.png)

![10 moved-goalpost KPI ablation across M0..M6*](../hearthmesh_v2/reports/figures/s14_ablation_10kpis.png)

![OP-eFuse v2 Ville validity and EVSI-Cue v2 efficiency](../hearthmesh_v2/reports/figures/s14_evsi_and_martingale.png)

| System | Overall | Swarm/Dep R | `BTFR` | Flash TTD | Wakes/hr | Ville | EVSI | Orch | Energy (J/hr) | vs. `M1` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `M0` (v1 Live) | `34.37%` | `4.17%` | `11.11%` | `12,500.0 ms` | `5,400` | `0.00%` | `0.00%` | `10.00%` | `7.472` | `3.45×↓` |
| `M1` (Eager EDR, *rejected*) | `45.56%` | `79.17%` | `22.22%` | `500.0 ms` | `9,000` | `0.00%` | `25.00%` | `50.00%` | `25.806` | `1.00×` |
| `M2` (Naive Union, *rejected*) | `52.76%` | `87.50%` | `27.78%` | `250.0 ms` | `1,900` | `0.00%` | `28.00%` | `60.00%` | `4.314` | `5.98×↓` |
| **`M6★` KVM `V2_PY_LIVE`** | **`98.44%`** | **`95.83%`** | **`0.00%`** | **`1.04 ms`** | **`240`** | **`100.00%`** | **`88.52%`** | **`100.00%`** | **`0.732`** | **`35.25×↓`** |
| **`M6★` Rust `V2_RUST_PROD`** | — | `42/42 EQ` | `0.00%` | — | `240` | **`100.00%`** | — | — | **`1.142`** | **`22.59×↓`** |

---

## 6. Adversarial Red-Team Convergence (`Law 4` & `Law 5`)

Three consecutive strictly read-only independent Red-Team audit rounds plus final sign-off tested **`74` disjoint probes** (`0` SHA-256 overlap across `46` Round 1 + `16` Round 2 + `12` Round 3 probes; `git status --short HearthAV/` empty on every audit branch). Figure 4 tracks the monotonic convergence:

![Red-Team convergence and Rust p99 storm latency](../hearthmesh_v2/reports/figures/s14_redteam_convergence.png)

- **Round 1 (`REVISE` → `RC-01..14`):** Exposed a Rust `out_of_envelope` fast-path bypass (`RC-01`), `E_sys`/`pid=1` cluster laundering (`RC-02`), hot-tier eviction flood (`RC-03`), cluster formula drift (`RC-04`), Rust `Shadow` cue leak (`RC-05`), and 9 `MED`/`LOW` parity/checkpoint/telemetry gaps. Blue-Team hardening closed all 14 with zero RAM growth (`603,392 B`).
- **Round 2 (`REVISE` → `RC2-01..07`):** Unseen checkpoint and boundary probes caught `pid=1` checkpoint cluster injection (`RC2-01`), unbounded Rust checkpoint `log_e=100.0` (`RC2-02`), cold-entity checkpoint omission & `primary_tactic` loss (`RC2-03`), `e < 1.75` tactic gate drift (`RC2-04`), malformed static-plane `cue.deep_probe` (`RC2-05`), future `saved_boottime_ns` acceptance (`RC2-06`), and a subtle Python bug where `and not obs.edge_kind` evaluated `False` on default `"none"` (making Python's Tier-0 fast-path unreachable!). Blue-Team R2 closed all 7 structurally.
- **Round 3 (`REVISE` → `RC3-01..02`):** Passed `11/12` unseen probes (`0 CRIT / 0 HIGH`), catching only Python's `[:8]` checkpoint `cause_slots` truncation (`RC3-01`, fixed to `[:CAUSE_RING_SLOTS]`) and `> 128` cluster row fail-closed parity (`RC3-02`).
- **Round 3b (`UNCONDITIONAL ACCEPT`):** Re-verified all `74` probes: `34/34` R1 (`max |Δlog_e| = 0.0000`), `12/12` R1 special, `70/70` R2 EVSI (`0.000000`), `12/12` R3 PASS (`0 CRIT · 0 HIGH · 0 MED · 0 LOW`), `0.00%` benign-twin FPR, Rust mixed 5,000-event storm `p50 = 1.74 µs` / `p99 = 3.34 µs`, `RAM = 603,392 B`.

---

## 7. Honest Limitations, Ethics & Open Work

1. **Threshold trade-off (`T2_15`):** Keeping `R3_LOG_THRESH = 2.65` (`Strict: 2.30`) preserves Session 7 `RC-15` non-regression at the cost of leaving one 16 h 2-event slow swarm across reboot at `R1` (`95.83%` Swarm/Deputy recall).
2. **`EVSI-Cue v2` active energy ceiling:** Real measured active cue energy reduction is `54.08%`, yielding `88.52%` composite efficiency alongside `100%` recall/skip scores.
3. **Pure-Python storm latency:** Pure Python runs `p99 ≈ 309–426 µs` on 5,000-event storms; production deployments rely on the zero-unsafe Rust `hearthd` hot path (`p99 = 1.849 µs` corpus / `3.34 µs` mixed storm).
4. **Hardware watt-meter validation:** Silicon Energy Model v2 captures analytical `PC10`/wakeup/compute/IPC/NVMe energy; RAPL and battery-discharge traces on physical laptops remain high-priority follow-up work.
5. **Pre-existing out-of-scope failures:** Documented transparently in [`FINAL_REPORT.md`](../hearthmesh_v2/FINAL_REPORT.md#7-honest-limitations--pre-existing-issues-law-7) (`hearth-probe` 3 tests, `hearthd --features live` 2 container `overlayfs` tests, FreshClam 2026-clock test, and `test_h2b_*` `156.8 ms` host timing assertion).
6. **Ethical posture:** All research fixtures are 100% benign synthetic artifacts evaluated offline in air-gapped environments to protect everyday Linux users without surveillance, telemetry exfiltration, or workflow disruption.

---

## 8. References

1. Vovk, V., & Wang, R. (2021). *E-values: Calibration, combination and applications.* **Annals of Statistics**, 49(3):1736–1754.
2. Wang, R., & Ramdas, A. (2022). *False discovery rate control with e-values.* **JRSS-B**, 84(3):822–852.
3. Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023). *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* **Statistical Science**, 38(4):576–601.
4. Shin, J., Ramdas, A., & Rinaldo, A. (2024). *E-detectors: A Nonparametric Framework for Sequential Change Detection.* **NEJSDS** (arXiv:2203.03532).
5. Waudby-Smith, I., & Ramdas, A. (2024). *Estimating means of bounded random variables by betting.* **JRSS-B**, 86(1):1–45.
6. Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024). *Conformal Risk Control.* **ICLR 2024**.
7. Shafer, G. (2021). *Testing by betting.* **JRSS-A**, 184(2):407–431.
8. Grünwald, P., de Heide, R., & Koolen, W. (2024). *Safe Testing.* **JRSS-B**, 86(5):1091–1128.
9. Milajerdi, S. M., et al. (2019). *HOLMES: Real-time APT Detection through Correlation of Suspicious Information Flows.* **IEEE S&P 2019**.
10. Milajerdi, S. M., et al. (2019). *POIROT: Aligning Attack Behavior with Kernel Audit Records.* **ACM CCS 2019**.
11. Hassan, W. U., et al. (2019). *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage.* **NDSS 2019**.
12. Hassan, W. U., Bates, A., & Marino, D. (2020). *RapSheet: Tactical Provenance Analysis for EDR Systems.* **IEEE S&P 2020**.
13. Han, X., et al. (2020). *UNICORN: Runtime Provenance-Based Detector for APTs.* **NDSS 2020**.
14. Goyal, A., Han, X., Wang, G., & Bates, A. (2023). *Sometimes, You Aren't What You Do: Mimicry Attacks against Provenance Graph HIDS.* **NDSS 2023**.
15. Inam, M. A., et al. (2023). *SoK: History is a Vast Early Warning System.* **IEEE S&P 2023**.
16. Li, S., et al. (2024). *NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation.* **NDSS 2024**.
17. Cheng, Z., et al. (2024). *KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance.* **IEEE S&P 2024**.
18. Wang, L., et al. (2025). *CAPTAIN: Incorporating Gradients to Rules.* **NDSS 2025**.
19. Jiang, B., et al. (2025). *ORTHRUS: Achieving High Quality of Attribution in PIDS.* **USENIX Security 2025**.
20. *TAPAS: An Efficient Online APT Detection with Task-guided Process Provenance Graph Segmentation.* **USENIX Security**.
21. *ProvX: Cutting the Fuse: Actionable APT Attack Blocking in Provenance-based IDS.* **USENIX Security**.
22. Hardy, N. (1988). *The Confused Deputy.* **ACM SIGOPS OSR**, 22(4):36–38.
23. Greshake, K., et al. (2023). *Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* **ACM AISec 2023**.
24. Deng, G., et al. (2024). *PentestGPT: Evaluating and Harnessing LLMs for Automated Penetration Testing.* **USENIX Security 2024**.
25. Fang, R., et al. (2024). *LLM Agents Can Autonomously Exploit One-day Vulnerabilities.* **arXiv:2404.08144**.
26. Debenedetti, E., et al. (2025). *CaMeL: Defeating Prompt Injections by Design.* **IEEE SaTML 2025**.
27. Costa, M., et al. (2025). *FIDES: Securing AI Agents with Information-Flow Control.* **Microsoft Research (2025)**.
28. Howard, R. A. (1966). *Information Value Theory.* **IEEE Trans. SSC**, 2(1):22–26.
29. Raiffa, H., & Schlaifer, R. (1961). *Applied Statistical Decision Theory.* **Harvard University Press**.
30. Jøsang, A. (2016). *Subjective Logic.* **Springer**.
31. Krause, A., & Guestrin, C. (2009). *Optimal Value of Information in Graphical Models.* **JAIR**, 35:557–591.
32. Hammar, K., & Stadler, R. (2022). *Intrusion Prevention through Optimal Stopping.* **IEEE TNSM**, 19(3):2333–2348.
33. Le Sueur, E., & Heiser, G. (2011). *Slow Down or Sleep, That is the Question.* **USENIX ATC 2011**, pp. 211–216.
34. Linux Kernel Documentation. *eBPF Ring Buffer (`BPF_RB_NO_WAKEUP`, `BPF_RB_FORCE_WAKEUP`).* `kernel/bpf/ringbuf.c`.
35. Pawlick, J., Colbert, E., & Zhu, Q. (2019). *A Game-Theoretic Taxonomy and Survey of Defensive Deception for Cybersecurity and Privacy.* **ACM CSUR**, 52(4):1–28.
