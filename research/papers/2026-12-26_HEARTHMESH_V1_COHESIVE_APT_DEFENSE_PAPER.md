# HearthMesh v1: Cross-Subsystem Causal Evidence Fusion, Dormant-Until-Cued Value-of-Information Orchestration, and Battery-Optimal APT Defense for Consumer Linux Systems

**Authors:** HearthAV Security Research Collective (Session 7 — `research/hearthmesh-v1`)  
**Date:** December 26, 2026  
**Target Platform:** Consumer Linux Desktops & Laptops (Linux 6.8+ eBPF/LSM/XDP, Zero-Unsafe Rust `hearth-fusion::mesh` + `hearthd`, Flat-Runtime Python `hearth_mesh.py`)  
**Graduated Reference Commit:** `7ff2b2f` (`H13★`, branch `research/hearthmesh-v1`; `main` untouched at `0dae494`)  
**Companion Artifact Bundle:** [`research/hearthmesh_v1/`](../hearthmesh_v1/)

> [!NOTE]
> **Post-Audit Discrepancy Note (verified against live `main`):**
> - **Superseded in production by HearthMesh v2:** Live `main` runs **HearthMesh v2** (Session 14; see `research/papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md`). Production code (`HearthAV/core/crates/hearth-fusion/src/mesh/` and `HearthAV/src/monitoring/hearth_mesh*.py`) uses `603,392 B` (`589.25 KiB <= 640 KiB`) fixed RAM rather than v1's `502.5 KiB`, `OP-eFuse v2` directional betting with a convex subset mixture, and calibrated thresholds `R1=1.05`, `R2=1.95`, `R3=2.65` (`Strict: 2.30`), `R4=3.95` (`Strict: 3.45`) rather than v1's `R3 >= 3.65` / `3.15`.
> - **Branch status:** Line 6 states `main` is untouched at `0dae494`; this work was graduated and superseded on `main`.

---

## Abstract

Consumer Linux endpoints—developer workstations, laptops, handhelds, and personal desktops—increasingly face autonomous AI-assisted Advanced Persistent Threats (AI APTs) capable of machine-speed multi-stage exploitation (`< 400 ms` flash-and-vanish fileless execution), multi-hour low-and-slow staging, cross-process artifact laundering, and adversarial mimicry gadget padding. While HearthAV's eight domain-specialized defenses (`HearthShell`, `HearthProbe`/`HearthGate`, `eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune ML v2`, and `HearthBoot`/`CrossView`) individually achieve `99.2%–100%` efficacy inside their own domains, operating them as uncoupled alert silos (`M0`) yields only **`21.43%` (`3/14`)** recall against cross-plane AI APTs, **`0.00%`** early cross-plane interception (`TTD = 47,507 ms`), and **`810` unnecessary idle wakeups/hr** (`1.6700 J/hr`). Conversely, naive always-on enterprise-style all-to-all correlation (`M1`) explodes laptop battery consumption **`57.8×` worse than silos (`96.5460 J/hr`, `3,600` idle wakeups/hr, `1,480 KiB` DRAM spill)** and disrupts **`33.33%`** of legitimate user workflows, while classical independent Bayesian product fusion (`M2`) fails under correlated same-cause signals (`33.33%` benign false-positive rate, `28.57%` adversarial resilience).

We introduce **HearthMesh v1**, a zero-unsafe Rust (`#![forbid(unsafe_code)]`) and bit-exact Python (`100/100 EQ` parity) cross-subsystem cohesion fabric uniting all eight HearthAV defense planes inside a fixed **`502.5 KiB` (`514,560 B <= 512 KiB`)** L2-resident SRAM footprint with **`0` idle polling wakeups/hr**. HearthMesh v1 synthesizes four formal pillars grounded in 26 peer-reviewed works: (1) a bounded 8-plane **Causal Tactical Evidence Graph (`CTEG`)** with NODLINK two-tier flood-resistant caching, 64-bit SplitMix64 synthetic PID isolation, and 3-second unverified bare-PID TTL; (2) unified exact-`f64` cause-sourced **Orthogonal-Plane e-Fusion (`OP-eFuse`)** combining Vovk–Wang dependence-safe within-plane/same-cause merging with multiplicative anytime-valid cross-plane e-processes, dual-scale continuous-time decay ($\tau_{\text{fast}} = 120\text{ s}$, $\tau_{\text{slow}} = 24\text{ h}$), and specialized-plane specificity; (3) a **Dormant-Until-Cued Value-of-Information (`VoI-Cue`)** attentional cascade replacing fixed polling with `25 ms` Race-to-Idle coalesced surgical sensor wakeups under a unified `21 wakes/min` Battery pool with crisis reserve floor; and (4) a **Conformal-Risk-Controlled (`CRC-Mesh`)** `R0`–`R5` response ladder featuring dedicated 64-slot pinned `E_sys` exec provenance (`gnome-shell`, `pipewire`, `Xorg`, `dbus-daemon`, `hearthd`), anti-laundering exact-PID revocation across `Kind::Exec | Kind::Execveat | Kind::Exit`, and synchronous kernel/userspace `R5` freeze.

Evaluated in an air-gapped Linux 6.8 KVM lab and compiled offline Rust 1.95.0 across `M0`–`M6`, HearthMesh v1 (`H13★`) raises the 8-metric composite score from **`67.80%` (`M0`) to `100.00%`**: **`100.00%`** cross-plane AI-APT recall (`+78.57 pp`), **`0.00%`** benign-twin workflow disruption, **`23.01×`** faster mean time-to-detect (`47,507 ms -> 2,065 ms`), **`0.07346 J/hr`** laptop energy (**`1,314.9×`** below naive eager EDR `M1` and **`22.7×`** below uncoupled silos `M0`), and **`0.020 µs` p50 / `0.890 µs` p99** event latency. Subjected to **six consecutive rounds of Independent Read-Only Red-Team Audits** totaling **`100` programmatically SHA-256-disjoint unseen probes** (`0` overlap vs `116` prior digests), the adversarial process uncovered and eliminated **`36` real production root causes (`RC-01`–`RC-36`)**, culminating in **UNCONDITIONAL Law 5e `ACCEPT`** (`10/10` unseen probes held, `100/100` Rust↔Python `EQ` parity, `0` open defects).

---

## 1. Introduction & Ethical Motivation

Personal Linux machines protect the daily digital lives, source repositories, credentials, medical records, and financial accounts of millions of regular users—yet consumer Linux endpoints historically lack coherent, low-friction, battery-respectful active defense against modern Advanced Persistent Threats. Frontier AI agent frameworks [13, 14] fundamentally compress the attacker's OODA loop: an autonomous agent can probe an exposed local service, deliver a fileless `memfd` implant, scrape local SSH/cloud credentials, stage encrypted archives across benign processes, pad syscalls with benign mimicry gadgets [12], and exfiltrate over DNS/HTTPS within milliseconds or spread silently across 24–48 hours.

Traditional antivirus and Endpoint Detection and Response (EDR) architectures face a brutal trilemma on personal laptops:
1. **Silo Blindness (`M0`):** Individual sensors (static scanner, firewall, memory inspector, eBPF daemon, deception traps) each observe only a single low-confidence facet of a fragmented AI APT. Raising single-plane sensitivity breaks regular users' workflows (`cargo`, `dpkg`, `firefox` WASM/JIT, `borg`, `steam` Proton, `podman`).
2. **Battery & Latency Collapse (`M1`):** Enterprise XDR agents correlate across sensors via continuous 1 Hz polling, eager cross-module broadcasting, and unbounded multi-gigabyte syscall graphs—destroying laptop CPU deep C-state (`C6`/`C10`) residency [25, 26] and burning tens of Joules per hour even on an idle desktop.
3. **Statistical Double-Counting & Echo Loops (`M2`):** Multiplying correlated alerts from two detectors triggered by the same underlying syscall violates independence assumptions [15], turning benign developer or backup workflows into cascading false alarms while allowing circular cue feedback loops to self-amplify into lockout.

**HearthMesh v1** resolves all three tensions simultaneously. Rather than bolting a noisy SIEM onto eight existing engines, HearthMesh treats **cross-subsystem cohesion itself as an energy-optimal active inference problem**: cheap kernel/inotify/eBPF Tier-0 hooks stay silent (`0` idle wakeups/hr), dependent signals merge arithmetically without double-counting, only genuinely orthogonal physical evidence planes multiply via anytime-valid e-processes, and deep sensors wake *only* when decision-theoretic Value of Information exceeds the laptop's marginal battery cost.

---

## 2. Threat Model, Empirical Silo Audit & Peer-Reviewed Foundations

### 2.1 Live Audit of Uncoupled HearthAV Silos (`M0`)
Direct inspection of HearthAV prior to Session 7 (`main` `0dae494`) identified six concrete cross-subsystem disconnects:
1. **One-Way Kernel Alert Sinks:** `core_alerts.py` forwarded `hearthd` alerts (`fusion.major`, `sensor.memory_execution`, `fw.feed`, `protect.denied`) only to audit logs without waking `HearthMem` or feeding multi-plane corroboration to `HearthImmune` (`monitor.py` hardcoded `corroborated=False, canary_tripped=False`).
2. **Clipboard-to-Network/Memory Blindness:** `HearthShell` (`v3`/`v4`) decoded malicious copied shell commands and C2 endpoints in isolation without alerting `HearthWall` or priming `HearthMem`.
3. **Fixed-Timer Polling Blindness (`< 400 ms` Gap):** Periodic 3–10 s process/memory sweeps wasted **`810` idle wakeups/hr** (`72,000` PID scans/hr) on calm desktops yet missed `< 400 ms` flash-and-vanish `memfd` implants completely.
4. **Deception-to-Egress Disconnect:** Honeyfile credential reads did not trigger immediate outbound egress scrutiny/holds in `HearthWall` or targeted memory inspection.
5. **Uncalibrated Linear Score Addition:** `hearth-fusion` combined kernel signals with ad-hoc weights lacking dependence-safe multi-plane bounds or anti-echo immunity.
6. **Uncoordinated Wakeup Schedules:** Subsystems woke independently out of CPU C10 sleep, forfeiting Race-to-Idle burst coalescing [26].

### 2.2 Synthesis of 26 Peer-Reviewed Foundations
HearthMesh v1 integrates five research lineages (full 26-paper annotated survey in [`LITERATURE_REVIEW.md`](../hearthmesh_v1/LITERATURE_REVIEW.md)):
- **Provenance-Based APT Detection:** HOLMES [1] (MITRE ATT&CK High-Level Scenario Graphs), POIROT [2] (attenuated causal path alignment), NoDoze [3] (benign-workflow rarity discounting to defeat alert fatigue), RapSheet [4] (compact Tactical Provenance Graphs), UNICORN [5] (streaming long-horizon APT detection), SHADEWATCHER [6], Inam et al. SoK [7], KAIROS [8], NODLINK [9] (bounded online Steiner priority caches preventing dependency explosion), FLASH [10], and MAGIC [11].
- **Mimicry Evasion & Autonomous AI APTs:** Goyal et al. [12] proved a **100% evasion rate** against five provenance HIDS via benign gadget padding—proving that single-plane graph-averaging detectors can always be diluted and motivating HearthMesh's non-dilutable orthogonal physical planes. PentestGPT [13] and Fang et al. [14] establish autonomous multi-stage LLM exploitation speed and cadence diversity.
- **Anytime-Valid Dependent Evidence Fusion & Conformal Risk Control:** Vovk & Wang [15] prove arithmetic averaging is the essentially unique symmetric e-merging function valid under arbitrary unknown dependence while multiplication is valid across independent/sequentially conditional sources; Wang & Ramdas [16] (`e-BH`) and Ramdas et al. [17] (Ville's inequality $\mathbb{P}_{H_0}(\exists t : E_t \ge 1/\alpha) \le \alpha$) guarantee continuous monitoring and optional sensor wakeups never inflate Type-I false-alarm rates; Angelopoulos et al. [18] (Conformal Risk Control) bounds monotone user-disruption loss strictly below $\alpha_{\text{disrupt}}$.
- **Decision-Theoretic Active Sensing & Cyber Deception:** Howard [19] and Krause & Guestrin [20] formalize myopic Value-of-Information sensor selection over graphical models; Viola & Jones [21] establish the attentional cascade; Zonouz et al. [22] (`RRE`), Pawlick et al. [23] (Honey-X signaling games), and Hammar & Stadler [24] (monotone optimal-stopping thresholds for intrusion response) ground deterministic `R0`–`R5` containment.
- **Mobile/Laptop Energy Physics:** Horowitz [25], Carroll & Heiser [25], Balasubramanian et al. [25], and Le Sueur & Heiser [26] quantify SRAM (`0.625 pJ/B`) vs. DRAM (`80 pJ/B`) vs. CPU C-state wake (`120 µJ`) vs. Wi-Fi radio tail (`45 mJ`) and establish the **Race-to-Idle** law favoring `25 ms` coalesced surgical bursts and `0 Hz` idle polling.

---

## 3. HearthMesh v1 Formal Architecture (`M6 / H13★`)

### 3.1 Pillar 1: Bounded 8-Plane Causal Tactical Evidence Graph (`CTEG`)
HearthMesh maps all eight defense systems onto eight orthogonal physical observation planes:
$$\mathcal{P} = \{\text{Static},\ \text{Kernel},\ \text{Memory},\ \text{Network},\ \text{Deception},\ \text{Intent},\ \text{Immune},\ \text{Integrity}\}$$
Observations join across processes, files, and sockets via four strictly non-PII canonical keys:
1. **Kernel Lineage (`lineage_id: u64`):** Primary entity key propagated across `fork`/`exec` by `hearth-fusion`.
2. **Process Generation (`(pid, start_ns)`):** When an observation arrives before lineage assignment (`lineage_id == 0`), HearthMesh assigns a collision-free **full 64-bit SplitMix64** synthetic entity key (`0x5000_0000_0000_0000 | mix64(pid, start_ns)`), later merged atomically via `merge_entity_into` with monotonic `merge_ts = max(raw_ts, src.last_seen_ns, dst.last_seen_ns, 1)`. For unattributed bare PIDs (`start_ns == 0`), an unconditional **`UNVERIFIED_PID_TTL_NS = 3 s`** + `(last_pid, last_start_ns == 0)` guard in `resolve_entity_key` blocks PID-reuse taint and `E_sys` hijacking regardless of whether the mapped entity is synthetic or a real lineage (`RC-24`, `RC-32`, `RC-35`).
3. **Staged Artifact Bridge (`(dev, ino)`):** `PriorityBridgeTable` (`384 cold + 128 hot` slots, `24 h` TTL, `50 ms` multi-CPU TSC skew tolerance) transfers hop-attenuated evidence ($\gamma_{\text{hop}} = 0.72$, preserving `cause_key` to avoid zero-key erasure) across process-laundering boundaries (`FileWrite -> FileRead/Exec`).
4. **Network Peer & Clipboard Bridges (`peer_hash: u64`):** Keyed non-reversible 62-bit BLAKE2b tokens link `HearthShell` clipboard IOCs (`120 s` TTL, `48 cold + 16 hot`) and `HearthWall v2` inbound exploits (`300 s` TTL, `192 cold + 64 hot`) to local shells and services without retaining raw IPs, URLs, paths, or usernames.

**NODLINK Priority-Protected L2 SRAM Store:** Entities reside in a `176`-slot `cold` LRU and a **`256`-slot priority-tiered `latch`** ordered by `(active_planes, peak_log_e_q, last_seen_ns)` (immune to low-severity dummy floods, `RC-06`), backed by a `512`-slot `pid_index_cold` (tagging `(entity_key, is_synthetic)`) and a bounded `256`-slot priority-ordered `pid_index_latch` (`<= 16` PIDs per lineage, `RC-14`). Combined worst-case pre-allocated Rust memory (`MeshEngine::fixed_memory_bytes()`) is exactly **`514,560 B` (`502.50 KiB <= 512 KiB`)**.

### 3.2 Pillar 2: Unified Exact-`f64` Cause-Sourced `OP-eFuse`
To eliminate all `f32`/`f64` drift (`RC-04`, `RC-16`), phantom single-backup rollbacks (`RC-16`), and full-ring dedup bypasses (`RC-13`), every keyed observation (`cause_key > 0`) is stored directly inside a fixed **16-slot exact-`f64` `CauseSlot` ledger** per entity (`CAUSE_RING_SLOTS = 16`), with unkeyed fallback `planes[8]`. Each `CauseSlot` stores `(cause_key: u64, peak_e: f64, last_ts_ns: u64, tactics_mask: u16, seq: u16, plane: u8)`.

- **Pure Analytical Continuous-Time Dual-Scale Decay (Zero Mutating Reads, `RC-01`):** For any slot at query time $t \ge t_{\text{slot}}$ ($\Delta t = (t - t_{\text{slot}})/10^9$):
  $$e_{\text{fast}}(\Delta t) = 1 + (e_{\text{peak}} - 1)\exp(-\Delta t / 120), \qquad e_{\text{slow}}(\Delta t) = 1 + (e_{\text{peak}} - 1)\exp(-\Delta t / 86400)$$
  $$e_{\text{eff}}(t) = 0.55\,e_{\text{fast}}(\Delta t) + 0.45\,e_{\text{slow}}(\Delta t), \qquad e_{\text{eff}}(t) = 1.0 \text{ if } \Delta t > 7\text{ days}$$
  Because decay is computed analytically from `(peak_e, last_ts_ns)` without overwriting slot state on read, 100 benign mimicry gadget reads per second cannot compound-erase active APT evidence (`RC-01`).
- **Per-Plane Quota, Monotonic No-Op Moves & Plane Specificity (`RC-22`, `RC-30`, `RC-31`):**
  1. Expired slots ($e_{\text{eff}}(t) \le 1.05$) are cleared before canonical insertion so expired-slot revival can never shatter `MAX_SLOTS_PER_PLANE = 6`.
  2. When an existing live `cause_key` receives a stronger observation on a different plane whose 6 slots are full, admission succeeds iff $e_{\text{clamped}} > e_{\text{victim}}$; otherwise the move fails closed as a **pure no-op**, leaving the existing cause intact on `old_plane` (guaranteeing evidence monotonicity, `RC-30`).
  3. A generic `Plane::Kernel` observation (such as a derived `fusion.major` summary sharing `(ts, lineage, pid)`) **never downgrades** a specialized physical plane (`Memory`, `Static`, `Network`, `Deception`, `Integrity`, `Immune`, `Intent`) back into `Plane::Kernel` (`RC-31`).
- **Vovk–Wang Within-Plane Merge + Orthogonal Cross-Plane Multiplication:** Within each plane $p \in \mathcal{P}$, live slot contributions merge dependence-safely (`E_p(t) = max_i e_{p,i}(t)` bounded by `PER_PLANE_LOG_CAP = 2.15`, i.e., $E_p \le e^{2.15} \approx 8.58$ so no noisy single plane can ever reach `R3 = 3.65` alone!). Across orthogonal physical planes, evidence multiplies additively in log-space with a decaying multi-tactic diversity bonus ($\beta_{\text{tactic}} = 0.22 \min(n_{\text{tactics}} - 1, 4)$) and orthogonal corroboration bonus ($0.30$ when $|\mathcal{P}_{\text{active}}| \ge 2$):
  $$\log E_{\text{total}}(t) = \sum_{p \in \mathcal{P}_{\text{active}}(t)} \min\big(\ln E_p(t),\ 2.15\big) + 0.30\,\mathbb{I}[|\mathcal{P}_{\text{active}}(t)| \ge 2] + 0.22\min\big(\max(0, n_{\text{tactics}}(t)-1), 4\big)$$
- **Anti-Echo Independence Gate (`RC-07`):** Any observation carrying `independent_physical == false` is unconditionally rejected (`mesh.echo_rejected`), and any `cue_nonce != 0` is checked against the `64`-slot `issued_nonces` ring so forged nonces cannot suppress genuine physical alerts.

### 3.3 Pillar 3: Dormant-Until-Cued `VoI-Cue` Attentional Cascade
When an entity enters the grey zone ($\log E \ge \theta_{R1}$), `VoiGovernor` evaluates candidate orthogonal cues (`MemInspect`, `ProbeScan`, `WallEgressScrutiny`, `WallEgressHold`, `WallWatchIoc`, `ImmunePreShadow`, `DeceptionArmLure`, `FreezeLearners`) using Howard / Krause–Guestrin myopic Value of Information:
$$\text{VoI}(c) = \Delta U(c) - \lambda(\text{power}) \cdot \text{cost}(c) > 0, \qquad \lambda_{\text{battery}} = 1.65,\ \lambda_{\text{AC}} = 0.75$$
All cues are governed by:
- **Zero Idle Timers (`0 Hz`):** Zero background polling wakeups during calm desktop activity (`810 -> 0` wakes/hr vs `M0`).
- **25 ms Race-to-Idle Micro-Burst Coalescing:** Multiple cues arriving within `25 ms` piggyback on a single CPU C-state wakeup (`120 µJ` paid once, [26]).
- **Unified Battery Wakeup Pool with Crisis Reserve Floor (`RC-03`, `RC-12`, `RC-21`):** Both normal and crisis cues share a single continuous token bucket refilling at **`0.35` wakeups/s (`21 wakes/min`)** on Battery (`cap = 12.0`) and `1.50/s` on AC (`cap = 24.0`). Normal cues require `tokens >= floor + 1.0` (`floor = 2.0` Battery, `6.0` AC), while crisis cues (`WallEgressHold`, `FreezeLearners`) may spend down to `0.0`—simultaneously guaranteeing `<= 21 wakes/min` steady-state under arbitrary mixed storms AND immediate crisis admission even after a normal cue storm!
- **Per-Entity vs Global Clock Separation (`RC-02`, `RC-18`):** Entity evidence decay uses a per-entity monotonic clock (`ent_ts = max(raw_ts, ent.last_seen_ns, 1)`), while `VoiGovernor` uses a separate monotonic `voi_ts`, preventing out-of-order timestamps on Entity A from warping Entity B's decay clock or minting tokens via backward jumps.

### 3.4 Pillar 4: Conformal-Risk-Controlled `CRC-Mesh` (`R0`–`R5`) & Verified Exec Provenance
| Level | Adaptive / Strict $\log E$ | Physical Precondition | Action & User Workflow Impact |
| :---: | :---: | :--- | :--- |
| **`R0`** | `< 1.10` / `< 0.90` | Any | Silent fast-path skip (`98.5%` quiescent skip, `0` UI impact) |
| **`R1`** | `>= 1.10` / `>= 0.90` | $\ge 1$ plane | **Silent VoI cue** (`HearthMem` 1 PID / `HearthProbe` 1 binary / `HearthWall` watch); `0` workflow impact |
| **`R2`** | `>= 2.10` / `>= 1.85` | $\ge 1$ plane (or `E_sys` cap) | **Silent defensive prep** (`ImmunePreShadow` CoW snapshot, `DeceptionArmLure`, advisory for `E_sys`); `0` workflow impact |
| **`R3`** | `>= 3.65` / `>= 3.15` | **$\ge 2$ orthogonal planes** (or canary) & `!E_sys` | **Reversible stasis recommendation** (`mesh.r3_corroborated_stasis`, corroborating `HearthImmune`) |
| **`R4`** | `>= 5.30` / `>= 4.60` | **$\ge 2$ orthogonal planes** (or canary) & `!E_sys` | **Corroborated active healing + `WallEgressHold`** (`mesh.r4_corroborated_heal`) |
| **`R5`** | Hard invariant | `Plane::Integrity` (`cross_view`, `rogue_bpf`, `self_defense`) | **Synchronous `hard_integrity_frozen`** across `hearthd` & `monitor.py` + `HearthBoot` offline advisory (`force_resume_after_integrity_reset` required) |

**Verified Exec Provenance & Anti-Laundering (`RC-15`, `RC-23`, `RC-28`, `RC-29`, `RC-34`):**
`hearthd` tracks `Kind::Exec | Kind::Execveat` (`Reason::None`, `ev.ino > 0`) via `mesh.register_exec_role()` and `Kind::Exit` via `mesh.unregister_exec_role()`, storing verified roles across a **dedicated 64-slot pinned `esys_exec_roles` tier** (`gnome-shell`, `pipewire`, `Xorg`, `dbus-daemon`, `hearthd` immune to 500+ `/usr/bin/gcc` build execs) plus a `192`-slot `exec_roles` LRU (`touch_get`, `0 B` extra memory). Role mutations on `EntityState` strictly verify `ent.last_pid == pid && ent.last_start_ns == start_ns`, and cross-PID lineage transitions (`!same_proc`) revoke inherited parent roles—defeating shared-lineage `fork()+execve("/usr/bin/dbus-daemon")` `E_sys`/`Pkg` laundering while protecting critical desktop daemons from lockout. Verified benign tools (`firefox`, `dpkg`, `cargo`, `podman`, `flatpak`, `borg`, `steam`) retain mild discounting on their legitimate 2-plane profiles (`0.00%` `Strict`-mode FPR), while any **new third-plane compromise (`is_new_plane && pre_planes >= 2 && e >= 3.5`)**, extreme memory anomaly (`e >= 7.0`), non-JIT memory injection (`e >= 3.5`), or verified deception trap immediately breaks the discount (`RC-17`, `RC-25`).

---

## 4. Experimental Methodology & Air-Gapped KVM / Rust Ablation (`M0`–`M6`)

All benchmarks ran strictly offline inside HearthAV's air-gapped Linux 6.8 KVM lab (`hearthav-kvm-testvm:v1`) and offline Rust 1.95.0 container (`hearthav-lab:phase3`, `--network none`, `/repo:ro`) using a **100% synthetic** corpus (Law 7: RFC 5737/2606 identifiers, zero live malware) comprising **14 cross-plane AI-APT campaigns (`T01`–`T14`)**, **12 minimal-pair benign workflows (`B01`–`B12`)**, **8 early-interception `CUEE` checks**, **7 adversarial cohesion `AERS` checks**, and **252 fuzz/latency checks**, evaluated under an explicit Horowitz/Carroll/Le Sueur/Balasubramanian 1-hour laptop energy model (`E_ref_naive = M1 = 96.546 J/hr`).

### 4.1 Controlled Ablation Table (`M0` → `M6 / H13★`)

| Arch | Hypothesis (Verdict) | Overall | `CPDR` | `BTFR` | `CUEE` | `AERS` | `BEEP` | Energy (J/hr) | Idle Wakes/hr | `TTD` (ms) | `p99` (µs) | RAM (KiB) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** | `H1` (ACCEPTED) — Uncoupled 8 Silos | `67.80%` | `21.43%` | `0.00%` | `0.00%` | `57.14%` | `83.79%` | `1.6700` | `810` | `47,507` | `1.454` | `310.0` |
| **`M1`** | `H2` (REJECTED) — Naive Eager All-to-All | `67.97%` | `100.00%` | `33.33%` | `75.00%` | `14.29%` | `7.79%` | `96.5460` | `3,600` | `1,411` | `3.459` | `1,480.0` |
| **`M2`** | `H3` (REJECTED) — Naive Bayes Product | `66.09%` | `64.29%` | `33.33%` | `0.00%` | `28.57%` | `89.19%` | `1.3128` | `540` | `23,786` | `1.725` | `420.0` |
| **`M3`** | `H4` (REJECTED) — 5-Min Single-PID OR | `66.21%` | `28.57%` | `16.67%` | `0.00%` | `28.57%` | `89.19%` | `1.3254` | `540` | `44,079` | `2.275` | `340.0` |
| **`M4`** | `H5` (REVISED) — Uncued `OP-eFuse` + `CTEG` | `86.82%` | `92.86%` | `0.00%` | `12.50%` | `100.00%` | `89.19%` | `1.4270` | `540` | `6,375` | `7.278` | `384.0` |
| **`M5`** | `H6` (REVISED) — Uncoalesced VoI Py | `98.21%` | `100.00%` | `0.00%` | `100.00%` | `85.71%` | `99.99%` | `0.4399` | `0` | `2,065` | `7.574` | `412.0` |
| **`M5b`** | `H7` (REVISED) — Coalesced Token-Bucket Py | `100.00%` | `100.00%` | `0.00%` | `100.00%` | `100.00%` | `99.99%` | `0.4492` | `0` | `2,065` | `7.771` | `436.0` |
| **`M6`** | **`H13★` (ACCEPTED) — Zero-Unsafe Rust/Py** | **`100.00%`** | **`100.00%`** | **`0.00%`** | **`100.00%`** | **`100.00%`** | **`100.00%`** | **`0.07346`** | **`0`** | **`2,065`** | **`0.890`** | **`502.5`** |

![HearthMesh v1 Security–Energy Pareto Frontier & 8-Metric Breakdown](../hearthmesh_v1/reports/figures/s7_pareto_and_ablation.png)

### 4.2 Key Quantitative Findings
1. **Why Silos (`M0`) Fail Against AI APTs:** Uncoupled silos detect only `3/14` (`21.43%`) cross-plane campaigns (`TTD = 47.5 s`), missing micro-fragmented multi-plane APTs, clipboard-to-shell chains, `< 400 ms` flash-and-vanish `memfd` implants, 18h slow-drip exfiltration, and cross-PID staged inode handoffs.
2. **Why Naive Enterprise EDR (`M1`) & Bayesian Multiplication (`M2`) Fail:** `M1` burns **`96.55 J/hr`** (`57.8×` worse than silos!) and causes `33.33%` benign disruption; `M2` double-counts same-cause signals across subsystems, collapsing to `33.33%` benign FPR (`Overall = 66.09%`), directly reproducing Vovk & Wang's theoretical dependence pathology [15].
3. **Why Active Cohesion Uses *Less* Battery Than Uncoupled Silos:** Replacing fixed periodic sweeps (`M0`: `810` idle wakes/hr, `1.6700 J/hr`) with dormant-until-cued `VoI-Cue` (`0` idle wakes/hr) and `25 ms` Race-to-Idle coalescing cut Python energy `3.7×` below silos (`0.4492 J/hr` in `M5b`), where `88.0%` (`0.3952 J/hr`) was pure CPython interpreter overhead. Graduating the exact state machine to zero-unsafe Rust (`M6 / H13★`) dropped total 1-hour laptop energy to **`0.07346 J/hr`** (`0.02274 J/hr` CPU) — **`22.7×` below uncoupled silos `M0` and `1,314.9×` below naive eager EDR `M1`** — while cutting event `p99` latency `8.7×` from `7.771 µs` to **`0.890 µs`** (`p50 = 0.020 µs`) and cutting mean detection latency **`23.01×`** (`47,507 ms -> 2,065 ms`).

---

## 5. Six-Round Independent Read-Only Red-Team Adversarial Audit (`100` Disjoint Probes, `RC-01`–`RC-36`)

Internal benchmark mastery (`100.00%` on `H8`) proved utterly insufficient for production security. Enforcing strict Read-Only Red-Team separation (`HearthAV/` mounted read-only inside offline Docker; zero file edits outside `research/hearthmesh_v1/redteam/`; programmatic `overlap_count == 0` SHA-256 disjointness against all prior digests), six independent adversarial rounds systematically hunted down **36 real root causes** across five orders of subtle systems, statistical, and cross-language interactions:

![Per-Event Tail Latency p99 & Six-Round Read-Only Red-Team Convergence](../hearthmesh_v1/reports/figures/s7_redteam_and_latency.png)

| Round (Target) | New Disjoint Probes (Overlap) | Defense Held | Rust↔Py Parity | Root Causes Discovered & Closed | Key Architectural Breakthrough Triggered |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **R1 Law 4 (`H8`)** | `28` (`0` vs `26`) | `4/28` | `24/28 EQ` | `RC-01`–`RC-12` (`4 CRIT, 5 HIGH, 3 MED`) | Pure analytical non-mutating decay, monotonic VoI clock + `50 ms` TSC skew, `16`-slot cause ledger, priority `latch` + pinned `pid_index`, issued-nonce ring, anchored PID parsing |
| **R2 Law 5 (`H9`)** | `18` (`0` vs `54`) | `3/18` | `14/18 EQ` | `RC-13`–`RC-21` (`2 CRIT, 4 HIGH, 3 MED`) | **Unified exact-`f64` cause-sourced `OP-eFuse`**, per-entity vs global VoI clock separation, bounded priority `pid_index_latch`, `Kind::Exec` provenance guard, unified `21/min` Battery pool + reserve floor |
| **R3 Law 5b (`H10`)** | `16` (`0` vs `72`) | `9/16` | **`16/16 EQ`** | `RC-22`–`RC-27` (`1 CRIT, 4 HIGH, 1 MED`) | Expired-slot clearing before `MAX_SLOTS_PER_PLANE=6`, `exec_roles` provenance cache, full 64-bit SplitMix64 synthetic PID keys, `is_new_plane` guard, post-`R5` `sync_learning_state`, monotonic `merge_ts` |
| **R4 Law 5c (`H11`)** | `16` (`0` vs `88`) | `10/16` | **`16/16 EQ`** | `RC-28`–`RC-33` (`1 CRIT, 3 HIGH, 2 MED`) | Dedicated `64`-slot `esys_exec_roles` + `Kind::Exec|Execveat|Exit` lifecycle + sticky role revocation, monotonic rejected-move no-op, primary-plane specificity vs `fusion.major`, bare-PID `3 s` TTL on lineage merge, root-UID `protect.rogue_bpf` `R5` sync |
| **R5 Law 5d (`H12`)** | `12` (`0` vs `104`) | `9/12` | **`12/12 EQ`** | `RC-34`–`RC-36` (`1 CRIT, 2 HIGH`) | Exact `(last_pid, last_start_ns)` anti-laundering guard in `register/unregister_exec_role`, unconditional bare-PID `3 s` TTL regardless of `is_synthetic`, `MeshEngine::is_scoring_primary_card()` preserving Tier-Zero Cloud IMDS `fusion.major` |
| **R6 Law 5e (`H13★`)** | `10` (`0` vs `116`) | **`10/10`** | **`10/10 EQ`** | **0 open — UNCONDITIONAL `ACCEPT`** | Verified all `36` RCs closed on live `7ff2b2f`, **`100/100 EQ`** parity across all `100` disjoint probes, `502.50 KiB <= 512 KiB`, `<= 21 wakes/min` steady-state Battery ceiling |

### 5.1 Deepest Engineering Lessons From `RC-01`–`RC-36`
1. **Single-Source-of-Truth Exact-`f64` State Eliminates Entire Bug Classes:** Switching from parallel summary accumulators (`f32` `PlaneEvidence` + single-backup `pre_dom_*`) to computing every plane's analytical evidence directly from exact-`f64` `CauseSlot`s (`H10`) permanently drove Rust↔Python parity to **`100%` (`54/54 EQ` across Rounds 3–6, `100/100 EQ` on `7ff2b2f`)** and eliminated phantom rollback ghosts.
2. **Process-Image Provenance Must Bind Strictly to `(pid, start_ns)` Transitions, Not Lineages:** Rounds 3–5 proved that Linux `execve()`/`execveat()` preserves `(pid, start_ns, lineage_id)` while `fork()` shares `lineage_id` across parent and child. Pinning `E_sys` in a dedicated `64`-slot table isolated from build churn, revoking entity roles strictly on `(last_pid, last_start_ns)`, and rejecting parent-role inheritance across `!same_proc` simultaneously prevents desktop lockout (`RC-23`, `RC-29`) AND defeats both `execveat` hijack (`RC-28`) and shared-lineage child `dbus-daemon`/`apt` immunity laundering (`RC-34`).
3. **Unverified Bare PIDs Require Unconditional TTL Across Every Index:** Even after merging a bare PID (`start_ns == 0`) into a real non-synthetic lineage (`is_synthetic == false`), `pid_index_latch[(pid, 0)]` remains ambiguous once `> 3 s` elapses (`RC-35`). Enforcing `UNVERIFIED_PID_TTL_NS` + `(last_pid, last_start_ns == 0)` unconditionally in `resolve_entity_key` closes both false-`R4` taint and recycled-PID `E_sys` hijacking.
4. **Control-Plane Synchronization Across Privilege Boundaries:** Kernel daemons (`hearthd`) and unprivileged desktop monitors (`monitor.py`) must maintain lockstep `hard_integrity_frozen` state on BOTH `coverage.cross_view` and root-UID `protect.rogue_bpf` (`RC-26`, `RC-33`), and advisory zero-evidence cards (`fusion.suspicion`, `fw.shadow`) must never suppress live Tier-Zero `fusion.major` alerts (`RC-36`).

---

## 6. Honest Scope, Limitations & Ethical Safeguards (Law 7)

In accordance with HearthAV's strict scientific honesty contract:
1. **Synthetic Evaluation Scope:** All 26 baseline scenarios and 100 Red-Team unseen probes are 100% synthetic telemetry traces executed offline without live wild malware or public internet exposure. Reaching `100.00%` on this 126-scenario synthetic suite validates mathematical soundness, dependence safety, causal linkage, latency/energy bounds, and resistance to 36 discovered bypass classes—it does **not** claim universal immunity against all unseen real-world kernel 0-days or hardware/firmware rootkits.
2. **Default Rollout Posture:** Desktop `monitor.py` defaults to `MeshMode::Shadow` (observe-only) with instant $O(1)$ rollback to `Off`, allowing staged telemetry calibration on diverse Linux distributions before enabling `Adaptive` or `Strict` active containment.
3. **Kernel Rootkit Boundary (`R5`):** If an attacker already holds arbitrary ring-0 kernel code execution and disables eBPF ring buffers before `protect.rogue_bpf` or `coverage.cross_view` fires, no live OS-resident defender can guarantee containment; HearthMesh therefore escalates kernel integrity anomalies to `R5` (`hard_integrity_frozen`) and directs users to HearthAV's offline **HearthBoot / Debian Live Rescue** cross-view forensics.
4. **Energy Model Scope:** Energy numbers (`0.07346 J/hr`) derive from measured native Rust/Python execution latency and wakeup/RAM counts combined with peer-reviewed Horowitz/Carroll/Le Sueur/Balasubramanian physical energy constants rather than physical external shunt-resistor power probes on commercial laptops.

---

## 7. Verification & Reproducibility

Every claim in this paper is reproducible offline on branch `research/hearthmesh-v1` (`7ff2b2f`):
- **Air-Gapped KVM Ablation (`M0`–`M5b`):** `python3 research/hearthmesh_v1/corpus/mesh_benchmark_runner.py --output research/hearthmesh_v1/reports/s7_ablation_kvm.json`
- **Native Rust `M6` Benchmark:** `python3 research/hearthmesh_v1/corpus/rust_bench_m6.py --output research/hearthmesh_v1/reports/s7_m6_rust.json`
- **All 6 Independent Red-Team Harnesses (`100` disjoint probes):** `research/hearthmesh_v1/redteam/rt_law{4,5,5b,5c,5d,5e}_harness.py`
- **Offline Rust Verification (`hearthav-lab:phase3`):** `94/94` tests PASS (`hearth-fusion` + `hearthd`), `0` Clippy `-D warnings`, `0` `RUSTDOCFLAGS='-D warnings'` warnings.
- **Python, Docs & KVM Verification:** `29/29` unit/doc/source-bundle tests PASS, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0 (`3,182` local links verified, `0` broken), `monitor.py = 1,999 LOC <= 2,000`.
- **Live GTK 3 Scientific Research Viewer:** `python3 research/hearthmesh_v1/gui/research_viewer_mesh.py`

---

## References

1. Milajerdi, S. M., Gjomemo, R., Eshete, B., Sekar, R., & Venkatakrishnan, V. N. (2019). *HOLMES: Real-time APT Detection through Correlation of Suspicious Information Flows.* IEEE S&P 2019, pp. 1137–1152.
2. Milajerdi, S. M., Eshete, B., Gjomemo, R., & Venkatakrishnan, V. N. (2019). *POIROT: Aligning Attack Behavior with Kernel Audit Records for Cyber Threat Hunting.* ACM CCS 2019, pp. 1795–1812.
3. Hassan, W. U., Guo, S., Li, D., Chen, Z., Jee, K., Li, Z., & Bates, A. (2019). *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage.* NDSS 2019.
4. Hassan, W. U., Bates, A., & Marino, D. (2020). *Tactical Provenance Analysis for Endpoint Detection and Response Systems (RapSheet).* IEEE S&P 2020, pp. 1172–1189.
5. Han, X., Pasquier, T., Bates, A., Mickens, J., & Seltzer, M. (2020). *UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats.* NDSS 2020.
6. Zeng, J., Wang, X., Liu, J., Chen, Y., Liang, Z., Chua, T.-S., & Chua, Z. L. (2022). *SHADEWATCHER: Recommendation-guided Cyber Threat Analysis using System Audit Records.* IEEE S&P 2022, pp. 489–506.
7. Inam, M. A., Chen, Y., Goyal, A., Liu, J., Mink, J., Michael, N., Gaur, S., Bates, A., & Hassan, W. U. (2023). *SoK: History is a Vast Early Warning System: Auditing the Provenance of System Intrusions.* IEEE S&P 2023, pp. 2620–2638.
8. Cheng, Z., Lv, Q., Liang, J., Wang, Y., Sun, D., Pasquier, T., & Han, X. (2024). *KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance.* IEEE S&P 2024, pp. 3533–3551.
9. Li, S., Dong, F., Xiao, X., Wang, H., Shao, F., Chen, J., Guo, Y., Chen, X., & Li, D. (2024). *NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation.* NDSS 2024.
10. Rehman, M. U., Ahmadi, H., & Hassan, W. U. (2024). *FLASH: A Comprehensive Approach to Intrusion Detection via Provenance Graph Representation Learning.* IEEE S&P 2024, pp. 3552–3570.
11. Jia, Z., Xiong, Y., Nan, Y., Zhang, Y., Zhao, J., & Wen, M. (2024). *MAGIC: Detecting Advanced Persistent Threats via Masked Graph Representation Learning.* USENIX Security 2024, pp. 5197–5214.
12. Goyal, A., Han, X., Wang, G., & Bates, A. (2023). *Sometimes, You Aren't What You Do: Mimicry Attacks against Provenance Graph Host Intrusion Detection Systems.* NDSS 2023.
13. Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y., Zhang, T., Liu, Y., Pinzger, M., & Rass, S. (2024). *PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing.* USENIX Security 2024, pp. 847–864.
14. Fang, R., Bindu, R., Gupta, A., Zhan, Q., & Kang, D. (2024). *LLM Agents can Autonomously Hack Websites / LLM Agents can Autonomously Exploit One-day Vulnerabilities.* arXiv:2402.06664 & arXiv:2404.08144.
15. Vovk, V., & Wang, R. (2021). *E-values: Calibration, combination and applications.* The Annals of Statistics, 49(3), 1736–1754. DOI: `10.1214/20-AOS2020`.
16. Wang, R., & Ramdas, A. (2022). *False discovery rate control with e-values.* Journal of the Royal Statistical Society: Series B, 84(3), 822–852.
17. Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023). *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* Statistical Science, 38(4), 576–601. DOI: `10.1214/23-STS894`.
18. Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024). *Conformal Risk Control.* ICLR 2024.
19. Howard, R. A. (1966). *Information Value Theory.* IEEE Trans. Systems Science and Cybernetics, 2(1), 22–26.
20. Krause, A., & Guestrin, C. (2009). *Optimal Value of Information in Graphical Models.* JAIR, 35, 557–591.
21. Viola, P., & Jones, M. J. (2004). *Robust Real-Time Face Detection.* IJCV, 57(2), 137–154.
22. Zonouz, S. A., Khurana, H., Sanders, W. H., & Yardley, T. M. (2014). *RRE: A Game-Theoretic Intrusion Response and Recovery Engine.* IEEE TPDS, 25(2), 395–405.
23. Pawlick, J., Colbert, E., & Zhu, Q. (2019). *A Game-Theoretic Taxonomy and Survey of Defensive Deception for Cybersecurity and Privacy.* ACM Computing Surveys, 52(4), Article 82.
24. Hammar, K., & Stadler, R. (2022). *Intrusion Prevention through Optimal Stopping.* IEEE TNSM, 19(3), 2333–2348.
25. Horowitz, M. (2014). *1.1 Computing's Energy Problem.* IEEE ISSCC 2014, pp. 10–14; Carroll, A., & Heiser, G. (2010). *An Analysis of Power Consumption in a Smartphone.* USENIX ATC 2010; Balasubramanian, N., Balasubramanian, A., & Venkataramani, A. (2009). *Energy Consumption in Mobile Phones.* ACM IMC 2009, pp. 280–293.
26. Le Sueur, E., & Heiser, G. (2011). *Slow Down or Sleep, That is the Question.* USENIX ATC 2011, pp. 211–216.
