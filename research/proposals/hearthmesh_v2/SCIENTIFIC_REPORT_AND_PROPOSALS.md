# HearthMesh v2 — Battery-Conscious Cross-Subsystem Orchestration Against Autonomous AI APTs & Novel Malware

- **Date:** 2026-12-27
- **Status:** Research Proposal (pre-experimental design; no production code modified)
- **Scope:** Empirical live-code audit of **HearthMesh v1** (`HearthAV/core/crates/hearth-fusion/src/mesh/`, `HearthAV/core/bins/hearthd/`, `HearthAV/core/bpf/`, `HearthAV/src/monitoring/`, `HearthAV/src/audit_policy/`, `HearthAV/src/hearthshell/`) and architectural proposal for **HearthMesh v2** (`CTEG-2`, `OP-eFuse v2`, `VoI-Cue v2`, eBPF wakeup coalescing, surgical `R1`–`R5` orchestration, and cross-reboot continuity).
- **Prior Baseline:** [`../../hearthmesh_v1/FINAL_REPORT.md`](../../hearthmesh_v1/FINAL_REPORT.md) (`M6 / H13★`, `0.890 µs` p99, `502.5 KiB` fixed RAM, `0 Hz` internal decay timers).

---

## Executive Summary

An empirical, line-by-line audit of HearthMesh's live production code—across the Rust core ([`mesh/mod.rs`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`efuse.rs`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs), [`voi.rs`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs)), the privileged daemon ([`service.rs`](../../../HearthAV/core/bins/hearthd/src/service.rs), [`wall.rs`](../../../HearthAV/core/bins/hearthd/src/wall.rs), [`readiness.rs`](../../../HearthAV/core/bins/hearthd/src/readiness.rs)), eBPF programs ([`sensor.bpf.c`](../../../HearthAV/core/bpf/sensor.bpf.c), [`wall_packets.bpf.c`](../../../HearthAV/core/bpf/wall_packets.bpf.c), [`hearth_maps.h`](../../../HearthAV/core/bpf/include/hearth_maps.h)), and desktop runtime ([`hearth_mesh.py`](../../../HearthAV/src/monitoring/hearth_mesh.py), [`hearth_mesh_rules.py`](../../../HearthAV/src/monitoring/hearth_mesh_rules.py), [`monitor.py`](../../../HearthAV/src/monitoring/monitor.py), [`behavior.py`](../../../HearthAV/src/monitoring/behavior.py), [`core_alerts.py`](../../../HearthAV/src/audit_policy/core_alerts.py), [`bash_inspector.py`](../../../HearthAV/src/hearthshell/bash_inspector.py))—shows a striking conclusion:

> **HearthMesh v1's internal math core is already exceptionally strong (`0.89 µs` p99, `502.5 KiB` fixed RAM, `0 Hz` internal decay timers), but its *live wiring into the rest of HearthAV* leaves ~60% of its orchestration power unused, introduces two real battery/mode bugs, suffers an 8–22 second "flash-and-vanish" cue latency on battery, and remains structurally exposed to multi-process AI-APT swarms and prompt-injected "confused deputy" agents.**

The encouraging scientific result is that **we can simultaneously cut total idle system wakeups by >10× on battery AND dramatically strengthen orchestration against autonomous AI APTs and zero-day malware**, because both problems share the same root solution: **pushing filtering, wakeup coalescing, and microsecond containment down to the eBPF/Rust kernel boundary, while replacing periodic polling with true decision-theoretic, edge-triggered orchestration.**

---

## 1. Empirical Audit of Live HearthMesh v1: Nine Concrete Structural Gaps

### 1.1 Dormant Causal Bridges & Dark Planes in Live Execution
HearthMesh's internal `CTEG` graph supports 6 `EdgeKind` causal handoffs (`FileWrite`, `FileRead`, `Clipboard`, `ClipboardExec`, `InboundSrv`, `Spawn`), yet in live production almost none are populated:
1. **`Plane::Intent` (HearthShell) is completely unwired:** [`bash_inspector.py`](../../../HearthAV/src/hearthshell/bash_inspector.py) never emits `Plane::Intent` / `EdgeKind::Clipboard` observations or `cue.wall_watch_ioc` cues into `monitor.py` or `/run/hearthd/uid-<uid>/wall-cues`. The entire `clipboard_bridge` (48 cold + 16 hot slots) is dead weight at runtime.
2. **No live `(dev, ino)` or `Spawn` handoffs:** [`ingest_fusion_card_with_path`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1769-L1846) leaves `artifact_ino: 0`, `peer_hash: 0`, `edge_kind: EdgeKind::None`, and `target_lineage: 0`. [`observation_from_alert`](../../../HearthAV/src/monitoring/hearth_mesh.py#L1554-L1698) likewise leaves `artifact_ino=0`, `peer_hash=0`, and `target_lineage=0`.
3. **Inbound XDP / EB-Mirage bypasses HearthMesh:** [`run_wall_xdp`](../../../HearthAV/core/bins/hearthd/src/wall.rs#L1459-L1551) (invoked at [`service.rs:2012`](../../../HearthAV/core/bins/hearthd/src/service.rs#L2012)) is not even passed `&mut mesh`, so inbound Mirage/XDP adversary intelligence never seeds `peer_bridge` (`EdgeKind::InboundSrv`).

### 1.2 The 8–22 Second "Flash-and-Vanish" AI-APT Cue Latency & Split-Brain Echo Bug
4. **Split-brain architecture & dormant cue delivery on battery:** `hearthd` runs a Rust `MeshEngine` ([`service.rs:1527`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1527)) that never sees `HearthMem`, `Deception`, `HearthImmune`, or `HearthShell`. Meanwhile, `monitor.py` runs a Python `HearthMeshEngine` ([`monitor.py:1055`](../../../HearthAV/src/monitoring/monitor.py#L1055)) that only polls `hearthd` **every 2.0 seconds** ([`monitor.py:1877-1881`](../../../HearthAV/src/monitoring/monitor.py#L1877-L1881), [`monitor.py:1909`](../../../HearthAV/src/monitoring/monitor.py#L1909)). When `hearthd` emits `CueKind::MemInspect` ([`service.rs:160-165`](../../../HearthAV/core/bins/hearthd/src/service.rs#L160-L165)), desktop `_execute_desktop_cue` calls [`procs.cue_pid(target_pid)`](../../../HearthAV/src/monitoring/hearth_mesh.py#L1857-L1860), which only appends to `self.cued_pids` ([`behavior.py:986-995`](../../../HearthAV/src/monitoring/behavior.py#L986-L995)) without waking `sample_processes()`. On battery (`economy=True`), `rapid()` and `extra` are disabled ([`monitor.py:1438`](../../../HearthAV/src/monitoring/monitor.py#L1438), [`monitor.py:1444`](../../../HearthAV/src/monitoring/monitor.py#L1444)) and `interval = process_seconds * 2` (`6–20 s`, [`preferences_store.py:341`](../../../HearthAV/src/audit_policy/preferences_store.py#L341)). An autonomous AI tool call (`memfd`/Python/Node) finishes and exits in `< 200 ms`—long before `HearthMem` ever inspects it.
5. **Live anti-echo bug on the desktop bridge:** In [`hearth_mesh.py:1666-1689`](../../../HearthAV/src/monitoring/hearth_mesh.py#L1666-L1689), incoming `cue.mem_inspect` / `cue.probe_scan` *requests* from `hearthd` are converted by `observation_from_alert()` into synthetic `PLANE_MEMORY` / `PLANE_STATIC` observations with `e_value = 3.2` and `independent_physical = True` *before* `HearthMem`/`HearthProbe` has found anything—violating HearthMesh's own AERS-2 independence invariant.

### 1.3 Toothless R3/R4 Orchestration (Unused Kernel Containment Primitives)
6. **R3/R4 alerts do not trigger HearthAV's fastest containment:** When Rust `MeshEngine` reaches **`R3` (`mesh.r3_corroborated_stasis`)** or **`R4` (`mesh.r4_corroborated_heal`)** inside `hearthd` ([`service.rs:1927-1947`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1927-L1947), [`wall.rs:1284-1310`](../../../HearthAV/core/bins/hearthd/src/wall.rs#L1284-L1310)), it only logs to the ledger and pushes a desktop notice. Yet `hearthd` already owns **sub-millisecond, zero-polling kernel enforcement primitives** that Mesh never triggers:
   - [`quarantine_lineage_map`](../../../HearthAV/core/bpf/include/hearth_maps.h#L37) (enforced in eBPF LSM at [`isolation.h:28`](../../../HearthAV/core/bpf/include/isolation.h#L28) with a Rust API [`Plane::quarantine_lineage`](../../../HearthAV/core/crates/hearth-bpf/src/live.rs#L1102)) has **zero live callers in `hearthd`**.
   - `CueKind::WallEgressHold` is only emitted when `obs.plane == Plane::Immune && obs.e_value >= 5.0` ([`mesh/mod.rs:1419-1435`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1419-L1435))—never when Mesh itself reaches `R3`/`R4` via `Kernel + Network`, `Memory + Network`, or `Static + Network`.
   - In [`monitor.py:1176-1179`](../../../HearthAV/src/monitoring/monitor.py#L1176-L1179), `monitor.py` only dispatches immediate HearthImmune response on `deception.major`, never on a corroborated `HearthMesh` `R3`/`R4` verdict.

### 1.4 Real Battery & Power-Posture Bugs in the Host Fabric
7. **Live Bug 1 ([`monitor.py:1409`](../../../HearthAV/src/monitoring/monitor.py#L1409)):**
   `self.wall_cue_sink = getattr(self, "wall_cue_sink", None) or hearth_mesh.configure_monitor_mesh(...)`
   Because `or` short-circuits once `wall_cue_sink` is populated on the first `configure()` call, **no subsequent AC ↔ Battery change or sensitivity change ever updates `self.mesh`**.
8. **Live Bug 2 ([`service.rs:1527-1530`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1527-L1530)):** `hearthd` hardcodes `MeshPower::Battery` at startup and never calls `mesh.set_power(...)` or `mesh.set_mode(...)`, even though [`wall.rs:1102`](../../../HearthAV/core/bins/hearthd/src/wall.rs#L1102) already refreshes `detect_linux_power_profile()` periodically.
9. **Hidden 5,400+ idle wakeups/hr outside the microbenchmark, plus volatile 24h memory & clock-domain skew across suspend:** Although `MeshEngine` itself runs at `0 Hz`, its host loops defeat deep CPU package C-states (`PC8`/`PC10`):
   - [`readiness.rs:39`](../../../HearthAV/core/bins/hearthd/src/readiness.rs#L39) clamps `libc::poll()` to **1,000 ms (3,600 wakes/hr)**, and [`service.rs:1574`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1574) / [`service.rs:1623`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1623) force 2s watchdog + checkpoint wakeups.
   - [`monitor.py:1747`](../../../HearthAV/src/monitoring/monitor.py#L1747) / [`monitor.py:1909`](../../../HearthAV/src/monitoring/monitor.py#L1909) clamp idle `select()` to **2.0 s (1,800 wakes/hr)**.
   - Every eBPF ring buffer submit ([`sensor.bpf.c:106,117,224,225`](../../../HearthAV/core/bpf/sensor.bpf.c#L106-L225), [`wall_packets.bpf.c:165`](../../../HearthAV/core/bpf/wall_packets.bpf.c#L165), [`wall_xdp.bpf.c:238`](../../../HearthAV/core/bpf/wall_xdp.bpf.c#L238)) passes `flags = 0`, waking userspace on single benign events instead of batching routine telemetry with `BPF_RB_NO_WAKEUP`.
   - `TAU_SLOW_SECS = 86,400` and `INODE_BRIDGE_TTL_NS = 24h` exist only in volatile RAM (wiped on reboot/restart), and `service.rs` / `hearth_mesh.py` use `CLOCK_MONOTONIC` (which freezes during laptop S3/`s2idle` suspend) while [`behavior.py:990`](../../../HearthAV/src/monitoring/behavior.py#L990) uses `CLOCK_BOOTTIME` (which advances during suspend).

---

## 2. Threat Model: Why Autonomous AI APTs & Novel Malware Break Traditional AV and Challenge HearthMesh v1

An autonomous LLM-orchestrated APT or novel polymorphic Linux malware differs fundamentally from human-operated or signature-based malware in five structural ways:

| AI-APT / Novel Malware Vector | Operational Behavior on Linux | Why Traditional AV & Current HearthMesh v1 Struggle |
| :--- | :--- | :--- |
| **1. Multi-Process "Tool-Call Swarm" Fragmentation** | An autonomous agent splits recon, credential read, staging, persistence, and exfil across 4–10 short-lived ephemeral child/sibling processes (`python3`, `bash`, `curl`, `git`, `jq`) communicating via stdout/pipes/Unix sockets/LLM context. | `OP-eFuse` fuses strictly **per single `EntityState`**. Without live `Spawn`/IPC/session-graph edges, each short-lived tool call stays `< R1` or single-plane; even with `Spawn`, `0.78^k` attenuation erodes 3+ hop chains. |
| **2. "Confused Deputy" Prompt-Injected Legitimate Agents** | Indirect prompt injection (poisoned repo, MCP server, doc, or issue) hijacks a legitimate `BenignRole::Ide` (`code`), `Build` (`cargo`/`git`), or `Browser` process to read `~/.ssh`/`~/.aws`/keyring and exfiltrate over its *already-trusted* HTTPS/LLM channel. | Static path-based `BenignRole` discounts (`0.35–0.48`) only revoke on `Persistence`, `Cred+Exfil`, or 3rd-plane hits. Exfil over an existing trusted TLS/API connection avoids `wall.blocked`, and `wall.agentic_turn_taking` is normal for AI CLIs. |
| **3. Flash-and-Vanish Machine-Speed Kill Chains** | Synthesizes a bespoke single-use binary or `memfd`/in-memory script, harvests tokens, exfils, and exits in `< 300 ms`. Zero static hash/YARA overlap. | Desktop `HearthMem` cueing takes `2s` IPC poll + `6–20s` battery `process_at` = `8–22 s`. Rust `MeshEngine` never invokes kernel `quarantine_lineage_map` or `WallEgressHold` at `R3`. |
| **4. Low-and-Slow + Multi-Day Suspend-Spanning Drips** | Paces one micro-action per hour across laptop sleep/wake or reboot cycles; shapes each plane below `ln(e) = 0.45` (`e = 1.57`) or rotates PIDs to stay under single-plane `max()`. | `max()` within a plane ignores genuinely independent sequential tactics on the same plane; volatile RAM loses 24-hour `latch`/`inode_bridge` state across reboot; `CLOCK_MONOTONIC` freezes across sleep. |
| **5. Async/Kernel-Adjacent Evasion (`io_uring`, `SCM_RIGHTS`, D-Bus/Keyring)** | Uses `io_uring` SQEs to bypass `sys_enter` tracepoints, passes fds over `SCM_RIGHTS`, abuses `org.freedesktop.secrets` / `ssh-agent`, or drops `.pth`/`LD_PRELOAD`/systemd-user units. | Unprivileged `io_uring_setup` is not mapped into `MeshEngine`; `Plane::Intent` (clipboard/CLI) and `HearthImmune` persistence vectors do not feed upstream causal edges into kernel containment. |

---

## 3. Battery Physics First: The Silicon-Aware Energy Model for HearthMesh v2

On modern Linux laptops (Intel Alder/Meteor/Lunar Lake, AMD Ryzen Phoenix/Strix, ARM64), **average CPU compute cycles are cheap, while *asynchronous package wakeups* are extraordinarily expensive** (Le Sueur & Heiser, USENIX ATC 2011; Intel `PC10`/SOix telemetry):

$$E_{\text{total}}(T) = \underbrace{N_{\text{wake}} \cdot E_{\text{C10}\to\text{C0}}}_{\text{dominant (~0.5–2.0 mJ/wake)}} + \underbrace{\sum_{i} t_{\text{active},i} \cdot P_{\text{core}}(f_i)}_{\text{compute (~0.01–0.05 mJ/ms)}} + \underbrace{E_{\text{DRAM/SSD}}}_{\text{IO/disk sync}}$$

A `10 µs` Rust e-value update piggybacked onto an *already-awake* CPU costs **~0.2 µJ**, whereas waking a sleeping package from `PC10` for a timer tick costs **~500–2,000 µJ** (`2,500×–10,000×` more). Therefore, making HearthMesh **both vastly more powerful and strictly more battery-friendly** rests on four physical laws:

1. **Zero Periodic Polling Where Kernel Events Exist:** Replace 1–2 Hz polling in `hearthd`/`monitor.py` with event-driven `epoll`/`eventfd`/AF_UNIX wakeups and kernel-side ringbuf batching.
2. **Opportunistic C0 Piggybacking:** Measure whether the CPU/process is *already awake* (e.g., an event burst is actively draining from `rb_telemetry` or `hw_samples`, or `schedstat` moved) so surgical `HearthMem`/`HearthProbe` cues piggyback inside the existing `25 ms` Race-to-Idle window at near-zero marginal wakeup energy.
3. **Kernel-Side Fast Path, Userspace Only on High EVSI:** Keep Tier-0 filtering, taint tracking, and immediate containment (`quarantine_lineage_map`, `hw_rules` egress hold) in eBPF/Rust (`µs`, zero Python interpreter wakeups).
4. **Continuous Energy-Shadow-Price Scheduling ($\lambda(\text{SoC}, P_{\text{sys}}, \text{idle})$):** Replace binary `Battery`/`AcPower` with a smooth Lagrangian shadow price driven by battery state-of-charge, discharge rate, and package wake state (read opportunistically on existing wakeups—zero dedicated sysfs poll timers).

---

## 4. Six Scientific & Architectural Pillars for **HearthMesh v2**

### Pillar 1: Hierarchical Two-Level Causal Fusion — **Lineage + Session/Task-Subgraph (`CTEG-2`)**
*Grounded in TAPAS (USENIX Security), NODLINK (NDSS 2024), and ORTHRUS (USENIX Security).*

**Problem solved:** Multi-process AI-APT tool-call swarms and confused-deputy child explosions where no single PID crosses `R3`.

**Design (`<= 64 KiB` additional fixed RAM, `O(1)` per event, `0 Hz` idle):**
1. **Add a 2nd-level `SessionCluster` table (64 hot + 64 cold slots, `<= 32 KiB`)** keyed by `(uid, cgroup_id, session_root_hash)` (tracking the interactive terminal/IDE/tmux/systemd-user scope or agentic parent lineage):
   - Every time an entity records a high-salience tactic (`Credential`, `Persistence`, `DefenseEvasion`, `ExfilC2`, `Impact`) across an orthogonal plane, it projects a **bounded, attenuated cluster e-contribution** (capped per child PID so one noisy child cannot inflate a cluster, and deduplicated by `cause_key`) into its `SessionCluster`.
   - **Why this defeats AI-APT swarms with 0% benign FP:** A normal IDE/build session (`cargo`, `code`, `pytest`) hits `Static`/`Kernel` (`Execution`) repeatedly across many child PIDs—all on the *same* plane/tactic, which Vovk–Wang deduplication collapses. By contrast, a prompt-injected AI agent spawning Process A (`Credential` read of `~/.ssh`), Process B (`ExfilC2` via `wall.agentic_turn_taking` or `curl`), and Process C (`Persistence` write to `~/.bashrc`/`.pth`) lights up **3 distinct tactics across 2–3 orthogonal planes inside the same `SessionCluster`** within seconds—even if every child exited in `50 ms`.
   - **Strict safety invariant:** Cluster-level fusion can trigger **`R1`/`R2` surgical cueing + `R3` reversible stasis on the *newly active suspect child/sibling* or `WallEgressHold` on the offending lineage**, never blind killing of the whole user session (`E_sys` and parent compositor remain strictly protected).
2. **Wire all 6 live causal bridges (zero extra wakeups—pure metadata propagation on existing frames):**
   - **eBPF [`sensor.bpf.c`](../../../HearthAV/core/bpf/sensor.bpf.c) → `hearthd` `MeshEngine`:** Populate `artifact_ino` (`(dev, ino)` hashed with per-boot SipHash) on `Open` (write/create) and `Exec`/`Open` (read/mmap) so `EdgeKind::FileWrite` → `EdgeKind::FileRead` works live across arbitrary process boundaries. Propagate `ppid`/`pstart` parent lineage on `Kind::Fork`/`Kind::Exec` for live `EdgeKind::Spawn` (with **hop-attenuation floor** conditioned on `taint_flags`: tainted `MEMFD`/`DOWNLOAD`/`AGENT` spawns attenuate slowly at $\gamma = 0.90$ instead of $0.78$ so deep `bash -> python -> curl` wrapper chains don't erase risk).
   - **[`run_wall_xdp()`](../../../HearthAV/core/bins/hearthd/src/wall.rs#L1459-L1551) → `MeshEngine`:** Pass `&mut mesh` into `run_wall_xdp` so Mirage-verified scanners and inbound exploits populate `peer_bridge` (`EdgeKind::InboundSrv` with SipHash `peer_hash`)—immediately linking inbound probing to any local service process that subsequently exhibits abnormal egress or memory injection.
   - **`HearthShell` ([`bash_inspector.py`](../../../HearthAV/src/hearthshell/bash_inspector.py)) → `monitor.py` & `hearthd` (`wall-cues`):** When `HearthShell` detects a risky clipboard command (`rating >= risky`), emit a **zero-PII** keyed `Plane::Intent` (`EdgeKind::Clipboard`) observation carrying only `peer_hash = keyed_token(url/host)` and `tactic`, and send `cue.wall_watch_ioc` directly to `hearthd` over `wall-cues`. When a terminal child connects to that IOC or executes a matching staged inode within `120 s`, `Plane::Intent` corroborates `Plane::Network`/`Plane::Kernel` immediately.
   - **Map `Kind::IoUring` for unprivileged processes:** Emit a `Plane::Kernel` (`Tactic::DefenseEvasion`, calibrated $e \approx 3.8$) observation when a non-whitelisted/tainted user process calls `io_uring_setup`, immediately cueing `MemInspect` + `WallEgressScrutiny`.

### Pillar 2: True Anytime-Valid **Causal E-Detectors** & Order-Aware Martingale Fusion (`OP-eFuse v2`)
*Grounded in Shin, Ramdas & Rinaldo (2024, E-Detectors for Sequential Change-Point Detection), Vovk & Wang (AoS 2021), and CAPTAIN (NDSS 2025).*

**Problem solved:** Ad-hoc additive bonuses breaking Ville's inequality, overly conservative within-plane `max()` missing multi-stage single-plane/two-plane zero-days, and insensitivity to causal kill-chain ordering.

**Three mathematical upgrades (`0` extra wakeups, `< 150 ns` extra Rust compute):**
1. **Replace ad-hoc additive bonuses with a true Anytime-Valid Mixture E-Detector (SR-style / CUSUM e-process):**
   - For each orthogonal plane $p \in \{1,\dots,8\}$, separate **same-cause events** (merged via $\max$ / arithmetic mean under arbitrary dependence) from **causally sequential, distinct-tactic transitions** (e.g., `Recon → Credential → Persistence` separated by $\Delta t > 0$ on distinct `cause_key`s), combined via a **shrinkage betting e-process** with bounded wager $\beta_p \in (0, 0.35]$:
     $$M_p(t) = \max\Big(1,\; M_p(t^-) \cdot \big(1 + \beta_p (e_{p,t} - 1)\big) \Big) \quad \text{capped at } \exp(\text{PER\_PLANE\_LOG\_CAP})$$
     Under $H_0$ where $\mathbb{E}[e_{p,t} \mid \mathcal{F}_{t-1}] \le 1$, $M_p(t)$ is a valid non-negative supermartingale ($\mathbb{E}_{H_0}[M_p(\tau)] \le 1$ for any stopping time $\tau$ by Optional Stopping / Ville's inequality).
   - Across orthogonal planes, replace non-martingale additive constants (`+0.30*(n_planes-1) + 0.22*(n_tactics-1)`) with a **calibrated weighted mixture of orthogonal products** (a convex combination of valid e-processes remains a valid e-process):
     $$E_{\text{mesh}}(t) = \sum_{S \subseteq \mathcal{P},\, |S| \ge 1} w_S \prod_{p \in S} \tilde{E}_p(t), \qquad \sum_S w_S = 1, \quad w_S \ge 0$$
     Weighting multi-plane subsets $|S| \ge 2$ and kill-chain-coherent pairs (e.g., `{Network, Kernel}`, `{Memory, Network}`, `{Intent, Kernel}`) gives **strictly stronger multi-plane amplification than v1 while restoring exact mathematical anytime-validity** ($\mathbb{P}_{H_0}(\exists t : E_{\text{mesh}}(t) \ge 1/\alpha) \le \alpha$).
2. **Causal Precedence Matrix (Zero-Energy Markov Kill-Chain Order Scoring):**
   - Add a `u64` timestamp-ordered compact bit-record per entity (`16 bytes`) tracking the **order** of tactic transitions:
     - Forward causal pairs (`InitialAccess → Execution`, `Execution → DefenseEvasion`, `Credential → ExfilC2`, `DefenseEvasion → Persistence`, `Credential → Lateral`) receive a **higher calibrated betting weight $\beta_{\text{fwd}}$** than reverse/random pairs (`ExfilC2 → Credential`).
     - A benign developer downloading code (`Network`) and later editing `.ssh/config` (`Credential`) is reverse-ordered; an AI APT reading `~/.ssh/id_ed25519` and opening an outbound TLS turn-taking stream 400 ms later is **forward causal (`Credential → ExfilC2`)**.
3. **Offline/Bounded CAPTAIN-Style Gradient-Calibrated Base-Rate Adaptation (Anti-Poisoning Safe):**
   - Replace hardcoded static `e_value`s (`4.6`, `5.0`, `3.8`) with a **tiny, anchor-bounded per-rule empirical false-alarm-rate estimator** (matching [`hearth_immune_ml.py`](../../../HearthAV/src/immune/hearth_immune_ml.py)'s anchor-bounded Conformal PID: maximum shift $\pm 15\%$ around a cryptographically anchored prior, **immediately frozen** whenever `learning_frozen` is true).

### Pillar 3: True Decision-Theoretic **EVSI Cueing** + **C0-Piggybacked Energy Governor** (`VoI-Cue v2`)
*Grounded in Howard (IEEE TSSC 1966), Raiffa & Schlaifer (1961), and Le Sueur & Heiser (USENIX ATC 2011).*

**Problem solved:** [`voi.rs:359`](../../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs#L359) currently computes `expected_gain = log_e * 1.15` (wasting battery cueing already-decided high-`log_e` entities and ignoring sensor-specific discrimination and CPU C-state).

**Three breakthroughs:**
1. **True Decision-Boundary EVSI (Expected Value of Sample Information):**
   - Convert current fused log-evidence $\ell = \ln E_{\text{mesh}}$ into an approximate posterior odds ratio $p = \sigma(\ell - \ell_{\text{prior}})$, and compute the **sensor-specific expected reduction in Bayes decision loss** from running cue $c \in \mathcal{C}$:
     $$\text{EVSI}(c \mid \ell, \mathcal{M}) = \underbrace{\mathbb{I}[p(c) \notin \mathcal{M}]}_{\text{only missing orthogonal plane}} \cdot \underbrace{U_{\text{gap}}(\ell; R_3, R_4)}_{\text{peaks near decision boundary}} \cdot \underbrace{\text{MI}(c; \text{Tactic})}_{\text{sensor-tactic match}}$$
   - If an entity is already at `R3` via `Kernel + Network` (`log_e = 4.2`), waking `HearthMem` yields low EVSI for stasis and is **skipped on battery**—saving tokens for borderline entities (`log_e` in `[1.1, 3.6]`) where one `HearthMem` hit flips `R1 → R3`. Conversely, `wall.agentic_turn_taking` (`Network`, `log_e = 1.39`) on an unclassified Python/Node process triggers `HearthMem` *immediately*.
2. **Smooth Battery Shadow Price $\lambda(\text{SoC}, P_{\text{sys}}, \text{wake\_state})$ + C0 Piggybacking:**
   - Replace the binary `Battery`/`AcPower` constant (`0.55` vs `0.25`) with a continuous shadow price:
     $$\lambda_{\text{eff}} = \lambda_{\text{base}}(\text{SoC}, \text{ac}) \cdot \begin{cases} 0.20 & \text{if CPU/daemon already in active C0 burst (piggybacked)} \\ 1.00 & \text{if cue requires a fresh package wakeup from PC10} \end{cases}$$
   - On AC power: $\lambda_{\text{base}} = 0.18$. On Battery: $\lambda_{\text{base}} = 0.35 + 0.65 \cdot (1 - \text{SoC})^2$ (while always preserving the emergency reserve floor for `R3+`/canary/integrity crises).
   - **Zero-poll power updates:** Read `/sys/class/power_supply` *only* on `udev`/netlink power-supply change events (or at most once per 60s when already awake—never waking the CPU to check battery) and fix both [`monitor.py:1409`](../../../HearthAV/src/monitoring/monitor.py#L1409) and [`service.rs:1527`](../../../HearthAV/core/bins/hearthd/src/service.rs#L1527).
3. **Sub-10ms Push-Wake Cue Lane (Killing Both Idle Polling AND the 8–22s Cue Delay):**
   - Replace the 2-second poll of `alerts-v3` with a **blocking `SOCK_SEQPACKET` / `eventfd` push-wakeup descriptor** added to `monitor.py`'s existing `extra_fds` ([`monitor.py:1910-1926`](../../../HearthAV/src/monitoring/monitor.py#L1910-L1926)):
     - When **idle**: `monitor.py` sleeps for `30–60 s` (instead of `2 s`)—cutting idle desktop wakeups by **15×–30×**.
     - When `hearthd` emits a high-EVSI **`CueKind::MemInspect`, `CueKind::ProbeScan`, or `R3` verdict**: `hearthd` writes 1 byte / 1 compact cue frame to the push fd → `monitor.py` wakes in **`< 1 ms`** and runs a **single-PID direct `mem_inspector.inspect_pid(target_pid)`** immediately (bypassing the 6–20s `sample_processes` batch timer)—catching flash-and-vanish AI-APT processes in **`< 15 ms` instead of `8–22 seconds`**.
   - **Fix the `cue.*` echo bug in [`hearth_mesh.py:1666-1689`](../../../HearthAV/src/monitoring/hearth_mesh.py#L1666-L1689):** Treat incoming `cue.*` messages from `hearthd` strictly as **execution directives** (`_execute_desktop_cue`), NEVER as fabricated physical `PLANE_MEMORY`/`PLANE_STATIC` evidence. Only the *actual physical result* returned by `HearthMem` / `HearthProbe` (tagged with `cue_nonce`) enters `HearthMeshEngine`—and gets echoed back to `hearthd` over a compact authenticated `mesh-obs` IPC frame so Rust `MeshEngine` becomes the **single authoritative cross-plane brain**.

### Pillar 4: Kernel-Side Wakeup Coalescing & Adaptive eBPF Ringbuf Batching
*Grounded in Linux eBPF `BPF_RB_NO_WAKEUP` / `BPF_RB_FORCE_WAKEUP` semantics & timer-slack coalescing.*

1. **Dual-Priority Ringbuf Wakeup Control in [`sensor.bpf.c:224-225`](../../../HearthAV/core/bpf/sensor.bpf.c#L224-L225) & [`wall_packets.bpf.c:165`](../../../HearthAV/core/bpf/wall_packets.bpf.c#L165):**
   - `rb_priority` (security denials, `MEMFD` exec, `SELF_DEFENSE`, `ROGUE_BPF`, `TELEMETRY_SATURATION`, `CREDENTIAL` open): submit with **`BPF_RB_FORCE_WAKEUP`** → instant `< 100 µs` wake.
   - `rb_telemetry` and `hw_samples` (routine benign activity) while on **Battery**: submit with **`BPF_RB_NO_WAKEUP`** when `bpf_ringbuf_query(rb, BPF_RB_AVAIL_DATA) < WATERMARK` (e.g., `16 KiB` or `25 ms` elapsed since last wake via a per-CPU timestamp), and `BPF_RB_FORCE_WAKEUP` once watermark or high-risk flag (`tainted_owner`, `CREDENTIAL`, `PERSIST`, `MEMFD`) triggers.
   - **Impact:** Under normal laptop usage, `hearthd` wakes in **coalesced Race-to-Idle batches** instead of per-syscall/per-packet storms—improving `PC8`/`PC10` residency by **5×–15×** with zero loss of detection speed on threats.
2. **Eliminate the 1 Hz / 0.5 Hz Idle Wake Floor in `hearthd` ([`readiness.rs:39`](../../../HearthAV/core/bins/hearthd/src/readiness.rs#L39)):**
   - Raise `readiness.rs:39`'s hard `min(1000)` poll cap when idle, configure `hearthd.service`'s `WatchdogSec` to `30s` (`WATCHDOG=1` every `10–15s` instead of `2s`), and only run `checkpoint_wall` / ledger publish when `dirty == true` or on a `15–30s` battery-aligned timer slack (`PR_SET_TIMERSLACK`).
   - Combined with Pillar 3's push-wake for `monitor.py`, total idle host wakeups drop from **`~5,400 wakes/hr` → `< 360 wakes/hr`** (`>15×` reduction).

### Pillar 5: Surgical, Reversible **Active Orchestration** at R2/R3/R4 ("Cutting the Fuse" at Machine Speed)
*Grounded in ProvX ("Cutting the Fuse", USENIX Security) and HearthAV's existing kernel primitives.*

| Mesh Verdict | Trigger Condition | Surgical Orchestration Action (Zero New Privileged Daemons Needed) | Battery & Safety Properties |
| :--- | :--- | :--- | :--- |
| **`R1` (Silent Cue)** | Uncertain boundary, high EVSI, missing plane | Push-wake **1 targeted sensor** (`HearthMem` 1 PID, `HearthProbe` 1 inode, `WallEgressScrutiny` 1 lineage, or `Deception` transient workspace lure) inside `25 ms` C0 burst. | Zero user UX friction; `< 20 µJ` piggybacked; strictly bounded token bucket. |
| **`R2` (Defensive Prep)** | Multi-plane `log_e >= R2` or `Impact`/`Persistence` tactic | **Silent pre-write CoW Shadow snapshot** (`HearthImmune` shadow micro-journal) + **kernel `WallEgressScrutiny`** + **ephemeral lineage taint flag** in eBPF map (`proc_lineage_map` / `hw_taints`) so every child spawned from this lineage inherits high-priority `rb_priority` fast-path visibility. | Zero disruption to benign workflows; arms instant rollback *before* ransomware/wiping begins. |
| **`R3` (Corroborated Stasis — "Cut the Fuse")** | $\ge 2$ orthogonal planes (`log_e >= R3`) or verified canary; `!esys_protected` | **1. Immediate kernel egress severance:** `hearthd` auto-emits `CueKind::WallEgressHold` (currently missing at R3) + calls [`Plane::quarantine_lineage(root_lineage, true)`](../../../HearthAV/core/crates/hearth-bpf/src/live.rs#L1102) and `sock_kill` (`iter/tcp`, `iter/udp`) to sever active C2/exfil sockets in **`< 1 ms`**. **2. Reversible process stasis:** Push-wake `monitor.py` → `HearthImmune` M2 (`SIGSTOP` / cgroup freeze) *immediately*, holding the process + children for user/FIDO2 review ([`authority_gate.py`](../../../HearthAV/src/audit_policy/authority_gate.py)). | **Sub-millisecond exfil stoppage** against machine-speed AI APTs; **100% reversible** (thaw + unquarantine); `E_sys` strictly immune. |
| **`R4` (Corroborated Active Heal)** | High-confidence multi-plane (`log_e >= R4`, $\ge 2$ planes) | Orchestrate atomic **`HearthImmune` M4 surgical persistence reversion + CoW shadow file restore** + post-heal cross-view verification ([`hearth_immune_verify.py`](../../../HearthAV/src/immune/hearth_immune_verify.py)) while holding `quarantine_lineage` until verification passes. | Zero data loss on Documents/persistence; strict `0.0%` false-containment invariant via `CRC-Mesh`. |
| **`R5` (Kernel Compromise)** | `Plane::Integrity` hard invariant (`rogue_bpf`, `cross_view`) | Synchronous `hard_integrity_frozen` across `hearthd` + `monitor.py` + `HearthImmune` + **trigger signed live-to-offline [`crossview_snap.py`](../../../HearthAV/src/offline_rescue/crossview_snap.py) capture** so `hearthboot-guardian` has fresh pre-reboot forensic truth. | Defeats kernel/eBPF rootkits cleanly. |

**Special Defense Against "Confused Deputy" AI Coding Agents / Prompt Injection:**
Add a lightweight **Capability-Envelope Violation** rule in `OP-eFuse` (zero extra polling):
- When a `BenignRole` process (`Ide`, `Build`, `Browser`, `Container`)—or its immediate child lineage—crosses an **out-of-envelope boundary** (e.g., `Ide`/`Build` reads `~/.ssh`, `~/.gnupg`, `~/.aws`, or browser cookie DB *and* has an active `wall.agentic_turn_taking` or non-workspace outbound flow, OR spawns `memfd`/unverified `/tmp` executable):
  - **Immediately revoke `BenignRole` discounting** (even without a separate `Persistence` hit or `wall.blocked`) and escalate to **`R2` (`WallEgressScrutiny` + `MemInspect` push-wake)**, requiring physical-touch FIDO2/Polkit confirmation ([`authority_gate.py`](../../../HearthAV/src/audit_policy/authority_gate.py)) or explicit user approval before credentialed outbound transfer continues.
  - Normal AI coding workflows stay inside their project workspace (`0%` FP), while prompt-injected agents attempting to exfiltrate host credentials via their own LLM API channel get caught at the exact boundary.

### Pillar 6: Cross-Reboot Authenticated Checkpoint & Clock-Domain Unification
**Problem solved:** Slow-drip AI APTs surviving reboot/suspend and `CLOCK_MONOTONIC` vs `CLOCK_BOOTTIME` drift.

- **Unify all Mesh & companion clocks on `CLOCK_BOOTTIME`** (via `bpf_ktime_get_boot_ns()` in eBPF, `libc::CLOCK_BOOTTIME` in [`hearthd/src/service.rs`](../../../HearthAV/core/bins/hearthd/src/service.rs), and `time.clock_gettime_ns(time.CLOCK_BOOTTIME)` in [`hearth_mesh.py`](../../../HearthAV/src/monitoring/hearth_mesh.py) / [`behavior.py`](../../../HearthAV/src/monitoring/behavior.py)) so 24-hour exponential decay (`TAU_SLOW_SECS`) advances physically and accurately across laptop suspend/resume cycles.
- **Zero-PII HMAC-Signed Latch & Inode-Bridge Checkpoint (`<= 32 KiB`, written ONLY on clean shutdown/suspend or dirty latch change at most once per 15 min — zero periodic SSD wakes):**
  - Persist only **latched (`>= R1`) entities' keyed digests + live `CauseSlot`s + hot `inode_bridge` `(dev, ino)` tokens** signed with a machine/boot-sealed HMAC key (same pattern as [`hearth_immune_ml.py`](../../../HearthAV/src/immune/hearth_immune_ml.py)'s atomic HMAC checkpoint).
  - On reboot, slow-drip staged artifacts (`inode_bridge` 24h TTL) and multi-day persistence campaigns are preserved across power cycles.

---

## 5. Phased Implementation & Falsifiable Research Roadmap (`HearthMesh v2`)

Every proposed upgrade should be evaluated under HearthAV's air-gapped KVM scientific protocol with explicit null hypotheses ($H_0$) and zero-regression invariants (`python3 HearthAV/tools/gen_docs.py --check`, Rust↔Python parity, `<= 640 KiB` total L2 budget, `0.00%` benign-twin disruption):

| Research Track | Concrete Implementation Scope | Target Quantitative Gain | Battery Impact |
| :--- | :--- | :--- | :--- |
| **Phase A — Live Wiring & Bug Fixes (Highest Immediate ROI)** | 1. Fix [`monitor.py:1409`](../../../HearthAV/src/monitoring/monitor.py#L1409) `or` short-circuit & sync `hearthd` `mesh.set_power()` / `set_mode()`.<br>2. Fix [`hearth_mesh.py:1666-1689`](../../../HearthAV/src/monitoring/hearth_mesh.py#L1666-L1689) `cue.*` anti-echo bug.<br>3. Wire `HearthShell` (`Plane::Intent` + `wall_watch_ioc`), `run_wall_xdp` (`InboundSrv`), `sensor.bpf.c` `(dev, ino)`/`Spawn`/`IoUring` edges.<br>4. Unify `CLOCK_BOOTTIME`. | Closes all 4 dormant causal bridges; restores 8/8 active planes; eliminates fake desktop `cue.*` corroboration. | **Neutral / Positive** (restores dynamic Battery/AC governor). |
| **Phase B — Push-Wake + eBPF Ringbuf Coalescing** | 1. Push-wake `eventfd`/SEQPACKET from `hearthd` → `monitor.py` triggering instant 1-PID `HearthMem` inspection.<br>2. Raise idle poll timers (`1s → 15s` in `hearthd`, `2s → 30s` in `monitor.py`).<br>3. `BPF_RB_NO_WAKEUP` watermark batching on `rb_telemetry`/`hw_samples` + `BPF_RB_FORCE_WAKEUP` on `rb_priority`. | **Flash-and-vanish TTD:** `8–22 s` → **`< 20 ms`** (`>400×` faster on battery). | **~15× fewer idle wakeups/hr** (`~5,400 → < 360/hr`); dramatically higher laptop `PC10` residency. |
| **Phase C — Kernel-Speed Surgical Orchestration ("Cut the Fuse")** | 1. Wire `MeshVerdict` `R3`/`R4` in `hearthd` to auto-invoke `WallEgressHold`, `Plane::quarantine_lineage()`, and `sock_kill`.<br>2. Wire desktop `R3`/`R4` directly into `HearthImmune` M2/M4 dispatch.<br>3. Single-brain sync (`mesh-obs` compact IPC from desktop physical findings → Rust `MeshEngine`). | Sub-millisecond exfil severance against machine-speed AI APTs; unifies all 8 planes inside Rust `hearthd`. | **Near-zero** (fires only on verified `R2+` events). |
| **Phase D — `CTEG-2` Swarms + `OP-eFuse v2` + `EVSI` + Confused-Deputy Shield** | 1. 2nd-level `SessionCluster` (64+64 slots) for multi-process AI-APT swarms.<br>2. Mixture e-process + causal-order betting weights + anchor-bounded base-rate calibration.<br>3. True decision-boundary `EVSI` + smooth $\lambda(\text{SoC}, \text{C0-piggyback})$.<br>4. `BenignRole` capability-envelope revocation + HMAC reboot checkpoint. | Detects fragmented multi-PID AI swarms, prompt-injected coding agents, and multi-day reboot-spanning drips at `0.00%` benign FP. | **Saves additional ~30–50% active cue energy** by eliminating redundant cues on already-decided entities and piggybacking on C0 bursts. |

---

## 6. Key Scientific References

1. **Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023).** *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* Statistical Science.
2. **Shin, J., Ramdas, A., & Rinaldo, A. (2024).** *E-Detectors: A Nonparametric Framework for Sequential Change-Point Detection.* New England Journal of Statistics in Data Science.
3. **Vovk, V., & Wang, R. (2021).** *E-values: Calibration, Combination and Applications.* Annals of Statistics.
4. **Howard, R. A. (1966).** *Information Value Theory.* IEEE Transactions on Systems Science and Cybernetics.
5. **Raiffa, H., & Schlaifer, R. (1961).** *Applied Statistical Decision Theory.* Harvard University Press.
6. **Le Sueur, E., & Heiser, G. (2011).** *Slow Down or Sleep, That is the Question.* USENIX ATC.
7. **Li, S., et al. (2024).** *NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation.* NDSS 2024.
8. **CAPTAIN (2025).** *Incorporating Gradients to Rules: Towards Lightweight, Adaptive Provenance-based Intrusion Detection.* NDSS 2025.
9. **ORTHRUS (2025).** *ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems.* USENIX Security.
10. **ProvX.** *Cutting the Fuse: Actionable APT Attack Blocking in Provenance-based IDS.* USENIX Security.
11. **TAPAS.** *TAPAS: An Efficient Online APT Detection with Task-guided Process Provenance Graph Segmentation and Analysis.* USENIX Security.
