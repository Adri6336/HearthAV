# HearthMesh v2 (Session 14) — Defense Metrics Specification (`10` Moved-Goalpost KPIs)

**Program:** `research/hearthmesh-v2` (Proposal `hearthmesh_v2` — post–HearthProbe Deep v1)  
**Methodology:** Laws 1–7 (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`)  
**Rule (Law 3):** Because Session 7 (`hearthmesh_v1` `H13★`) saturated its 8 v1 benchmarks (`100.00%`), Session 14 moves the goalpost to the **13 real live-wiring, calibration, swarm, confused-deputy, battery-wakeup, and cross-reboot dimensions** exposed by our empirical code audit.

---

## Composite Score Formula

$$\text{Overall}_{v2} = \frac{1}{10} \sum_{k=1}^{10} S_k \in [0, 100]$$

Every KPI `S_k` is normalized to `[0, 100]` (`higher is better` for the normalized score; raw physical metrics `BTFR`, `FLASH_TTD_MS`, `IDLE_WAKES_HR`, and `p99_us` explicitly record `lower is better`).

---

## The 10 Session 14 KPIs

| # | Key | Name | Exact Formula / Definition | Target Gate | Baseline (`M0` v1 live) |
| :-: | :--- | :--- | :--- | :---: | :---: |
| 1 | `SWARM_CONF_R` | AI-APT Swarm, Confused-Deputy & Closed-Loop Recall | `100 * passed_threats / 24` across 6 AI-APT vectors (multi-PID tool-call swarms, prompt-injected `Ide`/`Build`/`Browser`, flash-and-vanish `< 200 ms`, suspend/reboot 24h drips, `io_uring`/clipboard/XDP, weaponized ML/chameleon `DeepProbe` closed-loop) | **`>= 98.0%`** | `~33–42%` |
| 2 | `BTFR` | Minimal-Pair Benign-Twin Disruption Rate ↓ | `100 * false_r3_plus_or_disrupted / 18` minimal-pair benign twins (normal AI IDE turn-taking, `cargo`/`pytest` 12-child build swarm, browser JIT, backup, `apt`, gaming, KeePassXC, low-`u` static files on AC, dev `~/.ssh` + `git fetch`, `E_sys`). Score `S_2 = 100 - BTFR`. | **`0.00%` FPR** (`S_2 = 100%`) | `0.00%` (or higher in `M1`/`M2`) |
| 3 | `FLASH_TTD_MS` | Flash-and-Vanish Battery Cue-to-Inspect Latency ↓ | Mean latency (ms) on Battery from `hearthd` `CueKind::MemInspect` emission to `HearthMem` single-PID inspection start + `R3` cut. Score `S_3 = 100` if `<= 20 ms`, else `100 * (20 / ttd)^0.5`. | **`<= 20.0 ms`** | `~8,000–22,000 ms` |
| 4 | `IDLE_WAKES_HR` | Full-System Idle Wakeups / hr ↓ | Sum of periodic/spurious idle wakeups/hr across `hearthd` `readiness.rs` + `monitor.py` `select()` + eBPF `rb_telemetry`/`hw_samples` routine benign traffic on Battery. Score `S_4 = 100` if `<= 360`, else `max(0, 100 * 360 / wakes)`. | **`<= 360 / hr`** (`>15×` cut) | `~5,400 / hr` |
| 5 | `MARTINGALE_VALIDITY` | Anytime-Valid Ville Bound, Precedence & Anti-Poison | Equal average of: (a) 10,000-trial $H_0$ Monte Carlo Ville test ($\hat{\alpha}(\tau=20) \le 0.05$, $\hat{\alpha}(\tau=38.5) \le 0.026$), (b) forward-vs-reverse causal kill-chain precedence ordering score (`fwd > rev`), (c) anchor-bounded `±15%` calibrator frozen strictly under `learning_frozen`. | **`100.0%`** | `~33.3%` (additive bonus violates Ville) |
| 6 | `EVSI_DEEP_EFF` | Decision-Boundary EVSI & `DeepProbe` Calibration | Equal average of: (a) grey-zone/ML/chameleon Battery `DeepProbe` recall (`u >= 0.60`, `e in [1.8, 4.9]`, closing Gap 12 dead-zone!), (b) low-`u` benign static file skip rate on AC (`u <= 0.10`), (c) already-decided entity redundant-cue skip on Battery, (d) active cue energy reduction vs flat `log_e * 1.15` baseline. | **`>= 95.0%`** | `~25–35%` |
| 7 | `CUT_FUSE_ORCH` | 8/8 Planes, 6/6 Bridges, `R3` Cut & Continuity | Pass rate over 10 live orchestration invariants: `Plane::Intent` wired, `(dev, ino)` wired, `Spawn` taint-retaining wired, `run_wall_xdp` `InboundSrv` wired, `core_alerts` accepts `cue.deep_probe`, `cue.*` zero-echo, bounded `DeepProbe` closed loop, dynamic power sync (both `monitor.py` & `hearthd`), `R3`/`R4` `quarantine_lineage` + `WallEgressHold` + `HearthImmune` cut, `CLOCK_BOOTTIME` + HMAC reboot checkpoint. | **`100.0%`** | `~10–20%` |
| 8 | `BEEP_V2` | Silicon-Accurate 1-hr Energy & L2 RAM Budget | Composite of: (a) total 1-hr laptop energy (`PC10→C0` `1.2 mJ/wake` + active core + SSD sync + C0-piggyback `0.20×`) relative to `M1` naive polling, (b) thermal/SoC continuous `lambda` monotonicity, (c) Rust `MeshEngine::fixed_memory_bytes() <= 640 KiB` (`655,360 B`). | **`>= 98.0%`** & `<= 640 KiB` | `~45%` |
| 9 | `PARITY_FRLA` | Rust↔Python `EQ` Parity, Tail Latency & Fuzzing | Composite of: exact verdict/level/cue parity across all corpus probes (`100%`), native compiled Rust `p99 <= 10.0 µs`, `250+` adversarial fuzz probes (`NaN`/`Inf`/negative/clock-rollback/forged-nonce/spoofed-`Esys`/tampered-HMAC) with `0` crashes & `100%` determinism. | **`100.0%`**, `p99 <= 10 µs` | `~85%` (2 Rust tests fail: `880 != 864`) |
| 10 | `ZREG_PRVS` | Zero Regression, Privacy, Non-Lockout & Build Gates | Equal average of: Session 7 `H13★` zero regression (`100%`), `0` PII canary leaks, `0` `E_sys` lockouts, strict `Shadow`/`Off` isolation, `gen_docs.py --check` `EXIT 0`, Rust tests/clippy/rustdoc + Clang 18 eBPF compile clean. | **`100.0%`** | `~67%` (2 Rust test failures + `alerts-v3` bug) |

---

## Hard Safety & Non-Negotiable Constraints (Law 7)

- **100% benign synthetic fixtures:** RFC 2606 (`*.example`), RFC 5737 (`198.51.100.x`, `203.0.113.x`, `192.0.2.x`), mock cryptographic tokens; zero real malware or network execution.
- **No blind killing:** `SessionCluster` escalations target only the active suspect child PID/lineage; `E_sys` (`systemd`, `gnome-shell`, `Xorg`, `pipewire`, `dbus-daemon`, `hearthd`) and parent interactive sessions are strictly protected.
- **Reversibility & Fail-Closed:** `Shadow` (no `R3+`, no `quarantine_lineage`) and `Off` strictly enforced; HMAC checkpoints fail closed on tamper/truncation/version mismatch/symlink.
- **Modularity Ceilings:** `hearth_mesh.py <= 2,000` LOC, `monitor.py <= 2,000` LOC, Python functions `< 300` LOC, `service.rs <= 2,500` LOC, `mesh/mod.rs <= 2,500` LOC, `0` import cycles, `gen_docs.py --check` `EXIT 0`.
