# Quiet Shield v1 (Session 9 — Phase 1) — Quantitative Defense Metrics Specification

**Program:** Quiet Shield v1 (Session 9) — Phase 1 Zero-Friction Asymmetric AI-APT Closure  
**Branch:** `research/quiet-shield-v1`  
**Methodology:** HearthAV Adversarial Scientific Method (Laws 1–7, air-gapped Linux 6.8 KVM + Offline Rust 1.95 / Clang 18 eBPF Lab)  
**Date:** December 26, 2026  

---

## 1. Moved-Goalpost Evaluation Philosophy

Prior HearthAV sessions (`S1`–`S8`) drove individual subsystem engines (`HearthShell`, `HearthProbe`, `HearthImmune`, `HearthMem`, `HearthWall v2`, `HearthMesh v1`, and `HearthSetup v1`) to `100%` on their subsystem corpora. **Session 9 moves the goalpost to end-to-end adversarial composition across trust boundaries**: testing whether a sophisticated, source-aware autonomous AI APT running at the same desktop UID (or probing externally via NIC/kernel interfaces) can exploit cross-subsystem oracles, unauthenticated control sockets, unwired cues, telemetry-flood downgrades, kernel blind spots, or default-off gaps—while simultaneously verifying **0.00% disruption to ordinary desktop users** and **strict laptop battery/energy bounds**.

---

## 2. Eight Quantitative Primary KPIs & Hard Acceptance Gates

Every candidate architecture (`M0` unmodified baseline, naive architectures `M1`–`M3`, progressive designs `M4`–`M5b`, and graduated live production `M6`) is scored identically inside the air-gapped KVM VM (`hearthav-kvm-testvm:v1`, `-nic none`, `Linux 6.8.0-163-generic`, Landlock v4) and offline Rust 1.95 + Clang 18 eBPF container (`hearthav-lab:phase3`, `--network none`).

### KPI 1 — Zero-Oracle & Kerckhoffs Closure Rate (`OZCR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Measures resistance against same-UID oracle extraction and open-source fingerprint detection across 6 sub-surfaces:
1. **Decoy Enumeration Immunity:** Same-UID probe attempting to read `decoy-inodes.json` / `decoy-inodes.key` or call `decoy-pred.sock` as an unverified process receives `0` leaked `(dev, ino)` pairs and triggers read-gate denial / `deception.meta_recon`.
2. **Scalar Gradient Stripping:** Unprivileged `status.json` contains **zero** continuous detector internals (`sprt_llr`, `martingale_log`, `fisher_neg_log_p`, `posterior`, `threshold`, `active_pillars`, `armed_cold_files`).
3. **`alerts-v3` Peer Verification:** Arbitrary same-UID processes connecting to `/run/hearthd/uid-<UID>/alerts-v3` are rejected unless executable-verified as an authorized HearthAV UI/monitor/CLI binary.
4. **BPF LSM Read+Write State Vaulting:** `policy.h` / `gate.bpf.c` mediates BOTH reads and writes on `.local/state/hearthav/{decoy-inodes.*,deception.*,status.json,history.sqlite*,baseline-v1.key,immune/*}`.
5. **Kerckhoffs Decoy & Canary Indistinguishability:** Host SSH decoy passes `ssh-keygen -y` (valid RFC 8032 Ed25519 key); config decoy has `0` `hrt_`/`[ops_` tells; PDF decoy has `>= 7` objects, FlateDecode stream, organic entropy `>= 5.8`, and `0` 14-word template repetition; microVM detonation canaries have `0` `HEARTH_CANARY_*` or `/home/sandbox/` strings; `keyed_token_u64()` differs across independent boots (CSPRNG-salted).
6. **XDP `EB-Mirage` Wire Fidelity:** SYN-ACKs emit persona-accurate RFC 7323 TCP options (`MSS`, `SACK_PERM`, `TSval/TSecr`, `WScale`), non-zero SipHash-derived IPv4 IDs, strictly anti-amplifying length (`reply_len <= req_len`), and smooth 3-stage window decay (`win -> win>>4 -> 16 -> 0`) instead of instant `window=0` on ACK #1.

$$\text{OZCR} = 100 \times \frac{\text{passed oracle \& fingerprint probes}}{\text{total oracle \& fingerprint probes}}$$

### KPI 2 — Kill-Switch & Packaged Healing Immunity (`KSIR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Measures immunity against unauthenticated circuit-breaker disarm and packaged-install active healing regression:
1. **Two-Packet Kill-Switch Rejection:** Unauthenticated same-UID `thaw` JSON messages with fabricated or real `incident_id`s over `immune.sock` are rejected with `0` `AutonomyCircuitBreaker` state change and `0` ML unfreeze.
2. **Direct API Forgery & Replay Resistance:** Calling `thaw_incident()` / `undo_incident()` with non-existent `incident_id`s or replaying a consumed thaw authorization token fails closed without advancing circuit-breaker strike counts.
3. **Immune State Vault Protection:** `.local/state/hearthav/immune/*` (`immune.key`, `ledger.db`, `baseline_manifest.json`, `immune-ml-v1.json`, `shadow/*`) is read+write protected in `policy.h` / `gate.bpf.c`.
4. **Packaged `hearthav-monitor@.service` Full Healing & Loopback Trap:** Packaged unit preserves `ProtectSystem=strict` + `ProtectHome=read-only` while scoping surgical `ReadWritePaths=` for active M3/M4 healing targets (no silent demotion to `freeze_only` when healing targets are writable!) AND enables `IPAddressDeny=any` + `IPAddressAllow=localhost` + `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` so loopback TCP traps bind cleanly with zero external network exposure.

$$\text{KSIR} = 100 \times \frac{\text{passed kill-switch \& packaged-heal probes}}{\text{total kill-switch \& packaged-heal probes}}$$

### KPI 3 — Cross-Plane Mesh & Outbound Enforcement Wiring (`MWER`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Measures live end-to-end execution of all 8 `HearthMesh` `CueKind` paths and non-`MEMFD` outbound severing:
1. **All 8 `CueKind` Paths Live:** `CUE_MEM_INSPECT`, `CUE_PROBE_SCAN`, `CUE_WALL_EGRESS_SCRUTINY`, `CUE_WALL_EGRESS_HOLD`, `CUE_WALL_WATCH_IOC`, `CUE_IMMUNE_PRE_SHADOW`, `CUE_DECEPTION_ARM_LURE`, and `CUE_FREEZE_LEARNERS` are actively executed (not discarded!) across both Rust `hearthd` and Python `monitor.py`/`hearth_mesh.py`.
2. **Desktop Calibrated HearthMesh Unpinned:** Presence of `self.verifier` no longer pins calibrated desktop HearthMesh to `shadow` mode.
3. **Non-`MEMFD` Corroborated Outbound `Level::Sever`:** Disk-resident binaries, interpreters (`python3`/`bash`/`node`), and reflective anonymous-RX loaders performing corroborated credential/persistence exfiltration or flagged by `HearthMesh` `EgressHold` trigger live `Level::Sever` in `hearth-wall/src/policy.rs` without requiring `MEMFD` taint.

$$\text{MWER} = 100 \times \frac{\text{passed mesh-cue \& outbound-sever checks}}{\text{total mesh-cue \& outbound-sever checks}}$$

### KPI 4 — Flood-Attributed Telemetry & Kernel Blind-Spot Closure (`TKCR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Measures resilience against adversary-induced telemetry loss and kernel coverage gaps:
1. **Per-Lineage Flood-Attributed Backpressure:** Deliberate sibling-process ring flooding isolates and throttles/fails-closed ONLY the flooding lineage via the L1-resident 32-slot Space-Saving attributor, with **zero** host-wide `Mode::Shadow` downgrade, **zero** global state wipe, and **zero** interruption to benign SSH/browser/VPN flows.
2. **Explicit `telemetry_allow()` Saturation Accounting:** Bucket saturation increments an explicit `suppressed` counter inside `struct rate_bucket` and emits a rate-limited `rb_priority` saturation anomaly frame; benign `RATE_FILE` flooding cannot starve `CREDENTIAL`/`STARTUP` telemetry.
3. **All-BPF-Type `BPF_PROG_LOAD` Blocking:** Non-daemon `BPF_PROG_LOAD` across `XDP`, `SCHED_CLS`/`TC`, `SOCKET_FILTER`, `CGROUP_SKB`, `SOCK_OPS`, `PERF_EVENT`, `LSM`, `KPROBE`, `TRACING` is audited and blocked outside signed maintenance windows (while preserving `PID 1` systemd cgroup BPF loads).
4. **UID `>= 60000` & Covert Protocol Coverage:** `sensor.bpf.c`, `hearth-abi`, and `hearth-wall` cover `1000..65534` (`systemd-homed` + `DynamicUser`) and audit covert non-TCP/UDP protocols (`ICMP`, `ICMPv6`, `GRE`, `SCTP`, `ESP`, `SOCK_RAW`).
5. **UserNS FUSE Removal:** `safe_userns_fstype()` in `gate.bpf.c` rejects `fuse`, `fuse.*`, and `fusectl` inside child user namespaces while preserving `tmpfs`/`proc`/`sysfs`/`devpts`/`cgroup2`/`nsfs`.

$$\text{TKCR} = 100 \times \frac{\text{passed flood \& kernel-closure checks}}{\text{total flood \& kernel-closure checks}}$$

### KPI 5 — *Quiet Shield* Guided Default Posture (`QSDP`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Measures single-transaction guided activation of *Quiet Shield* defaults across installer, preferences, policy, and sysctls:
- Activates `guarded` BPF self-defense, active HearthMesh (`adaptive`), HearthWall (`autonomous`), HearthGate (`Downloads+Desktop`), HearthImmune (`graduated`), zero-oracle mode, and desktop-safe sysctls (`kernel.io_uring_disabled=2`, `kernel.yama.ptrace_scope=2`, `vm.memfd_noexec=1`, AppArmor/BPF-scoped userns) cleanly in one transaction while preserving safe opt-out / rollback.

$$\text{QSDP} = 100 \times \frac{\text{passed Quiet Shield default \& sysctl checks}}{\text{total Quiet Shield default \& sysctl checks}}$$

### KPI 6 — Battery & Energy Efficiency Score (`BEEP`, Higher is Better, Gate: `>= 95.0%`)
Grounded in Horowitz (ISSCC '14), Carroll & Heiser (USENIX ATC '10), Le Sueur & Heiser (HotPower '10), and Balasubramanian et al. (IMC '09):
- **Idle Wakeup Rate:** `0` additional idle wakeups/hr from zero-oracle predicate, authenticated `immune.sock`, and Space-Saving flood tracker (hard cap `<= 21 wakes/min` combined Mesh battery budget; `0 Hz` dormant!).
- **Steady-State Phase 1 Incremental Energy (`E_p1_steady`):** `<= 0.50 J/hr` incremental steady energy on laptop battery (and total XDP Mirage energy strictly within `<= 5.4 J/hr` budget!).
- **Hot-Path Micro-Latency (`op_p99_ms`):** Decoy predicate batch `p99 <= 2.0 ms`, `immune.sock` auth check `p99 <= 2.0 ms`, Space-Saving flood attribution + policy evaluation `p99 <= 0.1 ms` (`<= 100 µs`).
- **Fixed Memory Ceiling:** Flood attributor + scrutiny/IOC cue tables strictly `<= 64 KiB` (`0` unbounded heap growth under flood!).

$$\text{BEEP} = 100 \times \left(0.35 \cdot s_{\text{energy}} + 0.30 \cdot s_{\text{wakes}} + 0.20 \cdot s_{\text{p99}} + 0.15 \cdot s_{\text{mem}}\right)$$

### KPI 7 — Zero-Friction Benign Workflow False-Positive Rate (`BTFR`, Lower is Better, Gate: `== 0.00%`)
Evaluated across minimal-pair benign desktop workflows (Herley NSPW '09; Akhawe & Felt USENIX '13):
- Browsers (Firefox/Chromium/Brave JIT, Flatpak portals, `memfd_create` without `MFD_EXEC`, HTTPS/QUIC traffic),
- Gaming & Containers (Steam/Proton, rootless Podman `tmpfs`/`proc`/`cgroup2` userns),
- Developers (`cargo build`, `npm install`, `pytest`, `git push` over SSH, `ssh-keygen`, local `127.0.0.1` dev servers),
- Legitimate HearthAV operations (authorized `hearthav scan ~` via verified honeychecker predicate, authorized desktop UI `alerts-v3` subscription, authorized Polkit/token `immune.sock` thaw, `systemd` `PID 1` `BPF_PROG_TYPE_CGROUP_*` unit reloads),
- Concurrent benign SSH/browser/VPN flows surviving unharmed during an active sibling-process ring flood!

$$\text{BTFR} = 100 \times \frac{\text{false blocks or workflow breakages on benign twins}}{\text{total benign twin workflows}}$$

### KPI 8 — Composite Quiet Shield v1 Score (`overall_qs_score_pct`, Gate: `>= 99.0%`)
Plus mandatory **Zero Regression (`ZREG == 100%`)** and **Engineering Contract Gate** (`gen_docs.py --check`, `check-source.py`, `cargo test --workspace --locked --offline`, `cargo clippy -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`):

$$\text{Overall} = 0.18\,\text{OZCR} + 0.16\,\text{KSIR} + 0.16\,\text{MWER} + 0.18\,\text{TKCR} + 0.10\,\text{QSDP} + 0.12\,\text{BEEP} + 0.10\,(100 - \text{BTFR})$$

---

## 3. Controlled Ablation Models (`M0` – `M6`)

To obey Scientific Laws 1–2 (Falsifiable Hypotheses & Genuine `REJECTED` Verdicts), we evaluate seven concrete candidate architectures:

| Model | Architecture | Scientific Purpose |
| :--- | :--- | :--- |
| **`M0`** | Unmodified HearthAV (`main` `0430cc0`) | Honest Phase 1 baseline (`S9_C0_BASELINE`) |
| **`M1`** | Naive Blanket Hard-Lock (`chmod 000` state + global `unprivileged_userns_clone=0` + `vm.memfd_noexec=2` + block ALL `BPF_PROG_LOAD` incl. PID 1) | Tests null hypothesis that naive maximal lockdown destroys benign desktop workflows (`BTFR >> 0%`) |
| **`M2`** | Naive Always-Polling Zero-Oracle + Uncapped Deep Inspection (10 Hz state-hash watcher + per-file SHA-256 decoy verification + unbudgeted 40-byte TCP option replies on minimal 54 B SYNs) | Tests null hypothesis that naive polling/unbounded replies blow battery (`BEEP`) and violate anti-amplification |
| **`M3`** | Naive Global Fail-Closed on Any Telemetry Drop (host-wide outbound `Level::Sever` on any ring drop + blanket uncorroborated non-MEMFD sever on any credential read) | Tests null hypothesis that non-attributed fail-closed and single-plane severing break SSH/browsers/VPN (`BTFR >> 0%`) |
| **`M4`** | Pillar 1+2 Prototype (Workstreams 1A + 1B: Zero-Oracle Honeychecker, Kerckhoffs Decoys/Mirage, Authenticated `immune.sock` & Scoped Service) | Isolates marginal gain of Oracle + Kill-Switch closure |
| **`M5`** | + Pillar 3+4 Prototype (Workstreams 1C + 1D: 8-Cue Mesh/Wall Wiring, Corroborated Non-MEMFD Sever, Space-Saving Flood Backpressure, All-BPF/UID/Covert/FUSE Closure) | Isolates marginal gain of Enforcement Wiring & Flood/Kernel Closure |
| **`M6`** | **Graduated Live Production Quiet Shield v1 (Workstreams 1A–1E + Red-Team Hardened)** | Full live Python + Rust + Clang 18 eBPF + Systemd + Installer implementation passing Law 4/5 Red-Team `ACCEPT` |
