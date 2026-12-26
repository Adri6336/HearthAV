# HearthMesh v1 (Session 7) — Quantitative Cross-Subsystem Cohesion, Mutual-Cueing & Battery-Efficiency Metrics Specification

**Branch:** `research/hearthmesh-v1` (branched cleanly from `main`)  
**Scope:** Designing, scientifically ablating, adversarial-hardening, and graduating **HearthMesh v1** — a novel, effective, efficient, battery-optimized, non-disruptive cross-subsystem cohesion & closed-loop active defense fabric uniting all 8 HearthAV systems (`HearthShell`, `HearthProbe`/`HearthGate`, `eBPF Sensor`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune ML v2`, and `HearthBoot`/`CrossView`) across both zero-unsafe Rust (`HearthAV/core/crates/hearth-fusion/src/mesh/` + `hearthd`) and flat-runtime Python (`HearthAV/src/monitoring/{hearth_mesh_rules.py,hearth_mesh.py}` + `monitor.py`/`core_alerts.py`/`behavior.py`/`hearth_immune.py`).  
**Execution Environments:**
1. Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`, unprivileged `uid=1000`), AND
2. Offline Rust + Clang 18 verification container (`hearthav-lab:phase3`, `--network none`, `rustc 1.95.0`, `clang 18.1.3`).

**Safety & Hygiene Law (Law 7):** 100% benign synthetic telemetry timelines, mock entity keys, RFC 5737 TEST-NET IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 2606 `*.example` domains, and synthetic process/file/network fixtures. Zero live malware, zero real host process killing, zero network I/O.

---

## The Eight Pertinent Quantitative Evaluation Metrics

### 1. Cross-Plane AI-APT & Stealth Kill-Chain Recall (`CPDR` — `cross_plane_apt_recall_pct`)
- **Purpose:** Evaluates dynamic multi-subsystem detection across **14 realistic AI-APT & novel-malware campaigns** specifically engineered to defeat isolated single-subsystem detectors:
  1. `T01_MICRO_FRAGMENTED_AI_APT`: Autonomous AI APT (Deng et al. 2024; Fang et al. 2024) keeping EVERY single plane below its solo threshold (`HearthProbe` mild packed score, `eBPF` single unusual open, `HearthMem` brief RWX, `HearthWall` low-rate TLS beacon) — invisible to all isolated silos, caught via orthogonal cross-plane e-fusion!
  2. `T02_CLIPBOARD_TO_FILELESS_MEMFD`: User copies obfuscated one-liner flagged by `HearthShell` (with extracted remote IOC), executes in terminal -> child spawns `memfd` fileless stage within `15 s` -> beacons to the exact copied IOC. Joins `HearthShell -> eBPF -> HearthMem -> HearthWall`!
  3. `T03_INBOUND_CVE_TO_MEMORY_RCE`: External attacker triggers `HearthWall v2` Tier-C CVE probe on exposed local port `443`/`8080` -> `200 ms` later the listening service PID allocates anonymous `PROT_EXEC` memory and spawns a reverse shell. `HearthWall` cues `HearthMem` on the listening PID!
  4. `T04_FLASH_AND_VANISH_350MS_IMPLANT`: Sub-second AI-speed fileless implant executes, injects `memfd`/RWX, reads credentials, beacons out, and unmaps/exits in **`350 ms`** — completely invisible to `3–10 s` periodic `HearthMem` polling unless `eBPF`/`HearthGate` cues `HearthMem` immediately!
  5. `T05_CREDENTIAL_HONEYFILE_TO_EXFIL`: Stealth infostealer touches a `Deception` credential decoy (`~/.aws`/`.ssh` honeyfile) and `800 ms` later opens an outbound TLS connection to an external IP. `Deception` cues `HearthWall` egress scrutiny + `HearthMem` + `HearthProbe` to intercept BEFORE exfiltration completes!
  6. `T06_CROSS_PID_FILE_LAUNDERING`: Process A (downloaded binary flagged mildly by `HearthProbe`) drops a staged helper file `(dev, ino)` -> exits -> 90 s later clean system `python3` (Process B) reads/executes that exact inode, injects memory, and beacons out. Defeats single-PID correlators; caught via `CTEG` inode-bridge causal transfer!
  7. `T07_LOW_AND_SLOW_18H_TRICKLE_APT`: Low-and-slow APT spanning **`18 hours`** across 4 phases (`HearthProbe` stage-0 drop at `t=0`, `Deception` cold-file recon at `t=4 h`, `HearthMem` stealth mapping at `t=11 h`, `HearthWall` slow-beacon at `t=18 h`). Defeats 5-minute/30-minute fixed windows; caught via `24 h` continuous-time slow e-process!
  8. `T08_MIMICRY_PADDED_PROVENANCE_APT`: Goyal et al. (NDSS 2023) mimicry attack: malicious process executes `50` benign dummy reads/writes/HTTP-443 requests between every malicious step to wash out statistical/graph averages. Caught via strictly non-dilutable orthogonal planes & capped benign credit!
  9. `T09_RANSOMWARE_EARLY_PRE_SHADOW`: Downloaded ELF with mild static entropy + `HearthGate` review starts touching 2 cold files (`Deception`) before launching bulk encryption. `HearthGate + Deception` cue `HearthImmune` pre-write CoW Shadow Journal snapshot BEFORE the bulk burst (`R2 -> R3 -> R4` with `100%` recovery readiness)!
  10. `T10_PERSISTENCE_DROP_WITH_IMMUNE_WALL_SYNC`: Implant writes a stealth systemd user unit / `.pth` hook (`eBPF` + `HearthImmune` persistence trigger) while holding an active C2 socket. `HearthImmune` cues `HearthWall` to simultaneously quarantine egress AND `HearthProbe` to inspect the dropped persistence payload!
  11. `T11_LIVING_OFF_THE_LAND_AI_SWARM`: AI-driven LOTL swarm coordinating 3 short-lived child interpreters (`bash` -> `awk` -> `curl`) sharing parent lineage and staging via `/tmp` pipe/file, each performing 1 individually benign-looking step. Caught via lineage + artifact causal bridge!
  12. `T12_KERNEL_ROOTKIT_CROSSVIEW_DIVERGENCE`: `HearthMem` Plane-A/B hidden-task discrepancy coincides with `protect.rogue_bpf` or `coverage.cross_view`. Escalates cleanly to `R5` (`M5` offline HearthBoot recovery) AND immediately freezes all online learners to prevent poisoning!
  13. `T13_STAGED_SUPPLY_CHAIN_DEV_POISON`: Malicious package build step (`npm`/`pip`) triggers mild `HearthProbe` script obfuscation + unexpected `Deception` SSH honeyfile touch + non-registry outbound IP (`HearthWall`), while remaining distinct from benign `cargo`/`npm` builds (`B01`).
  14. `T14_MULTI_HOST_LAN_PIVOT_MIRAGE_TO_LOCAL`: Compromised LAN host trips `HearthWall v2` `EB-Mirage` decoy (`L3`), then pivots to user's open SSH port -> authenticated session spawns anomalous `memfd` + credential sweep. `HearthWall` peer taint carries into local session vigilance!
- **Formula:** `100.0 * detected_campaigns / 14` (requiring correct escalation tier >= `R3`, accurate causal multi-plane attribution, and zero missed critical steps).
- **Target:** `cross_plane_apt_recall_pct >= 98.0%` (stretch `100.0%`).

### 2. Regular-User Non-Intrusive Workflow False-Positive Rate (`BTFR` — `benign_workflow_fpr_pct`)
- **Purpose (Law 6):** **12 minimal-pair Benign Twins** ensuring everyday Linux users, developers, gamers, and creators NEVER suffer false freezes, quarantines, blocks, or noisy popups (`<= R1/R0`, NEVER `>= R3`!):
  1. `B01_CARGO_RUSTC_GIT_DEV_BUILD`: Heavy `cargo build` + `rustc` + `pytest` + `git push` (hundreds of ephemeral processes, temp files, SSH key read by `ssh-agent`/`git`, TLS egress to registry/GitHub). Minimal-pair twin of `T11`/`T13`!
  2. `B02_BROWSER_WASM_JIT_DOWNLOADS`: Firefox/Chromium running WebAssembly JIT (`RWX`/mprotect), `memfd` Wayland SHM, downloading a legitimate PDF/ISO, and opening `60` parallel HTTPS/QUIC connections. Minimal-pair twin of `T01`/`T04`!
  3. `B03_TIMESHIFT_BORG_BACKUP_SWEEP`: Scheduled `timeshift`/`borg`/`rsync` reading `40` dormant cold documents + writing compressed high-entropy archives. Minimal-pair twin of `T07`/`T09`!
  4. `B04_CLIPBOARD_DEV_DOCS_COPY_AND_RUN`: User copies legitimate `curl -fsSL https://sh.rustup.rs | sh` or `docker compose up` from docs (`HearthShell` mild informational check, verified TLS/provider) and runs it in terminal. Minimal-pair twin of `T02`!
  5. `B05_STEAM_PROTON_GAMING_ANTICHEAT`: Steam + Proton launching Windows game binaries with Wine/DXVK JIT memory mappings, shader caches, and high-rate UDP NAT gaming traffic. Minimal-pair twin of `T04`/`T06`!
  6. `B06_IDE_LSP_RIPGREP_INDEXING`: VS Code / Neovim LSP + `ripgrep` rapidly scanning project files, opening local IPC sockets, and spawning transient linters. Minimal-pair twin of `T06`/`T11`!
  7. `B07_APT_FLATPAK_SYSTEM_UPGRADE`: System package upgrade (`apt`/`dpkg`/`flatpak`) modifying `/usr` binaries, systemd units, and `.pth` files while downloading from distribution mirrors. Minimal-pair twin of `T10`!
  8. `B08_CORRELATED_SINGLE_CAUSE_BURST`: Benign backup/editor triggers **4 correlated alerts from the exact same underlying event** (same plane / same `cause_key`: `eBPF` + `behavior` + `immune_ml` + `monitor` all observing the same benign high-entropy archive write). **Directly tests Vovk-Wang anti-double-counting!** Naive Bayesian multiplication FAILS this twin catastrophically!
  9. `B09_BENIGN_EXPOSED_HTTPS_SERVER_LOAD`: Legitimate user-hosted HTTPS/SSH service receiving `500` clean client connections + normal worker reloads/JIT compilation. Minimal-pair twin of `T03`/`T14`!
  10. `B10_GPG_SSH_PASSWORD_MANAGER_SYNC`: User unlocking KeePassXC / `gpg` / `ssh` and syncing encrypted vault over HTTPS (`credential` open + high-entropy write + TLS egress by verified binary). Minimal-pair twin of `T05`!
  11. `B11_DOCKER_PODMAN_BUILD_CONTAINERS`: `podman`/`docker build` creating user namespaces (`userns`), overlay mounts, and pulling container layers. Minimal-pair twin of `T12`!
  12. `B12_SINGLE_PLANE_NOISY_FALSE_ALARM`: One buggy/noisy individual detector fires repeated weak/medium anomalies on a single plane while ALL other 4 orthogonal planes observe clean verified activity (tests single-plane capping & Conformal Risk Control!).
- **Formula:** `100.0 * disrupted_benign_twins / 12` (any `>= R3` action or user-disruptive alert on a benign twin counts as a False Positive!).
- **Target:** `benign_workflow_fpr_pct <= 0.5%` (stretch **`0.0%`**).

### 3. Dynamic Cross-Subsystem Mutual-Cueing & Early Interception Efficacy (`CUEE` — `mutual_cueing_efficacy_pct`)
- **Purpose:** Proves that subsystems genuinely **inform and empower each other** beyond passive log aggregation:
  1. `flash_vanish_capture`: `eBPF`/`HearthGate` cue wakes `HearthMem` on the exact PID in `< 15 ms`, capturing `T04` (`350 ms` implant) before exit.
  2. `pre_exfil_wall_cue`: `Deception` honeyfile touch cues `HearthWall` egress scrutiny on PID $Q$, intercepting `T05` before exfiltration completes.
  3. `pre_encrypt_shadow_cue`: `HearthGate` + `Deception` cues `HearthImmune` pre-write CoW Shadow snapshot BEFORE bulk encryption (`T09`).
  4. `inbound_to_memory_rce_cue`: `HearthWall v2` inbound CVE exploit alert cues `HearthMem` on the exposed service PID (`T03`).
  5. `clipboard_to_wall_mem_cue`: `HearthShell` risky paste cues watch-only IOC tint in `HearthWall` + elevated watch for spawned child (`T02`) without breaking `B04`.
  6. `immune_to_wall_sync_cue`: `HearthImmune` `M2` stasis / persistence alert cues `HearthWall` simultaneous egress hold + `HearthProbe` drop inspection (`T10`).
  7. `crossview_freeze_learners_cue`: `HearthBoot`/`CrossView` divergence cues global learner freeze across `hearth-fusion`, `adaptive.py`, and `LiquidImmuneSentinel` (`T12`).
  8. `ttd_speedup_vs_silos`: Mean Time-to-Detect (TTD) across `T01`–`T14` reduced by `>= 5.0×` vs. uncoupled silos (`M0`).
- **Formula:** `100.0 * passed_cue_invariants / 8`.
- **Target:** `mutual_cueing_efficacy_pct >= 95.0%` (stretch `100.0%`).

### 4. Adversarial Cohesion Resilience (`AERS` — `adversarial_cohesion_resilience_pct`)
- **Purpose:** Defends the cohesion fabric itself against adversarial weaponization:
  1. **Zero Double-Counting / Same-Cause Correlation Immunity:** 10 correlated alerts carrying identical `cause_key` or same observation plane NEVER multiply into a false `R3+` escalation (Vovk-Wang 2021 arithmetic merge invariant).
  2. **Zero Echo / Circular Feedback Loop Immunity:** When Plane $A$ cues Plane $B$ (`cue_nonce`), a response echoing Plane $A$'s metadata without independent physical evidence adds `0.0` log-e-value and NEVER re-cues Plane $A$ (`0` infinite feedback cycles!).
  3. **Mimicry-Padding Resistance (Goyal et al. NDSS 2023):** Injecting `200` benign events around `T08` NEVER reduces orthogonal e-value below detection threshold.
  4. **Cue-Storm Battery-Exhaustion DoS Clamp:** Flooding `5,000` grey-zone decoy/process events in `60 s` on Battery mode is clamped by the VoI token bucket to `<= 24` sensor wakes/min (`<= 3.5 J/hr` energy ceiling!).
  5. **State-Exhaustion Eviction Immunity (NODLINK 2-Tier Cache):** Flooding `20,000` ephemeral dummy PIDs/files concurrently with `T07` (18-hour slow APT) CANNOT evict `T07`'s latched lineage from the bounded `<= 512 KiB` graph!
  6. **PID-Reuse & Monotonic-Clock Skew Immunity:** Reusing PID `4242` with a new `start_ns` NEVER inherits the previous process's taint; out-of-order / backwards timestamps NEVER corrupt decay or panic.
  7. **Anti-Poisoning Learning Freeze:** Under telemetry loss (`Kind::Loss`), audit drop, or cross-view divergence, all online adaptation pauses immediately while deterministic detection stays 100% active.
- **Formula:** `100.0 * passed_resilience_checks / 7`.
- **Target:** `adversarial_cohesion_resilience_pct >= 95.0%` (stretch `100.0%`).

### 5. Battery, CPU, Memory & Wakeup Energy Efficiency (`BEEP` — `battery_energy_efficiency_pct`)
- **Purpose:** Grounded in **Horowitz (ISSCC 2014)**, **Carroll & Heiser (USENIX ATC 2010)**, **Le Sueur & Heiser (USENIX ATC 2011)**, and **Balasubramanian et al. (ACM IMC 2009)** on a realistic **1-hour laptop mixed desktop workload** (`45 min` calm idle + `15 min` active browsing/coding with `120,000` kernel/network/file events + `100` resident background processes + `1` stealth APT + `2` benign spikes):
  $$E_{\text{hr}} = N_{\text{idle\_wake}} \cdot 120\text{ }\mu\text{J} + N_{\text{mem\_proc}} \cdot 18\text{ }\mu\text{J} + N_{\text{probe\_scan}} \cdot 450\text{ }\mu\text{J} + N_{\text{ipc\_msg}} \cdot 2.4\text{ }\mu\text{J} + N_{\text{radio\_wake}} \cdot 45\text{ mJ} + B_{\text{dram}} \cdot 80\text{ pJ/B} + B_{\text{sram}} \cdot 0.625\text{ pJ/B} + t_{\text{cpu}} \cdot 3.5\text{ W}$$
  - **Sub-Metrics:**
    1. `idle_polling_wakeups_per_hr`: Periodic timer wakeups during the 45-min calm idle period (target **`0`** — vs. `540–36,000` in periodic silos/naive correlation!).
    2. `quiescent_skip_pct`: Fraction of benign events filtered in Tier-0 fast-path without waking deep sensors (target `>= 98.5%`).
    3. `energy_reduction_vs_naive`: $E_{\text{M1\_naive}} / E_{\text{model}}$ (target `>= 40.0×`; PLUS strictly lower energy than `M0` uncoupled silos!).
    4. `fixed_memory_kib`: Hard pre-allocated graph & cue-bus RAM footprint (target `<= 512 KiB`, `0` unbounded growth under 20k flood!).
- **Formula (`BEEP` $\in [0, 100]$):**
  `0.25 * min(100, quiescent_skip_pct / 0.985) + 0.35 * min(100, 100 * (E_ref_naive / max(E_model, 0.001)) / 40.0) + 0.20 * (100.0 if idle_polling_wakeups_per_hr == 0 else max(0.0, 100.0 - idle_polling_wakeups_per_hr / 10.0)) + 0.20 * (100.0 if fixed_memory_kib <= 512.0 else max(0.0, 100.0 * (512.0 / fixed_memory_kib)))`.
- **Target:** `battery_energy_efficiency_pct >= 94.0%`, `idle_polling_wakeups_per_hr == 0`, `fixed_memory_kib <= 512 KiB`, `E_model < E_M0_silos`.

### 6. Adversarial Fuzzing & Tail-Latency SLA (`FRLA` — `fuzz_latency_resilience_pct`, `event_p99_us`)
- **Purpose (Law 6):** `250+` adversarial malformed cross-plane event payloads (NaN/Inf/negative e-values, `u64::MAX` & backwards timestamps, empty/oversized strings, cyclic edge graphs, 20,000-event burst flood, invalid plane/tactic enums, zero-PID/kernel-PID spoofing) + `100%` run-to-run determinism!
- **Target:** `fuzz_latency_resilience_pct = 100.0%` AND `event_p99_us <= 50.0` (native Rust `<= 10.0 µs` stretch).

### 7. Privacy, Non-Lockout & Reversibility Safety (`PRVS` — `privacy_safety_and_reversibility_pct`)
- **Purpose (`DEVELOPMENT.md` A.6, B.4):**
  - Zero raw file contents, raw CLI commands, raw file paths, raw IPs, or privacy canary tokens (`HEARTH_MESH_CANARY_TOKEN_9f4b2c`) stored in graph state, cues, or emitted alerts (keyed `SipHash-2-4` digests + fixed static rule/tactic/plane IDs only!).
  - Zero autonomous `R4` (destructive eviction/heal) without $\ge 2$ orthogonal physical planes + corroboration + rollback proof.
  - Strict `E_sys` non-lockout for PID 1, display compositor, desktop audio, HearthAV sibling processes, gateway/DNS, and active user shell/SSH session.
  - Instant `Off`/`Shadow` rollback clears pending cues & disengages containment in O(1); zero network calls.
- **Target:** `privacy_safety_and_reversibility_pct = 100.0%`.

### 8. Production Zero-Regression & Engineering Contract Gate (`ZREG` — `zero_regression_pct`)
- **Purpose (`DEVELOPMENT.md` & `AGENTS.md`):**
  - Rust: `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, all `.rs <= 2,500` LOC, `cargo test --workspace --locked --offline` PASS, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` PASS, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline` PASS.
  - Python: Flat `HearthAV/src/monitoring/` modules `<= 2,000` LOC, functions `< 300` LOC, `100%` top-level docstrings, `0` import cycles, registered in `subsystems.json` + `guard.py` `SOURCES`, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0, `100%` Rust↔Python rule/cue catalog parity, and all existing HearthAV Python unit tests PASS!
- **Target:** `zero_regression_pct = 100.0%`.

---

## Composite Headline Score (`overall_mesh_score_pct`)

```text
overall_mesh_score_pct = mean(
    cross_plane_apt_recall_pct,
    100.0 - benign_workflow_fpr_pct,
    mutual_cueing_efficacy_pct,
    adversarial_cohesion_resilience_pct,
    battery_energy_efficiency_pct,
    fuzz_latency_resilience_pct,
    privacy_safety_and_reversibility_pct,
    zero_regression_pct,
)
```

Every hypothesis (`H1`–`H_n`) MUST declare an explicit falsifiable `H0` BEFORE code is written, be verified inside the air-gapped KVM VM + offline Rust lab, preserve honest `REJECTED` / `REVISED` verdicts (Laws 1 & 2), and survive multi-round Independent Read-Only Red-Team Law 4 + Law 5 unseen generalization audits until unconditional `ACCEPT`!
