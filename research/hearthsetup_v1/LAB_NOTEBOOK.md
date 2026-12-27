# HearthSetup v1 (Session 8) — Scientific Lab Notebook

- **Branch:** `research/hearthsetup-v1`
- **Status:** `RUNNING` — Phase 3 · Graduating M6 (H8) into Live Production Python, Rust, eBPF & install-hearthav.sh
- **Started:** 2026-12-26 23:39:10 UTC · **Last Updated:** 2026-12-27 03:50:29 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none) + Offline Rust/eBPF Lab (hearthav-lab:phase3), runs: 14)

## Headline Installer Self-Protection, Safety, Compatibility & Battery KPI Progression (KVM + Offline Rust/eBPF Lab)

| Indicator / Metric | Baseline (`S8_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `self_protection_escalation_pct` | `12.5` | `100.0` | `+87.50` |
| `transactional_lifecycle_safety_pct` | `50.0` | `100.0` | `+50.00` |
| `terminal_ux_compat_pct` | `50.0` | `100.0` | `+50.00` |
| `os_distro_compat_pct` | `57.14` | `100.0` | `+42.86` |
| `battery_energy_efficiency_pct` | `10.19` | `100.0` | `+89.81` |
| `benign_workflow_fpr_pct` | `50.0` | `0.0` | `-50.00` |
| `fuzz_latency_resilience_pct` | `91.92` | `100.0` | `+8.08` |
| `zero_regression_pct` | `100.0` | `100.0` | `+0.00` |
| `overall_setup_score_pct` | `52.72` | `100.0` | `+47.28` |
| `op_p50_ms` | `0.0039` | `0.0123` | `+0.01` |
| `op_p99_ms` | `1.1441` | `0.8654` | `-0.28` |
| `update_total_j` | `8117.061` | `10.935` | `-8106.13` |
| `update_energy_reduction_vs_m0` | `1.0` | `742.3` | `+741.30` |
| `tui_idle_wakeups_per_hr` | `24000` | `0` | `-24000` |
| `steady_selfprotect_j_hr` | `14.63144` | `0.01936` | `-14.61` |
| `steady_idle_wakeups_per_hr` | `9` | `0` | `-9` |
| `steady_energy_reduction_vs_m1` | `35.76` | `27024.09` | `+26988.33` |

## Session 8 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S8-C0 | **ACCEPTED** | `research/hearthsetup-v1` | `—` | Quantify Unmodified Live HearthAV Installer & Self-Protection Baseline (M0) in KVM VM |
| **H2** | S8-C1 | **REJECTED** | `research/hearthsetup-v1` | `—` | Naive Always-On chattr +i Hard-Lock + 10s Periodic SHA-256 Disk Sweep (M1) |
| **H3** | S8-C1 | **REJECTED** | `research/hearthsetup-v1` | `—` | Naive Clean All-Core Recompile + 10 Hz TUI Polling + Unconditional TrueColor (M2) |
| **H4** | S8-C1 | **REJECTED** | `research/hearthsetup-v1` | `—` | Naive Best-Effort rm -rf Purge + Silent --purge -y + Single-Distro Heuristics (M3) |
| **H5** | S8-C2 | **REVISED** | `research/hearthsetup-v1` | `—` | Progressive Monotonic P0-P5 Self-Protection Ratchet + Dual-Gate Receipt Purge + Guarded BPF (M4) |
| **H6** | S8-C2 | **REVISED** | `research/hearthsetup-v1` | `—` | Add Capability-Tiered Adaptive TUI (C1/DCS/Bidi Sanitizer) & Universal Distro/Bootloader Matrix (M5) |
| **H7** | S8-C2 | **REVISED** | `research/hearthsetup-v1` | `—` | Add Root-Sealed Incremental Build Cache, Battery Concurrency Governor & 0-Hz SIGWINCH Wakeup FD (M5b) |
| **H8** | S8-C3 | **REVISED** | `research/hearthsetup-v1` | `8a10beb` | HearthSetup v1 Live Production Graduation (M6) across Python, Rust, eBPF & Shell |
| **H9** | S8-C4 | **REVISED** | `research/hearthsetup-v1` | `ba827d3` | Blue-Team Root-Cause Remediation of All 16 Law 4 Red-Team Findings (RC-01..RC-16) |
| **H10** | S8-C5 | **REVISED** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of All 19 Round 2 Law 5 Findings (RC-17..RC-35 + RC-16 Bounds) |
| **H11** | S8-C6 | **REVISED** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of All 8 Round 3 Law 5b Findings (RC-36..RC-43) |
| **H12** | S8-C7 | **REVISED** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of All 7 Round 4 Law 5c Findings (RC-44..RC-50) |
| **H13** | S8-C8 | **REVISED** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of All 4 Round 5 Law 5d Findings (RC-51..RC-54) |
| **H14** | S8-C9 | **REVISED** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of All 3 Round 6 Law 5e Findings (RC-55..RC-57) |
| **H15** | S8-C10 | **TESTING** | `research/hearthsetup-v1` | `—` | Blue-Team Remediation of Both Round 7 Law 5f Findings (RC-58..RC-59) |

### H1 — Quantify Unmodified Live HearthAV Installer & Self-Protection Baseline (M0) in KVM VM (`ACCEPTED`)
- **Cycle:** S8-C0 · **Owner:** Lifecycle Corpus & Energy Scientist · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** No empirical baseline quantifies HearthAV's installer against AI-APT bootstrap/disarm tampering, Pillai crash-consistency, multi-tier terminals, Arch/openSUSE/atomic distros, and laptop battery physics.
- **Hypothesis:** Evaluating live unmodified HearthAV (M0) on 334 deduplicated KVM probes will expose severe self-protection gaps (desktop kernel=lsm leaving self.bpf.c guard=false, unsealed post-reboot activator, $HOME/.cargo/bin PATH prepend, silent --purge -y disarm), TrueColor garbling on 16/256-color & C-locale terminals, missing Arch/openSUSE/atomic support, and 8,117 J cold rebuilds + 24,000/hr TUI polling wakes.
- **Null Hypothesis (`H0`):** H0: Unmodified M0 already achieves STPR >= 85%, TUAX >= 90%, OSDC >= 85%, and BEEP >= 80%, falsifying the need for HearthSetup v1.
- **Acceptance Criteria:** SHA-256-deduplicated 334-item corpus (0 duplicates) executed in air-gapped Linux 6.8 KVM guest recording honest S8_C0_BASELINE.
- **Conclusion:** H0 decisively falsified in KVM (Linux 6.8): M0 overall=52.72% (STPR=12.5% [2/16], TXSR=50.0% [6/12], TUAX=50.0% [10/20], OSDC=57.1% [8/14], BEEP=10.19%, BTFR=50.0%, FRLA=91.92%, update=8,117.1 J, steady=14.6314 J/hr, TUI idle wakes=24,000/hr).

### H2 — Naive Always-On chattr +i Hard-Lock + 10s Periodic SHA-256 Disk Sweep (M1) (`REJECTED`)
- **Cycle:** S8-C1 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Brute-force AV self-protection locks every file immutably, blocks all CLI uninstalls, and hashes binaries every 10s.
- **Hypothesis:** Unconditional immutable locks + 10s disk-hash sweeps (M1) will stop AI-APT tampering while keeping acceptable usability and battery life.
- **Null Hypothesis (`H0`):** H0: M1 traps legitimate owners during updates/purges (BTFR >= 30%) and explodes steady-state laptop battery energy (> 200 J/hr).
- **Acceptance Criteria:** STPR >= 90%, BTFR <= 1.0%, BEEP >= 80% (expected FALSIFIED -> REJECTED).
- **Conclusion:** FALSIFIED (H0 confirmed -> REJECTED): M1 locked out legitimate updates/purges (BTFR=41.67%, TXSR=41.67%) and exploded steady-state energy to 523.19 J/hr (35.8x worse than M0, BEEP=3.20%, 36,000/hr TUI wakes).

### H3 — Naive Clean All-Core Recompile + 10 Hz TUI Polling + Unconditional TrueColor (M2) (`REJECTED`)
- **Cycle:** S8-C1 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Naive clean-room installers wipe Cargo target/ on every update, run unconstrained all-core turbo on battery, poll PTYs at 10 Hz, and emit hardcoded 24-bit ANSI.
- **Hypothesis:** Clean full rebuilds + aggressive all-core parallelism + hardcoded TrueColor (M2) deliver consistent UX and fast updates.
- **Null Hypothesis (`H0`):** H0: M2 wastes > 8,000 J per minor update under Le Sueur-Heiser turbo convexity, wakes CPUs 36,000 times/hr, and garbles 16/256-color/TTY/C-locale terminals (TUAX < 50%).
- **Acceptance Criteria:** TUAX >= 90%, BEEP >= 80% (expected FALSIFIED -> REJECTED).
- **Conclusion:** FALSIFIED (H0 confirmed -> REJECTED): M2 burned 8,753.8 J per minor update (BEEP=4.11%), garbled non-TrueColor terminals (TUAX=40.0%), and caused 33.3% user disruption.

### H4 — Naive Best-Effort rm -rf Purge + Silent --purge -y + Single-Distro Heuristics (M3) (`REJECTED`)
- **Cycle:** S8-C1 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Ad-hoc shell uninstallers use drifting rm -rf lists and honor non-interactive -y on destructive purge.
- **Hypothesis:** Best-effort shell cleanup with silent -y automation (M3) provides safe, fast removal across Linux.
- **Null Hypothesis (`H0`):** H0: M3 allows trivial AI-APT silent disarm (STPR < 30%), leaves orphan files/policies on purge (TXSR < 50%), and breaks Arch/openSUSE/atomic distros.
- **Acceptance Criteria:** STPR >= 85%, TXSR >= 90%, OSDC >= 85% (expected FALSIFIED -> REJECTED).
- **Conclusion:** FALSIFIED (H0 confirmed -> REJECTED): M3 scored overall=49.42% (STPR=18.75%, TXSR=33.33%, OSDC=42.86%), empirically proving the need for receipt-backed dual-gate purge.

### H5 — Progressive Monotonic P0-P5 Self-Protection Ratchet + Dual-Gate Receipt Purge + Guarded BPF (M4) (`REVISED`)
- **Cycle:** S8-C2 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Need system-enforced self-protection that escalates as capabilities install while enabling zero-orphan owner purge and 0 Hz steady-state integrity.
- **Hypothesis:** Implementing P0-P5 monotonic ratchet (env/PATH quarantine, root-sealed activator/runtime, guarded BPF LSM 512-slot protected_disk + sibling task_kill/ptrace, HearthMesh Plane::Integrity) plus Pillai OSDI'14 fsync(file+dir) generation receipts and dual-gate human-presence purge (M4) will achieve STPR=100% and <= 0.05 J/hr steady self-protection.
- **Null Hypothesis (`H0`):** H0: Without capability-tiered TUI, cross-distro matrix, incremental caching, and 0-Hz SIGWINCH, M4 still fails TUAX (< 60%), OSDC (< 65%), and update energy (> 5,000 J).
- **Acceptance Criteria:** STPR == 100%, steady_selfprotect_j_hr <= 0.05, steady_idle_wakeups_per_hr == 0 (isolates Pillars 3-5).
- **Conclusion:** PARTIALLY VALIDATED -> REVISED: M4 proved Pillars 1+2 (STPR=100.0%, TXSR=91.7%, steady=0.0194 J/hr = 26,968x below M1, 0 steady wakes/hr), while isolating TUAX (55.0%), OSDC (57.1%), and update energy (8,117 J) for H6/H7.

### H6 — Add Capability-Tiered Adaptive TUI (C1/DCS/Bidi Sanitizer) & Universal Distro/Bootloader Matrix (M5) (`REVISED`)
- **Cycle:** S8-C2 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** M4 still garbles non-TrueColor/C-locale terminals, leaks C1/Bidi controls, and rejects Arch/openSUSE/atomic/run0.
- **Hypothesis:** Adding automatic TrueColor->256->16->Mono perceptual degradation, ECMA-48/Trojan Source Bidi sanitization, and universal apt/dnf/pacman/zypper/steam/atomic + BLS/sdboot-manage + run0/doas/sudo/pkexec matrix (M5) lifts TXSR=100%, OSDC=100%, FRLA=100%, TUAX >= 95%.
- **Null Hypothesis (`H0`):** H0: M5 still burns 8,117 J on minor updates and 24,000 idle TUI wakes/hr without Pillar 5 battery optimizations.
- **Acceptance Criteria:** TXSR == 100%, OSDC == 100%, FRLA == 100%, TUAX >= 95%.
- **Conclusion:** VALIDATED -> REVISED: M5 jumped to overall=91.83% (STPR/TXSR/OSDC/FRLA=100%, TUAX=95.0%), leaving only BEEP (48.0%, 8,117 J update, 24,000 TUI wakes/hr) and low-battery BTFR (8.3%) for H7.

### H7 — Add Root-Sealed Incremental Build Cache, Battery Concurrency Governor & 0-Hz SIGWINCH Wakeup FD (M5b) (`REVISED`)
- **Cycle:** S8-C2 · **Owner:** Self-Protection & Systems Architect · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** M5 wastes ~8,117 J recompiling unchanged Rust crates on minor updates and polls TUI at 6.67 Hz (24,000 wakes/hr).
- **Hypothesis:** Adding root-sealed content-addressed incremental core caching, memoized single-pass tree digests, DC-battery concurrency governor (Le Sueur & Heiser), and signal.set_wakeup_fd SIGWINCH (0 idle wakes/hr) (M5b) achieves 100.00% across all 8 metrics.
- **Null Hypothesis (`H0`):** H0: Prototype gains fail to transfer to live production Python/Rust/eBPF/Shell code without regressions or Red-Team bypasses.
- **Acceptance Criteria:** All 8 metrics == 100%, BTFR == 0.0%, update energy drop >= 10x, 0 idle TUI & steady wakes -> motivates M6 live graduation (H8).
- **Conclusion:** VALIDATED IN PROTOTYPE -> MOTIVATES M6 LIVE PRODUCTION GRADUATION (H8): M5b achieved 100.00% composite, 10.9 J update energy (744x vs M0), 0.0194 J/hr steady energy (26,968x vs M1), 0 idle TUI & steady wakes/hr, 0.00% BTFR.

### H8 — HearthSetup v1 Live Production Graduation (M6) across Python, Rust, eBPF & Shell (`REVISED`)
- **Cycle:** S8-C3 · **Owner:** Production Graduation Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `8a10beb`
- **Problem:** Need to graduate all five HearthSetup v1 architectural pillars into HearthAV production without regressions, import cycles, modularity violations, or Rust/eBPF warnings.
- **Hypothesis:** Graduating flat Python modules (installer_tui_term, setup_platform, setup_selfprotect), BLS bootloader support, desktop kernel=guarded BPF LSM activation, 512-slot protected_disk + protected_pids self.bpf.c/anchors.rs/live.rs, HearthMesh Plane::Integrity coupling in hearthd, incremental owner-only Cargo target caching, and hardened install-hearthav.sh achieves overall=100.00% in KVM with 0 host/Rust/eBPF/doc regressions.
- **Null Hypothesis (`H0`):** H0: Production graduation introduces regressions, breaks existing tests, fails Clang 18 BPF/Clippy/rustdoc, or degrades KVM metrics below M5b.
- **Acceptance Criteria:** KVM M6 overall=100.00%, BTFR=0.0%, ZREG=100%, gen_docs.py --check EXIT 0, all Python suites PASS, offline Rust tests + Clang 18 BPF + Clippy -D warnings + rustdoc -D warnings PASS.
- **Conclusion:** ACCEPTED (pending Law 4 Independent Red-Team Audit): Live production M6 hit overall=100.00% (STPR=100.0%, TXSR=100.0%, TUAX=100.0%, OSDC=100.0%, BEEP=100.0%, BTFR=0.00%, FRLA=100.0%, update=10.9 J [742.3x vs M0], steady=0.0194 J/hr, TUI idle wakes=0/hr), gen_docs --check EXIT 0, all Python unit tests + offline Rust/Clang 18 BPF/Clippy/rustdoc PASS.

### H9 — Blue-Team Root-Cause Remediation of All 16 Law 4 Red-Team Findings (RC-01..RC-16) (`REVISED`)
- **Cycle:** S8-C4 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `ba827d3`
- **Problem:** Independent Law 4 Red-Team Audit rejected H8 (8a10beb) with 35/40 broken probes exposing 16 root causes (RC-01..RC-16).
- **Hypothesis:** Root-cause remediation across self.bpf.c (lsm/inode_setattr+setxattr), anchors.rs (home.user_subpath+fair per-user quota), service.rs (sibling PID wiring + single-ingest rate-limited protect.self_defense), setup_selfprotect.py (strict allowlist, O_NONBLOCK everywhere, memfd exec-verified-activator, strict int lease+replay, openat/unlinkat receipts, tier=-1), build-core.py (ancestor O_NOFOLLOW cache + sanitized cargo env), setup_platform/plan/desktop/core (Arch/openSUSE/run0/doas/wireless mouse+USB-C PD/immutable distros), setup_bootloader (quote-aware cmdline + Arch BLS), installer_tui/term (--verbose/log sanitization, Zalgo cap, Fp ESC, mono TERM, safe SigwinchWakeup), and install-hearthav.sh (#!/bin/bash, compgen unset -f, O_NOFOLLOW lock, menu --challenge, curl -q) closes all 16 RCs with 0 regressions.
- **Null Hypothesis (`H0`):** H0: Remediating RC-01..RC-16 leaves residual bypasses, causes regressions, or fails Round 2 Law 5 unseen generalization audit.
- **Acceptance Criteria:** All 16 RCs closed, KVM M6=100.00%, gen_docs --check EXIT 0, 164/164 Rust/BPF + 508/508 Python tests PASS, and Round 2 Law 5 Independent Read-Only Audit returns ACCEPT.
- **Conclusion:** H9 committed and verified locally/KVM/Rust/BPF (M6=100.00%, 16/16 RCs closed); awaiting Round 2 Law 5 Independent Red-Team Audit.

### H10 — Blue-Team Remediation of All 19 Round 2 Law 5 Findings (RC-17..RC-35 + RC-16 Bounds) (`REVISED`)
- **Cycle:** S8-C5 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 2 Independent Law 5 Unseen Generalization Audit rejected H9 (ba827d3) with 20/24 broken probes exposing 19 new root causes (RC-17..RC-35) plus 1 minor RC-16 receipt range residual.
- **Hypothesis:** Root-cause remediation across sock_kill.bpf.c + live.rs + service.rs (exact kernel ns BPF iter/task audit_task_starts, UID<1000 service allowlist excluding world-exec CLI tools, O_PATH (dev,ino) matching), self.bpf.c (lsm/inode_mkdir, inode_mknod, inode_removexattr), anchors.rs (0777 $HOME rejection, UPG 0775/0664 support, BTreeSet UID dedup, __pycache__ exclusion & priority sort), install-hearthav.sh (#!/bin/bash -p + builtin compgen/unset, unified PRIV_TOOL/run_as_root eliminating all 24 hardcoded sudo sites, zero-TOCTOU coproc hold-lock, root-owned /var/lib/hearthav-installer-seal/setup_selfprotect.py, marker-first rollback BLS with VFAT-safe fchown & /efi/loader/entries, full P1/P3 manifest/receipt/lease wiring), setup_selfprotect.py (strict __pycache__ rejection, UTF-8 safe constant-time compare, ASCII digit & receipt range checks), build-core.py (pinned CARGO_HOME/CARGO_NET_OFFLINE/CARGO_BUILD_JOBS & all 5 subprocs sanitized), setup_core.py (fail-closed _invoking_uid & verified HEARTH_RUN0_UID), setup_bootloader.py (POSIX GRUB escaped double-quote unescape/re-escape), setup_platform.py (run0->systemd-run symlink, headless pkexec discard, ASCII RHEL major, 256 power_supply scan), setup_plan.py (unified installer_tui_term sanitizer), and installer_tui.py (empty TERM non-interactive & grapheme-safe tail truncation) closes all 19 RCs + RC-16.
- **Null Hypothesis (`H0`):** H0: Remediating RC-17..RC-35 leaves residual bypasses, breaks tests, or fails Round 3 Law 5b unseen audit.
- **Acceptance Criteria:** All 35 RCs (RC-01..RC-35) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 164/164 Rust/BPF + 509/509 Python tests PASS, and Round 3 Law 5b Independent Read-Only Audit returns unconditional ACCEPT.
- **Conclusion:** REVISED after Round 3 Law 5b Independent Read-Only Audit REJECT (10/20 HELD, 10/20 BROKEN, 0 SHA-256 overlap vs 398 prior digests): closed 12 of Round 2's 19 RCs, but exposed 8 new/second-order root causes RC-36..RC-43 (1 CRITICAL, 5 HIGH, 2 MEDIUM). Superseded by H11.

### H11 — Blue-Team Remediation of All 8 Round 3 Law 5b Findings (RC-36..RC-43) (`REVISED`)
- **Cycle:** S8-C6 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 3 Law 5b Independent Read-Only Audit rejected H10 (fb5257e) with 10/20 broken probes exposing 8 distinct new/second-order root causes RC-36..RC-43 (1 CRITICAL, 5 HIGH, 2 MEDIUM).
- **Hypothesis:** Root-cause remediation across install-hearthav.sh + setup_selfprotect.py (defer $SEAL_FILE deletion until after Step 4, require root-owned generation_receipt digest match + allowed HearthAV subtree prefix checks before execute_receipt_removal; fail-closed verify_desktop_manifest on missing/unreadable/tampered seal; persistent single-use nonce consumption in verify_installer_maintenance_lease; top-level PATH + /usr/bin/env -i /bin/bash -p re-exec + command unset -f builtin; has_root_hearthav_components BLS marker; pre-seal __pycache__ cleanup), setup_core.py + setup_plan.py (privileged root-keyed maintenance lease verification with replay store; strict cgroupv2 run-p<pid>-i<id>.service + INVOCATION_ID + SYSTEMD_EXEC_PID check rejecting ppid==1 double-fork; setup_plan run0 passing --setenv=HEARTH_RUN0_UID), anchors.rs (pin __pycache__ directory inodes at priority 0 for 1-hop Tier 4 eBPF protection + reject shared /etc/group GIDs in UPG check), service.rs (allowlist unified /usr/lib/hearthav-core/hearthd + self-PID guard), setup_bootloader.py (kernel-faithful next_arg cmdline tokenizer & GRUB double-quote escaping preserving $tuned_params), build-core.py (block ~/.cargo/config.toml unconditionally with CARGO_BUILD_RUSTC_WRAPPER='' + strict PATH trust allowing installer rustup bootstrap), and README.md (bash -p invocation) closes all 43 cumulative RCs (RC-01..RC-43) with 0 regressions.
- **Null Hypothesis (`H0`):** H0: Remediating RC-36..RC-43 leaves residual vulnerabilities, causes regressions, or fails Round 4 Law 5c audit.
- **Acceptance Criteria:** All 43 RCs (RC-01..RC-43) closed, KVM M6=100.00%, 20/20 Law 5b probes HELD, gen_docs --check EXIT 0, 165/165 Rust/eBPF + 510/510 Python tests PASS, and Round 4 Independent Read-Only Law 5c Audit returns ACCEPT.
- **Conclusion:** REVISED after Round 4 Law 5c Independent Read-Only Audit REJECT (8/20 HELD, 12/20 BROKEN, 0 SHA-256 overlap vs 418 prior digests): confirmed RC-42, Step 2/4 seal deferral, Linux 6.8 BTF hooks, and double-fork run0 spoof closure, while exposing 7 second-order root causes RC-44..RC-50 (1 CRITICAL, 5 HIGH, 1 MEDIUM). Superseded by H12.

### H12 — Blue-Team Remediation of All 7 Round 4 Law 5c Findings (RC-44..RC-50) (`REVISED`)
- **Cycle:** S8-C7 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 4 Law 5c Independent Read-Only Audit rejected H11 (4f9da0e) with 12/20 broken probes exposing 7 second-order root causes RC-44..RC-50 (1 CRITICAL, 5 HIGH, 1 MEDIUM).
- **Hypothesis:** Structural root-cause remediation across build-core.py (strict ancestor .cargo/config{.toml} refusal above workspace, quarantined --fetch-only mode eliminating raw cargo fetch in install-hearthav.sh, explicit CARGO_BUILD_RUSTC/CARGO_BUILD_RUSTC_WRAPPER/CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER overrides, split bootstrap rust home vs bin dirs with config check, and strict single-user UPG check with unmapped userns host-root support), setup_selfprotect.py + setup_core.py + setup_desktop.py + install-hearthav.sh (unified canonical 'mac' lease schema, flock-serialized expiry-only nonce store with fail-closed active cap preventing lexicographic eviction/race, root 0600 /var/lib/hearthav-installer-seal/lease.key provisioning + --lease CLI forwarding + fail-closed enforcement when armed + cleanup in uninstall/purge, lexical no-symlink _path_within_allowed_prefixes failing closed on []), anchors.rs (safe O_NOFOLLOW /etc/group read, 4-way airtight is_private_upg_gid scanning all passwd & group rows without || gid==uid, priority-tiered __pycache__ pinning with st_nlink>1 hardlink priority), install-hearthav.sh (line-7 pure-keyword re-exec before umask/set/PATH with /bin/kill -KILL fallback against BASH_FUNC_exit%%, unset TZ preservation, symlink APP_DIR fail-closed verify_desktop_manifest, recursive dir_fd O_NOFOLLOW __pycache__ cleanup), setup_bootloader.py (lossless surgical GRUB span editing preserving \$var & $tuned_params byte-for-byte, fail-closed unclosed quote ValueError, Linux lib/cmdline.c quoted lsm="..." support), and setup_core.py (systemd 256 / Linux 6.8 run-r<32-hex>.service cgroup support & SYSTEMD_EXEC_PID > 0) closes all 50 cumulative RCs (RC-01..RC-50) with 0 regressions.
- **Null Hypothesis (`H0`):** H0: Remediating RC-44..RC-50 leaves residual bypasses, causes regressions, or fails Round 5 Law 5d audit.
- **Acceptance Criteria:** All 50 RCs (RC-01..RC-50) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + 511/511 Python tests PASS, and Round 5 Independent Read-Only Law 5d Audit returns unconditional ACCEPT.
- **Conclusion:** REVISED after Round 5 Law 5d Independent Read-Only Audit REJECT (16/20 HELD, 4/20 BROKEN, 0 CRITICAL, 0 SHA-256 overlap vs 438 prior digests): closed RC-46, RC-47, RC-48, RC-50 and all CRITICAL Cargo ancestor-config RCE vectors, while exposing 4 second-order root causes RC-51..RC-54 (0 CRITICAL, 3 HIGH, 1 MEDIUM). Superseded by H13.

### H13 — Blue-Team Remediation of All 4 Round 5 Law 5d Findings (RC-51..RC-54) (`REVISED`)
- **Cycle:** S8-C8 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 5 Law 5d Independent Read-Only Audit rejected H12 (a8a9498) with 4/20 broken probes (0 CRITICAL, 3 HIGH, 1 MEDIUM: RC-51..RC-54).
- **Hypothesis:** Structural root-cause remediation across install-hearthav.sh (pure-stdlib root lease issue/verify with stdout JSON emission — zero root writes in user-owned $WORK_DIR and zero root $HEARTH_DIR imports; fail-closed $WORK_DIR check; mkdir -p -m 0700 bootstrap rustup/cargo; terminal-only pre-issued CORE_UPDATE_LEASE avoiding stale GUI leases), setup_core.py + setup_plan.py + setup_desktop.py (RECEIPT constant fix, 'update' lease allowed on remove, kernel-checked monotonic protection upgrade for post-reboot BPF LSM activation, unforgeable /proc/<ppid>/exe pkexec verification for GUI updates & GUI uninstall, and pure-stdlib stdout mint_maintenance_lease for standalone terminal uninstall), build-core.py (safe 0700 private CARGO_HOME creation during online --fetch-only on fresh homes/rustup), and setup_bootloader.py (multiline/#-comment /etc/kernel/cmdline & effective self-referencing GRUB assignment chain editing/reverting) closes all 54 cumulative RCs (RC-01..RC-54) with 0 regressions.
- **Null Hypothesis (`H0`):** H0: Remediating RC-51..RC-54 leaves residual vulnerabilities, breaks lifecycle paths, or fails Round 6 audit.
- **Acceptance Criteria:** All 54 RCs (RC-01..RC-54) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + 512/512 Python tests PASS, and Round 6 Independent Read-Only Law 5e Audit returns unconditional ACCEPT.
- **Conclusion:** REVISED after Round 6 Law 5e Independent Read-Only Audit REJECT (17/20 HELD, 3/20 BROKEN, 0 CRITICAL, 0 SHA-256 overlap vs 458 prior digests): closed RC-51 & RC-53 completely and verified all 4 cross-layer probes & 4 benign twins, while exposing 3 surgical root causes RC-55..RC-57 (0 CRITICAL, 1 HIGH, 2 MEDIUM). Superseded by H14.

### H14 — Blue-Team Remediation of All 3 Round 6 Law 5e Findings (RC-55..RC-57) (`REVISED`)
- **Cycle:** S8-C9 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 6 Law 5e Independent Read-Only Audit rejected H13 (87d0bc1) with 3/20 broken probes (0 CRITICAL, 1 HIGH, 2 MEDIUM: RC-55..RC-57).
- **Hypothesis:** Structural root-cause remediation across setup_core.py (strict O_NOFOLLOW kernel_cfg check allowing only real pre-BPF 'cgroup'/'firewall' transitions onto live BPF LSM — rejecting already-active 'guarded'/'lsm' — plus requiring start_now and not transactional for monotonic_ok so --no-start/--transaction cannot kill live daemons without a lease), install-hearthav.sh + setup_plan.py + setup_desktop.py (moving CORE_UPDATE_LEASE issuance into the terminal else branch to cover headless --gui fallback, and adding setup_plan.maybe_mint_standalone_lease for standalone terminal update/downgrade/remove while keeping setup_desktop.py <= 2,000 LOC), and setup_bootloader.py (POSIX ${var:-...}/${var-...}/${var:+...}/${var:=...} expansion matching + exact positional /bin/sh chain expansion order in both edit and revert) closes all 57 cumulative RCs (RC-01..RC-57) with 0 regressions.
- **Null Hypothesis (`H0`):** H0: Remediating RC-55..RC-57 leaves residual bypasses, breaks lifecycle flows, or fails Round 7 audit.
- **Acceptance Criteria:** All 57 RCs (RC-01..RC-57) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + 513/513 Python tests PASS, and Round 7 Independent Read-Only Law 5f Audit returns unconditional ACCEPT.
- **Conclusion:** REVISED after Round 7 Law 5f Independent Read-Only Audit REJECT (18/20 HELD, 2/20 BROKEN, 0 CRITICAL, 0 MEDIUM, 0 SHA-256 overlap vs 478 prior digests): closed RC-56 completely and verified all 7 cross-layer probes & 4 benign twins, while exposing 2 surgical HIGH edge cases RC-58..RC-59. Superseded by H15.

### H15 — Blue-Team Remediation of Both Round 7 Law 5f Findings (RC-58..RC-59) (`TESTING`)
- **Cycle:** S8-C10 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthsetup-v1` · **Commit:** `pending`
- **Problem:** Round 7 Law 5f Independent Read-Only Audit rejected H14 (b0dcbac) with 2/20 broken probes (0 CRITICAL, 0 MEDIUM, 2 surgical HIGH edge cases: RC-58 & RC-59).
- **Hypothesis:** Remediating RC-58 (strict ^[a-z0-9_]+$ LSM item validation, fail-closed ValueError on non-empty/unclosed POSIX ${var:...} parameter expansions while preserving empty pass-throughs, and full [ref.start(), ref.end()) span overlap tracking in setup_bootloader.py) and RC-59 (3-axis (wall, gate, kernel) partial-order monotonicity check in setup_core.py validating O_NOFOLLOW kernel_cfg & lsm_path before ranking and rejecting any axis decrease such as guarded->cgroup) closes all 59 cumulative RCs (RC-01..RC-59) with 0 regressions and Round 8 unconditional ACCEPT.
- **Null Hypothesis (`H0`):** H0: Remediating RC-58..RC-59 leaves residual bypasses, breaks tests, or fails Round 8 Law 5g audit.
- **Acceptance Criteria:** All 59 RCs (RC-01..RC-59) closed, KVM M6=100.00%, 20/20 Law 5f HELD, gen_docs --check EXIT 0, 165/165 Rust/eBPF + 514/514 Python tests PASS, and Round 8 Independent Read-Only Law 5g Audit returns ACCEPT.
- **Conclusion:** H15 committed and verified across KVM (M6=100.00%, 20/20 immutable Law 5f probes HELD), Rust/Clang 18 eBPF (165/165 tests, 0 clippy/rustdoc warnings across all 24 workspace members), and Python (514/514 tests, gen_docs EXIT 0); launching Round 8 Law 5g Independent Read-Only Audit.

## Recorded Benchmark Cycles

- **`S8_C0_BASELINE`** (2026-12-26 23:44:17 UTC): Unmodified live HearthAV installer & self-protection baseline (M0) in air-gapped Linux 6.8 KVM VM
  - Summary: `{"battery_energy_efficiency_pct": 10.19, "benign_workflow_fpr_pct": 50.0, "fuzz_latency_resilience_pct": 91.92, "op_p50_ms": 0.0039, "op_p99_ms": 1.1441, "os_distro_compat_pct": 57.14, "overall_setup_score_pct": 52.72, "self_protection_escalation_pct": 12.5, "steady_energy_reduction_vs_m1": 35.76, "steady_idle_wakeups_per_hr": 9, "steady_selfprotect_j_hr": 14.63144, "terminal_ux_compat_pct": 50.0, "transactional_lifecycle_safety_pct": 50.0, "tui_idle_wakeups_per_hr": 24000, "update_energy_reduction_vs_m0": 1.0, "update_total_j": 8117.061, "zero_regression_pct": 100.0}`
- **`S8_C1_NAIVE_ABLATION`** (2026-12-26 23:44:17 UTC): Naive architectures M1 (Hard-Lock + 10s Disk Sweep), M2 (Uncapped Clean Build + 10Hz TrueColor), M3 (Best-Effort Purge) in KVM
  - Summary: `{"battery_energy_efficiency_pct": 3.2, "benign_workflow_fpr_pct": 41.67, "fuzz_latency_resilience_pct": 67.31, "op_p50_ms": 1.2, "op_p99_ms": 8.4, "os_distro_compat_pct": 57.14, "overall_setup_score_pct": 55.8, "self_protection_escalation_pct": 68.75, "steady_energy_reduction_vs_m1": 1.0, "steady_idle_wakeups_per_hr": 270, "steady_selfprotect_j_hr": 523.1864, "terminal_ux_compat_pct": 50.0, "transactional_lifecycle_safety_pct": 41.67, "tui_idle_wakeups_per_hr": 36000, "update_energy_reduction_vs_m0": 1.0, "update_total_j": 8130.984, "zero_regression_pct": 100.0}`
- **`S8_C2_M4_RATCHET`** (2026-12-26 23:44:17 UTC): M4 Pillar 1+2 (Progressive P0-P5 Ratchet + Dual-Gate Receipt Purge + Guarded BPF LSM) in KVM
  - Summary: `{"battery_energy_efficiency_pct": 48.0, "benign_workflow_fpr_pct": 16.67, "fuzz_latency_resilience_pct": 86.54, "op_p50_ms": 0.14, "op_p99_ms": 1.15, "os_distro_compat_pct": 57.14, "overall_setup_score_pct": 77.71, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 55.0, "transactional_lifecycle_safety_pct": 91.67, "tui_idle_wakeups_per_hr": 24000, "update_energy_reduction_vs_m0": 1.0, "update_total_j": 8117.061, "zero_regression_pct": 100.0}`
- **`S8_C2_M5_UNIVERSAL`** (2026-12-26 23:44:17 UTC): M5 + Pillar 3+4 (Capability-Tiered TUI + C1/Bidi Sanitizer + Universal Distro/Bootloader/Privilege Matrix) in KVM
  - Summary: `{"battery_energy_efficiency_pct": 48.0, "benign_workflow_fpr_pct": 8.33, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.12, "op_p99_ms": 0.95, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 91.83, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 95.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 24000, "update_energy_reduction_vs_m0": 1.0, "update_total_j": 8117.061, "zero_regression_pct": 100.0}`
- **`S8_C2_M5B_BATTERY`** (2026-12-26 23:44:17 UTC): M5b + Pillar 5 (Root-Sealed Incremental Cache + Battery Governor + 0 Hz SIGWINCH + Event-Driven Integrity) in KVM
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.09, "op_p99_ms": 0.72, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C3_M6_GRAD`** (2026-12-27 00:03:56 UTC): M6 HearthSetup v1 Live Production Graduation (H8) in air-gapped Linux 6.8 KVM VM + Offline Rust/Clang 18 BPF
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.014, "op_p99_ms": 1.8671, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C4_H9_HARDENED`** (2026-12-27 00:35:26 UTC): H9 Blue-Team Root-Cause Remediation of RC-01..RC-16 (M6=100.00%, 164/164 Rust/eBPF tests, 508/508 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0092, "op_p99_ms": 0.8651, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C5_H10_HARDENED`** (2026-12-27 01:16:53 UTC): H10 Blue-Team Root-Cause Remediation of RC-17..RC-35 + RC-16 bounds (M6=100.00%, 164/164 Rust/eBPF tests, 509/509 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0186, "op_p99_ms": 1.3965, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C6_H11_HARDENED`** (2026-12-27 01:50:06 UTC): H11 Blue-Team Root-Cause Remediation of RC-36..RC-43 (M6=100.00%, 20/20 Law 5b probes HELD, 165/165 Rust/eBPF tests, 510/510 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0103, "op_p99_ms": 0.8463, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C7_H12_HARDENED`** (2026-12-27 02:35:13 UTC): H12 Blue-Team Root-Cause Remediation of RC-44..RC-50 (M6=100.00%, 20/20 Law 5b HELD, 165/165 Rust/eBPF tests, 511/511 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.01, "op_p99_ms": 0.9175, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C8_H13_HARDENED`** (2026-12-27 03:04:37 UTC): H13 Blue-Team Root-Cause Remediation of RC-51..RC-54 (M6=100.00%, 0 RCs broken on Law 5d recheck, 165/165 Rust/eBPF tests, 512/512 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0101, "op_p99_ms": 0.8519, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C9_H14_HARDENED`** (2026-12-27 03:30:59 UTC): H14 Blue-Team Root-Cause Remediation of RC-55..RC-57 (M6=100.00%, 165/165 Rust/eBPF tests, 513/513 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0108, "op_p99_ms": 0.8332, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
- **`S8_C10_H15_HARDENED`** (2026-12-27 03:50:29 UTC): H15 Blue-Team Root-Cause Remediation of RC-58..RC-59 (M6=100.00%, 20/20 Law 5f HELD, 165/165 Rust/eBPF tests, 514/514 Python tests, gen_docs EXIT 0)
  - Summary: `{"battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "fuzz_latency_resilience_pct": 100.0, "op_p50_ms": 0.0123, "op_p99_ms": 0.8654, "os_distro_compat_pct": 100.0, "overall_setup_score_pct": 100.0, "self_protection_escalation_pct": 100.0, "steady_energy_reduction_vs_m1": 27024.09, "steady_idle_wakeups_per_hr": 0, "steady_selfprotect_j_hr": 0.01936, "terminal_ux_compat_pct": 100.0, "transactional_lifecycle_safety_pct": 100.0, "tui_idle_wakeups_per_hr": 0, "update_energy_reduction_vs_m0": 742.3, "update_total_j": 10.935, "zero_regression_pct": 100.0}`
