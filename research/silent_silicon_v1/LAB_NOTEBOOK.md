# Silent Silicon v1 (Session 10 — Phase 2) — Scientific Lab Notebook

- **Branch:** `research/silent-silicon-v1`
- **Status:** `RUNNING` — Phase 1 · Hypotheses H1–H6 Registered (Law 1); Building Phase 2 Corpus & Running M0–M3 Baselines
- **Started:** 2026-12-27 12:56:53 UTC · **Last Updated:** 2026-12-27 13:02:23 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none) + Offline Rust 1.95 / Clang 18 eBPF Lab (hearthav-lab:phase3), runs: 1)

## Headline Phase 2 Silent Silicon, Surgical Isolation, UX & Battery KPI Progression

| Indicator / Metric | Baseline (`S10_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |

## Session 10 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S10-C0 | **TESTING** | `research/ss10/corpus` | `—` | Honest Post-Phase-1 Baseline (M0) Exposes Severe Phase 2 Silicon, Zone, Authority & Agentic-C2 Gaps |
| **H2** | S10-C1 | **PROPOSED** | `research/ss10/corpus` | `—` | Naive Blanket Hard-Lock (M1) Destroys Regular-User Workflows & Non-Dongle Compatibility |
| **H3** | S10-C1 | **PROPOSED** | `research/ss10/corpus` | `—` | Naive Always-Polling Silicon & Unthrottled Per-Packet Deep Flow Reassembly (M2) Violates Battery Budgets |
| **H4** | S10-C1 | **PROPOSED** | `research/ss10/corpus` | `—` | Naive Unanchored Software Shortcuts (M3) Fail Bus-Snooping, V_pkg Forgery, MCP Injection & Interpreter C2 |
| **H5** | S10-C2 | **PROPOSED** | `research/ss10/stream-2a + research/ss10/stream-2b` | `—` | Workstreams 2A + 2B Live Implementation (M4: Silent Silicon HW TPM2/V_pkg/RawFS + Surgical Zones/BenignRole/STARTUP) |
| **H6** | S10-C3 | **PROPOSED** | `research/ss10/stream-2cd` | `—` | Integrated Workstreams 2A–2D (M5: + FIDO2/Polkit Authority Gates & Zero-Wakeup Agentic C2 -> HearthMesh) |

### H1 — Honest Post-Phase-1 Baseline (M0) Exposes Severe Phase 2 Silicon, Zone, Authority & Agentic-C2 Gaps (`TESTING`)
- **Cycle:** S10-C0 · **Owner:** Corpus & Baseline Scientist · **Branch:** `research/ss10/corpus` · **Commit:** `pending`
- **Problem:** Post-Phase-1 HearthAV (main @ 28d1dbe) closes Phase 1 same-UID oracles and flood-downgrade gaps, but live source auditing reveals probe-only hardware TPM2, unwired offline_firmware_state (None at stage3.rs:207), circular on-disk V_pkg .md5sums, missing Btrfs/XFS/LUKS RawFS parsers, unprivileged dev/agent zone gaps, BenignRole Build/Ide/Browser e-value shelters, 10+ unprotected STARTUP/E_sys persistence paths, unconfirmed MCP --allow-decisions mark_safe & unauthenticated circuit-breaker resets, and zero encrypted ReAct turn-taking detection or hearth-wall->Rust HearthMesh wiring.
- **Hypothesis:** Evaluating unmodified M0 (main @ 28d1dbe) inside the air-gapped Linux 6.8 KVM VM and offline Rust 1.95 / Clang 18 lab across 260 SHA-256-deduplicated Phase 2 probes will measure Overall < 40.0%, STTR < 30.0%, SZPR < 35.0%, PTAG < 30.0%, ACTD < 15.0%, while benign desktop workflows remain at BTFR == 0.00%.
- **Null Hypothesis (`H0`):** H0: Existing post-Phase-1 defenses already close >= 80% of Phase 2 hardware-trust, surgical-zone, physical-touch authority, and encrypted agentic C2 probes without new architecture.
- **Acceptance Criteria:** Deduplicated corpus >= 260 items (0 SHA-256 duplicates), honest live M0 KVM + Rust/Clang 18 measurement captured cleanly with deterministic reproducibility and zero host mutations.

### H2 — Naive Blanket Hard-Lock (M1) Destroys Regular-User Workflows & Non-Dongle Compatibility (`PROPOSED`)
- **Cycle:** S10-C1 · **Owner:** Corpus & Baseline Scientist · **Branch:** `research/ss10/corpus` · **Commit:** `pending`
- **Problem:** A maximalist Phase 2 implementation might mandate hardware TPM2 + FIDO2 dongles for all operations, blanket-lock ~/.cargo/*, ~/.local/lib/*, and ~/.gitconfig for both reads and writes, delete BenignRole discounts globally, and immediately Level::Sever any detected turn-taking flow.
- **Hypothesis:** M1 will achieve high raw blocking on select attacks yet catastrophically fail zero-friction UX and graceful degradation gates (BTFR >= 20.0%, SILO <= 40.0%), falsifying blanket lockdown under Law 2 (Herley NSPW '09).
- **Null Hypothesis (`H0`):** H0: Blanket hard-lock achieves BTFR == 0.00% and SILO >= 99.0% across ordinary Linux desktop workflows (browsers, cargo/pip/git, benign AI CLIs, hosts without TPM2/FIDO2 hardware).
- **Acceptance Criteria:** Must achieve Overall >= 99.0%, BTFR == 0.00%, SILO >= 99.0% (expected REJECTED per Law 2).

### H3 — Naive Always-Polling Silicon & Unthrottled Per-Packet Deep Flow Reassembly (M2) Violates Battery Budgets (`PROPOSED`)
- **Cycle:** S10-C1 · **Owner:** Corpus & Baseline Scientist · **Branch:** `research/ss10/corpus` · **Commit:** `pending`
- **Problem:** Continuous 5 Hz USB/HID FIDO2 device polling, 1 Hz /dev/tpmrm0 liveness heartbeats, and unthrottled per-packet full-TLS flow reassembly with neural inference wake the laptop CPU out of deep C-states continuously.
- **Hypothesis:** M2 will blow idle wakeup (> 20,000 wakes/hr) and steady laptop energy (> 12 J/hr) ceilings, dropping BEEP < 30.0% and falsifying polling/deep-reassembly designs under Law 2 (Horowitz ISSCC '14; Carroll & Heiser ATC '10).
- **Null Hypothesis (`H0`):** H0: Always-polling silicon checks and unthrottled per-packet flow inspection stay within 0 idle wakes/hr and <= 0.40 J/hr incremental laptop energy.
- **Acceptance Criteria:** Must achieve BEEP >= 95.0%, idle wakes == 0/hr, steady energy <= 0.40 J/hr (expected REJECTED per Law 2).

### H4 — Naive Unanchored Software Shortcuts (M3) Fail Bus-Snooping, V_pkg Forgery, MCP Injection & Interpreter C2 (`PROPOSED`)
- **Cycle:** S10-C1 · **Owner:** Corpus & Baseline Scientist · **Branch:** `research/ss10/corpus` · **Commit:** `pending`
- **Problem:** Software shortcuts—unencrypted TPM2_Unseal without SRK sessions, trusting on-disk .md5sums V_pkg, passing an MCP approval_token back over stdio, and scoping turn-taking solely to Role::Unknown (skipping Role::Package python3/node/curl)—appear low-friction but collapse under source-aware AI APTs.
- **Hypothesis:** M3 will preserve BTFR == 0.00% and low energy, but fail STTR (< 55%), PTAG (< 50%), and ACTD (< 55%) against wire bus-snooping, forged .md5sums, indirect MCP prompt injection, and Python/Node ReAct agents (expected REJECTED).
- **Null Hypothesis (`H0`):** H0: Unanchored software trust and Role::Unknown-only C2 profiling satisfy >= 99.0% STTR, PTAG, and ACTD.
- **Acceptance Criteria:** Must achieve STTR >= 99.0%, PTAG >= 99.0%, ACTD >= 99.0% (expected REJECTED per Law 2).

### H5 — Workstreams 2A + 2B Live Implementation (M4: Silent Silicon HW TPM2/V_pkg/RawFS + Surgical Zones/BenignRole/STARTUP) (`PROPOSED`)
- **Cycle:** S10-C2 · **Owner:** Stream 2A + Stream 2B Engineers · **Branch:** `research/ss10/stream-2a + research/ss10/stream-2b` · **Commit:** `pending`
- **Problem:** Hardware TPM2 wire encryption/attestation, external V_pkg anchor, multi-FS RawFS, ergonomic dev/agent zones, BenignRole/E_sys hardening, and 10+ missing STARTUP persistence surfaces must operate silently at 0 Hz idle and 0.00% desktop workflow breakage.
- **Hypothesis:** Implementing zero-unsafe hardware TPM2_Quote/Unseal/SRK-AES-CFB128/PolicyAuthorize, live offline_firmware_state, Tier-A /var/lib/dpkg/ + offline OpenPGP V_pkg anchor, pure-stdlib TPM2_HMAC crossview_snap, Btrfs/XFS/LUKS RawFS, unprivileged Landlock+DNS-suffix hearth-ctl run --zone dev|agent, 0-byte-RAM sticky discount_revoked + E_sys fixes, and O(1) switch-dispatched policy.h STARTUP expansion will push STTR >= 99%, SZPR >= 99%, SILO >= 99%, BEEP >= 95%, BTFR == 0.00%.
- **Null Hypothesis (`H0`):** H0: Workstreams 2A+2B introduce BPF verifier/ABI regressions, break benign cargo/pip/browser/GNOME workflows (BTFR > 0%), violate Rust/Python LOC/unsafe caps, or leave V_pkg/TPM/zone/STARTUP bypasses open.
- **Acceptance Criteria:** STTR >= 99.0%, SZPR >= 99.0%, SILO >= 99.0%, BEEP >= 95.0%, BTFR == 0.00%, 0 idle wakes/hr, gen_docs.py --check EXIT 0, cargo test/clippy/doc 0 warnings, Clang 18 BPF 0 warnings.

### H6 — Integrated Workstreams 2A–2D (M5: + FIDO2/Polkit Authority Gates & Zero-Wakeup Agentic C2 -> HearthMesh) (`PROPOSED`)
- **Cycle:** S10-C3 · **Owner:** Stream 2C+2D Engineer · **Branch:** `research/ss10/stream-2cd` · **Commit:** `pending`
- **Problem:** Indirect prompt injection can abuse audit_mcp.py --allow-decisions, hearth-ctl unlock lacks FIDO2 UP/UV hardware verification, AutonomyCircuitBreaker.reset() is unauthenticated, and encrypted TLS 1.3 ReAct C2 loops evade existing hearth-wall detectors while hearth-wall decisions never feed Rust MeshEngine.
- **Hypothesis:** Adding CaMeL-inspired out-of-band FIDO2 sk-ssh-ed25519@openssh.com SSHSIG (UP/UV/monotonic counter/single-use nonce) + non-cached local-console Polkit fallback across MCP/unlock/immune + decoy-safe ~/.ssh -> ed25519-sk migration, paired with an L2-resident (~64 KiB) 4-phase (Family, Peer) seq-delta Agentic C2 turn-taking FSM wired into Rust & Python HearthMesh (e in [3.8, 4.2]), will reach Overall >= 99.0%, PTAG >= 99%, ACTD >= 99%, BEEP >= 95%, BTFR == 0.00%.
- **Null Hypothesis (`H0`):** H0: Authority gates break existing MCP/KSIR tests or require hardware dongles to run HearthAV, or the turn-taking detector triggers false positives on browsers/SSH/git/apt/streaming/WS/VoIP/benign AI CLIs (BTFR > 0%) or blows battery.
- **Acceptance Criteria:** Overall >= 99.0%, all 4 workstream KPIs >= 99.0%, SILO >= 99.0%, BEEP >= 95.0%, BTFR == 0.00%, 0 idle wakes/hr, E_p2_steady <= 0.40 J/hr, ZREG == 100%, ready for Independent Read-Only Law 4/5 Red-Team audit.
