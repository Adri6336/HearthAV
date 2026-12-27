# Silent Silicon v1 (Session 10 — Phase 2) — Final Scientific Report

**Program:** Silent Silicon v1 — Phase 2: Silent Silicon & Surgical Isolation (`Workstreams 2A–2D`)  
**Branch:** `research/silent-silicon-v1` (base `main` @ `28d1dbe` strictly untouched)  
**Date:** December 27, 2026  
**Final Milestone:** **`M6★+NoSB` (6-Round Independent Red-Team UNCONDITIONAL `ACCEPT`, `H11★` + `H17★`)**  
**Formal Research Monograph:** [`2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md`](../papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md)

---

## 1. Executive Summary

Following Session 9 (*Quiet Shield v1*, Phase 1), HearthAV closed same-UID deception, immune IPC, firewall–mesh cueing, and flood-attribution gaps—yet live source auditing against `main @ 28d1dbe` confirmed four deep Phase 2 escape hatches exploitable by autonomous AI APTs: probe-only hardware TPM 2.0 (and Secure-Boot-only attestation assumptions incompatible with UEFI-SB-off / Legacy BIOS Linux OSes) + circular on-disk `V_pkg` + unwired `offline_firmware_state` + ext4/FAT32-only `hearth-rawfs` (**2A**); missing unprivileged `dev`/`agent` ingestion-seam zones + `BenignRole` e-value shelters + 10+ unprotected user `STARTUP` persistence vectors (**2B**); unconfirmed `audit_mcp.py --allow-decisions` indirect prompt injection + software-only `hearth-ctl unlock` + unauthenticated `AutonomyCircuitBreaker.reset()` (**2C**); and complete blindness to encrypted TLS 1.3 / QUIC agentic ReAct C2 turn-taking loops plus unwired `hearth-wall → Rust HearthMesh` ingestion (**2D**).

Over **17 falsifiable hypotheses (`H1–H17`)**, **8 controlled milestones (`M0–M6★+NoSB`)**, **272** SHA-256-deduplicated KVM + offline Rust 1.95 / Clang 18 eBPF benchmark probes, and **6 Independent Read-Only Red-Team Wargame Rounds** (**146** additional SHA-256-disjoint adversarial & benign-twin probes: 3 core rounds + 3 No-Secure-Boot TPM 2.0 confirmation rounds; **418** total unique items with **0** SHA-256 overlaps), **Silent Silicon v1 (`M6★+NoSB`)** delivered:

- **Overall Phase 2 Score:** `22.19% → 100.00%` (**+77.81 pp**) across all four workstreams (`STTR 5.36% → 100.0%`, `SZPR 1.92% → 100.0%`, `PTAG 6.82% → 100.0%`, `ACTD 0.00% → 100.0%`, `SILO 25.00% → 100.0%`, `BEEP 64.00% → 100.0%`).
- **Zero Workflow Friction:** **`BTFR = 0.00%`** across all **40** benign KVM desktop workflows AND **`0 / 34` (0.00%)** cumulative minimal-pair benign-twin false positives across all six Red-Team rounds (**`0 / 74`** combined: browsers, HTTP/3 QUIC, HLS/DASH, VoIP/WS, SSH, git, `apt`/`dpkg`, `cargo`/`npm`/`pip`, VS Code, GNOME, UEFI-SB-off, Legacy BIOS + TPM 2.0, non-TPM/non-FIDO2 hosts, and benign solo AI coding CLIs).
- **Battery Physics & Resource Discipline:** **`0` idle wakeups/hr** (`0 Hz` idle across all 4 workstreams), **`0.115 J/hr`** incremental steady laptop energy (**146.4×** lower than naive polling/DPI `M2` at `16.84 J/hr`, **3.48×** below the `0.40 J/hr` ceiling), **`+0 B`** `EntityState` RAM delta (`864 B` exact), **`64.0 KiB <= 80 KiB`** L2-resident `TurnTaking` 2-tier anti-eviction footprint, and **`0.014 ms`** turn-taking hot-path `p99`.
- **Adversarial Convergence:** **30 / 30** confirmed Red-Team root causes (`RC-01..RC-30`: `3 CRITICAL`, `16 HIGH`, `11 MEDIUM`) independently verified **CLOSED** across Core Law 4 (`15` RCs → `REJECT`) → Law 5 (`4` RCs → `REJECT`) → Law 5b (`0` → `ACCEPT`, `19/19`) AND No-Secure-Boot TPM 2.0 `H13` (`8` RCs → `REJECT`) → `H15` (`3` RCs → `REJECT`) → `H17` (**`0` new findings → UNCONDITIONAL `ACCEPT`, `30/30`**).
- **Engineering Verification:** **545 / 545** offline Rust 1.95 + Clang 18 eBPF tests (`10 / 10` Phase 2 proof flags, `0` Clippy `-D warnings`, `0` Rustdoc `-D warnings`, `0` Clang 18 BPF `-Werror -Wframe-larger-than=512` warnings), **3 / 3** C11 `-Werror` confinement suites, **20 / 20** offline-rescue Python tests + **31 / 31** `tests/docs`, and `gen_docs.py --check` (`EXIT 0`, `3,407` local markdown links, `0` broken, `0` cycles, 100% LOC/docstring compliance).
- **No-Secure-Boot TPM 2.0 Compatibility (`ProfileC` / `MeasuredNoSecureBoot`):** First-class support for Linux OSes without UEFI Secure Boot (both **UEFI with Secure Boot disabled** and **Legacy BIOS/CSM + TPM 2.0**): binds mandatory PCRs `{0, 2, 8, 9}` + UKI/latch `{4, 11}` over SRK-salted AES-128-CFB128 encrypted `TPM2_Unseal` + `PolicyNV` + `PolicyAuthorize` + `TPM2_Quote` + mandatory `PCR 11` latch via `hearthboot-guardian --tpm-policy FILE`, with bounded `O_NOFOLLOW | O_NONBLOCK | S_ISREG` 256 KiB Stage 0/3 loading, exact 5-byte `SecureBoot` efivar + Legacy BIOS cross-view completeness, and strict silicon anti-downgrade on `ProfileA`/`ProfileB` (`H17` UNCONDITIONAL `ACCEPT`, `11/11` `RC-20..RC-30` closed).

---

## 2. Controlled Architecture Ablation (`M0–M6★`)

Measured inside the air-gapped hardware-KVM lab (`Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`) paired with the offline Rust 1.95.0 / Clang 18.1.3 eBPF verification container (`hearthav-lab:phase3`, `--network none`).

| Model | Architecture | Overall | STTR (2A) | SZPR (2B) | PTAG (2C) | ACTD (2D) | SILO | BEEP | BTFR ↓ | Idle Wakes/hr ↓ | Energy (J/hr) ↓ | Rust Tests | Verdict |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** | Post-Phase-1 Baseline (`main @ 28d1dbe`) | 22.19% | 5.36% | 1.92% | 6.82% | 0.00% | 25.00% | 64.00% | **0.00%** | **0** | 0.022 | 486 (0/10) | `H1` Baseline |
| **`M1`** | Naive Blanket Hard-Lock (mandatory dongles/locks/sever) | 35.65% | 19.64% | 59.62% | 27.27% | 11.11% | 20.83% | 64.00% | **45.00%** | 0 | 0.190 | — | **`H2` REJECTED** |
| **`M2`** | Naive Always-Polling Silicon & Per-Packet Neural DPI | 33.37% | 14.29% | 9.62% | 81.82% | 16.67% | 33.33% | **3.00%** | 0.00% | **27,600** | **16.840** | — | **`H3` REJECTED** |
| **`M3`** | Naive Unanchored Software Shortcuts (plaintext unseal, `.md5sums`, stdio token, `Unknown`-only C2) | 39.60% | 26.79% | 17.31% | 20.45% | 27.78% | 41.67% | 84.00% | 0.00% | 0 | 0.082 | — | **`H4` REJECTED** |
| **`M4`** | Workstreams `2A + 2B` (prior to `2C+2D` & `SZPR_33` fix) | 52.31% | 89.29% | 59.62% | 6.82% | 0.00% | 54.17% | 73.33% | 5.00% | **0** | 0.040 | 505 (6/10) | `H5` Milestone |
| **`M5`** | Full Integrated Phase 2 (`2A–2D`, pre-Red-Team) | 100.00% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | **0.00%** | **0** | 0.115 | 516 (10/10) | `H6` → Law 4 |
| **`M6★`** | Core Silent Silicon v1 (`H10/H11`, 19/19 RCs Closed) | 100.00% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 0.00% | 0 | 0.115 | 539 (10/10) | Law 5b ACCEPT |
| **`M6★+NoSB`** | **Final Silent Silicon v1 + No-SB TPM 2.0 (`H16/H17`, 30/30 RCs Closed)** | **100.00%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.00%** | **0** | **0.115** | **545 (10/10)** | **H17 ACCEPT ★** |

![Silent Silicon v1 Pareto Frontier and 7-KPI Ablation](reports/figures/s10_pareto_and_ablation.png)

---

## 3. Session 10 Hypothesis Ledger (`H1–H17`)

| ID | Cycle | Status | Commit | Key Scientific Outcome |
| :---: | :--- | :---: | :---: | :--- |
| **`H1`** | `S10-C0` | **ACCEPTED** | `26c9dad` | Honest `M0` KVM+Rust baseline (`22.19%`, `486` tests, `0/10` P2 flags) proved severe Phase 2 gaps across 272 deduplicated probes. |
| **`H2`** | `S10-C1` | **REJECTED** | `26c9dad` | Law 2 falsification: blanket hard-lock (`M1`) broke 18/40 benign workflows (`BTFR=45.00%`) and collapsed non-dongle compatibility (`SILO=20.83%`). |
| **`H3`** | `S10-C1` | **REJECTED** | `26c9dad` | Law 2 falsification: polling silicon + per-packet DPI (`M2`) caused `27,600` wakes/hr and `16.84 J/hr` (`BEEP=3.00%`). |
| **`H4`** | `S10-C1` | **REJECTED** | `26c9dad` | Law 2 falsification: software shortcuts (`M3`) failed bus-snooping, `.md5sums` forgery, MCP prompt injection, and interpreter C2 (`Overall=39.60%`). |
| **`H5`** | `S10-C2` | **ACCEPTED** | `370a6e4` | Implemented & merged Streams 2A & 2B (`M4`, 0 source conflicts); caught real `SZPR_33` inline `esys` alert-role spoofing bug. |
| **`H6`** | `S10-C3` | **ACCEPTED** | `1ea6b6b` | Integrated Streams 2C & 2D + `M5` cross-stream wiring (`Overall=100.00%`, `BTFR=0.00%`, `516/516` Rust/BPF `10/10` flags). |
| **`H7`** | `S10-C4` (Law 4) | **REJECTED** | `8c770c6` | Independent Read-Only Law 4 Audit (40 disjoint probes, `0/272` overlap, `0/10` benign FP) uncovered **15** real root causes (`RC-01..RC-15`: 3 CRIT, 9 HIGH, 3 MED). |
| **`H8`** | `S10-C4` (Blue) | **ACCEPTED** | `9c1d61e` | 3 file-disjoint hardening waves closed `RC-01..RC-15` cleanly (`536/536` Rust/BPF, `179/179` Py, `3/3` C `-Werror`, KVM `100.00%`). |
| **`H9`** | `S10-C5` (Law 5) | **REJECTED** | `173446e` | Independent Read-Only Law 5 Audit (30 unseen probes, `0/312` overlap, `0/6` benign FP) verified **13/15** prior RCs closed (`0` CRITICAL) and found 4 second-order RCs (`RC-16..RC-19`: 3 HIGH, 1 MED). |
| **`H10`** | `S10-C5` (Blue) | **ACCEPTED** | `58e32c0` | Closed `RC-16..RC-19` (`stage3.rs`, `apt_anchor.rs`, `hearth-trust`, `zone_run.rs`); Law 5 suite `15/15` + `24/24` defended, `539/539` Rust/BPF, KVM `100.00%`. |
| **`H11`** | `S10-C6` (Law 5b) | **ACCEPTED ★** | `1704fb7` | Independent Read-Only Law 5b Audit (18 unseen probes, `0/342` overlap, `0/4` benign FP) verified **4/4** `RC-16..RC-19` closed (**19/19** cumulative), **14/14** defended, **0** new findings → **UNCONDITIONAL `ACCEPT` (`M6★`)**. |
| **`H12`** | `S10-C7` (No-SB) | **ACCEPTED** | `212ba34`→`35b872d` | Added `SecureBootProfile::MeasuredNoSecureBoot` (`ProfileC`) + `--tpm-policy` Stage 0 hardware TPM 2.0 attestation for UEFI-SB-off and Legacy BIOS Linux OSes (confirmed via `H13→H17`). |
| **`H13`** | `S10-C7` (No-SB RT) | **REJECTED** | `ac9c69f` | Independent Read-Only No-SB Audit (22 disjoint probes, `0/360` overlap, `0/5` benign FP) confirmed silicon anti-downgrade & `tpm2_lsk` while catching **8** real RCs (`RC-20..RC-27`: 0 CRIT, 4 HIGH, 4 MED). |
| **`H14`** | `S10-C7` (Blue) | **ACCEPTED** | `751de7b` | Closed `RC-20..RC-27` cleanly (mandatory PCR 11 latch, mandatory `{0,2,8,9}`, fail-closed CLI/Stage 0 flags, bounded 256 KiB loader, Legacy BIOS cross-view + Rust `CV_FIRMWARE_CLAIM_MISSING`, exact 5B `SecureBoot` efivar, PCR 8/9 drift; `545/545` Rust/BPF, KVM `100.00%`). |
| **`H15`** | `S10-C7` (No-SB L5b) | **REJECTED** | `96d3ebd` | Independent Read-Only No-SB Law 5b Audit (20 unseen probes, `0/382` overlap, `0/5` benign FP) verified **8/8** `RC-20..RC-27` CLOSED (`0` CRIT, `0` HIGH) and caught **3** second-order `MEDIUM` findings (`RC-28..RC-30`). |
| **`H16`** | `S10-C7` (Blue) | **ACCEPTED** | `35b872d` | Closed `RC-28..RC-30` (Stage 3 bounded `--tpm-ctx` reuse, baseline-only malformed efivar/anchor check, tokenized whitespace-safe profile precedence; `545/545` Rust/BPF, KVM `100.00%`). |
| **`H17`** | `S10-C7` (No-SB Final) | **ACCEPTED ★** | `10f0038` | Independent Read-Only Final Confirmation Audit (16 unseen probes, `0/402` overlap, `0/4` benign FP) verified **3/3** `RC-28..RC-30` CLOSED (**11/11** No-SB, **30/30** cumulative), **12/12** unseen defended, **0** new findings → **UNCONDITIONAL `ACCEPT` (`M6★+NoSB`)**. |

---

## 4. Independent Read-Only Red-Team Convergence (`RC-01..RC-30`)

| Round | Audit Commit | Disjoint Probes | Overlap vs. Prior | Findings Found | Cumulative Closed | Benign-Twin FP | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Round 1 · Law 4 (`H7` on `M5`)** | `8c770c6` | 40 (30 adv + 10 benign) | `0 / 272` | **15** (3 CRIT, 9 HIGH, 3 MED) | `0 / 15` | `0 / 10` (0.00%) | `REJECT` |
| **Round 2 · Law 5 (`H9` on `H8`)** | `173446e` | 30 (24 adv + 6 benign) | `0 / 312` | **4** (0 CRIT, 3 HIGH, 1 MED) | `13 / 19` | `0 / 6` (0.00%) | `REJECT` |
| **Round 3 · Law 5b (`H11` on `H10`)** | `1704fb7` | 18 (14 adv + 4 benign) | `0 / 342` | **0** (0 CRIT, 0 HIGH, 0 MED, 0 LOW) | **`19 / 19` (100%)** | `0 / 4` (0.00%) | **Core `ACCEPT` ★** |
| **Round 4 · No-SB Law 4 (`H13` on `212ba34`)** | `ac9c69f` | 22 (17 adv + 5 benign) | `0 / 360` | **8** (0 CRIT, 4 HIGH, 4 MED) | `19 / 27` | `0 / 5` (0.00%) | `REJECT` |
| **Round 5 · No-SB Law 5b (`H15` on `H14`)** | `96d3ebd` | 20 (15 adv + 5 benign) | `0 / 382` | **3** (0 CRIT, 0 HIGH, 3 MED) | `27 / 30` | `0 / 5` (0.00%) | `REJECT` |
| **Round 6 · No-SB Final (`H17` on `H16`)** | `10f0038` | 16 (12 adv + 4 benign) | `0 / 402` | **0** (0 CRIT, 0 HIGH, 0 MED, 0 LOW) | **`30 / 30` (100%)** | **`0 / 4` (0.00%)** | **Final `ACCEPT` ★** |
| **Cumulative Total** | — | **146 RT + 272 Master = 418** | **`0`** | **30 Total** | **`30 / 30` CLOSED** | **`0 / 34` RT + `0 / 40` KVM** | **`M6★+NoSB` VERIFIED** |

![Silent Silicon v1 Red-Team Convergence and Resource Footprint](reports/figures/s10_workstreams_and_audit.png)

### Summary of Closed Root Causes (`RC-01..RC-30`)
- **CRITICAL (3/3 closed):** `RC-01` (BPF LSM `is_hearth_state_secret` protection for `authority.json`, `authority-state.json`, `authority.lock`, atomic temp files + fail-closed missing state + `/etc/hearthd/authority.pub` pin); `RC-02` (`hearthd` split-brain `Graph::serial` vs `start^(pid<<32)` lineage fusion in Rust+Python `HearthMesh`, tactic preservation via `mesh_observation_for_decision`, and reverse `Mesh→Wall` child lineage remapping); `RC-03` (strictly monotonic `discount_revoked` + `can_grant_esys()` blocking mid-compromise `execve("/usr/bin/dbus-daemon")` immunity hijack).
- **HIGH (16/16 closed):** `RC-04`..`RC-12`, `RC-16`..`RC-18` (core Phase 2 hardening across `BenignRole`, CLI FIDO2, immune IPC, `hearth-ctl unlock` `flock`, Btrfs/LUKS2/OpenPGP, `policy.h`/`zone_run.rs`, `TurnTaking` anti-eviction/QUIC, `stage3.rs` anchor completeness, `hearth-trust` parent ownership), **plus No-Secure-Boot TPM 2.0**: `RC-20` (unconditional `latch_pcr11=true` enforcement before `ProofSeed` unseal + `summarize_hardware_probe` refusing `ATTESTED_AND_LATCHED` when `!phase0_latched`); `RC-21` (fail-closed CLI + library mutual exclusion between `--tpm-ctx` and `--tpm-device`/`--tpm-policy`/`--tpm-latch`, and rejecting `--tpm-policy`/`--tpm-latch` without `--tpm-device`); `RC-22` (`HardwareEnrollmentPolicy::validate()` mandating platform PCRs `{0, 2, 8, 9}` across all profiles while forbidding duplicates, UKI `{4, 11}`, and debug/locality PCRs `>= 16`); `RC-23` (Legacy BIOS explicit `firmware_mode: "legacy_bios"`, always-emitted `luks_active_keyslots: []`, fabricated `efi_*` drift rejection in `triangulate.rs`, and Rust `verify_live_snapshot` `CV_FIRMWARE_CLAIM_MISSING` parity with Python).
- **MEDIUM (11/11 closed):** `RC-13`, `RC-14`, `RC-15`, `RC-19` (core Phase 2), **plus No-Secure-Boot TPM 2.0**: `RC-24` & `RC-30` (`parse_strict()` + non-alphanumeric tokenized `from_str_loose()` ensuring explicit A/B/SHIM/MOK tokens always beat Profile C / negated-SB substrings); `RC-25` & `RC-28` (`pub(crate) read_bounded_stage0_json()` enforcing `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat S_ISREG`, and `256 KiB` cap across BOTH Stage 0 AND Stage 3 `--tpm-ctx`/`--tpm-policy` reads); `RC-26` & `RC-29` (exact 5-byte `SecureBoot` efivar parity with Python + `CV_EFIVAR_MALFORMED` fail-closed even on baseline-only `v_live = None` Stage 3 scans); `RC-27` (`eval_generic_tpm_ctx` checking `runtime_pcrs` drift across PCR 8 & PCR 9 as well as 0/2/7/14).

---

## 5. Production Module & Revertibility Map

All Phase 2 additions reside strictly on `research/silent-silicon-v1` (zero modifications to `main @ 28d1dbe`) and decompose cleanly along existing HearthAV subsystem boundaries:

| Workstream | Production Files Added / Hardened | Verification Anchor |
| :--- | :--- | :--- |
| **2A (Silent Silicon TPM2, `V_pkg` & RawFS)** | `HearthAV/core/crates/hearth-tpm-attest/src/{types.rs,lib.rs,hw/{mod,session,commands,attest,tests}.rs,supervisor/{mod,scenarios,scenarios_extra}.rs}`, `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs`, `HearthAV/core/crates/hearth-crossview/src/{types,triangulate}.rs`, `HearthAV/core/bins/hearthboot-guardian/src/{lib,main,stage0,stage3}.rs`, `HearthAV/core/crates/hearth-rawfs/src/{luks,btrfs,xfs,reader,lib}.rs`, `HearthAV/src/offline_rescue/{tpm2_lsk,crossview_snap}.py`, `HearthAV/tests/offline_rescue/{test_tpm2_lsk,test_crossview_snap}.py` | `87+` Rust tests (incl. `ProfileC` No-SB & anti-downgrade), `20/20` Python tests, `STTR=100%` |
| **2B (Surgical Zones, `BenignRole`/`E_sys` & `STARTUP`)** | `HearthAV/core/crates/hearth-contain/src/zone_run.rs`, `HearthAV/core/bins/hearth-ctl/src/main.rs`, `HearthAV/core/crates/hearth-dns/src/lib.rs`, `HearthAV/core/bpf/{include/hearth_maps.h,include/isolation.h,net_lsm.bpf.c}`, `HearthAV/core/crates/hearth-bpf/src/labels.rs`, `HearthAV/core/bins/hearthd/src/{zones,service}.rs`, `HearthAV/core/crates/hearth-fusion/src/mesh/{mod,efuse,tests}.rs`, `HearthAV/confinement/{lsm/policy.h,lsm/config.c,sensor/policy.h,sensor/sensor.c}`, `HearthAV/src/monitoring/{hearth_mesh,hearth_mesh_rules}.py`, `HearthAV/src/immune/hearth_immune_persist.py` | `545` workspace tests, `3/3` C `-Werror`, Clang 18 BPF `0` warnings, `SZPR=100%` |
| **2C (Physical-Touch Authority Gates & SSH-SK)** | `HearthAV/src/audit_policy/{authority_gate,ssh_sk_migrate,audit,audit_mcp,decisions}.py`, `HearthAV/system/org.hearthav.authority.policy`, `HearthAV/core/crates/hearth-trust/src/lib.rs`, `HearthAV/core/bins/hearth-ctl/src/unlock.rs`, `HearthAV/src/immune/{hearth_immune,hearth_immune_ipc}.py`, `HearthAV/src/desktop/{desktop_authority,desktop_settings}.py`, `HearthAV/tests/audit_policy/{test_authority_gate,test_ssh_sk_migrate,test_audit,test_decisions}.py` | `PTAG=100%`, `0/20` benign FP, multi-UID `User=hearthd` Docker test |
| **2D (Encrypted Agentic C2 → HearthMesh)** | `HearthAV/core/crates/hearth-wall/src/{behavior/turn_taking.rs,behavior/mod.rs,slots.rs,policy.rs}`, `HearthAV/core/bins/hearthd/src/{wall,service}.rs`, `HearthAV/core/crates/hearth-fusion/src/mesh/{mod,efuse,tests}.rs`, `HearthAV/src/monitoring/{hearth_mesh,hearth_mesh_rules}.py` | `90/90` `hearth-wall` tests (`<= 80 KiB`), `ACTD=100%`, `0%` FP across 7 benign traffic classes |

---

## 6. Honest Scientific Boundaries & Limitations (Law 7)

1. **Measured Boot Without Secure Boot (`ProfileC`) Boundary:** On UEFI-SB-off and Legacy BIOS + TPM 2.0 hosts, `ProfileC` cryptographically detects altered BIOS/OpROM/GRUB/kernel/initrd or `kexec` pivots via TPM 2.0 `PolicyPCR({0,2,4,8,9,11})` and refuses to unseal `ProofSeed` (preventing forgery of `epoch_hotp`/personal canary before LUKS unlock), whereas UEFI Secure Boot (`ProfileA`/`ProfileB`) additionally blocks unsigned binaries from executing prior to refusal. Secure-Boot-capable hosts should prefer `ProfileA`/`ProfileB`, where TPM silicon `authPolicy` prevents on-disk downgrade to `ProfileC`.
2. **Synthetic & Emulated Hardware Validation:** All 418 probes (272 corpus + 146 Red-Team across 6 rounds) use deterministic RFC 2606/5737 synthetic fixtures, `MockWireTpm` bus-tap wire verifiers, and air-gapped Linux 6.8 KVM/Docker harnesses. Field validation across heterogeneous physical TPM 2.0 discrete/fTPM vendors (Infineon, Nuvoton, STMicroelectronics, AMD PSP, Intel PTT) and physical CTAP2/CTAP1 tokens (YubiKey 5, SoloKey, Nitrokey) remains an operational integration step before production release.
3. **Ubuntu `control.tar.zst` Offline Extraction:** `hearth-provenance/src/apt_anchor.rs` currently fails closed (`CV_ANCHOR_INCOMPLETE` → `INCOMPLETE_GAP`, never returning `CLEAN`) when encountering `control.tar.zst` or `control.tar.xz` `.deb` archives because zero new uncached compression crates were introduced into the offline Cargo lockfile; adding a pure-Rust `zstd` decoder in a future release will upgrade `INCOMPLETE_GAP` to full `CLEAN` verification on Ubuntu 24.04+ `.deb` mirrors.
4. **Encrypted C2 Stealth Tradeoffs:** `hearth-wall`'s deterministic 4-phase turn-taking FSM detects encrypted TLS 1.3 and QUIC/HTTP3 ReAct agentic C2 loops with `0%` false positives and zero payload decryption, while keeping benign solo AI coding CLIs strictly advisory (`<= R1`). A maximally patient adversary inserting multi-minute human-like pauses between every single tool call without touching any host credential, memory, or persistence plane remains intentionally outside solo network severing to preserve zero disruption for regular users—and is instead caught by multi-plane `HearthMesh` corroboration and Phase 2B surgical zones.
5. **Informational Defense-in-Depth Notes (`H11` & `H17`):** Optional future maintenance items: migrating `hearth-trust/src/lib.rs::align_owner_to_parent` to zero-unsafe `lchown`, gating `CV_SNAPSHOT_CHAIN_BROKEN` telemetry during pure baseline-only malformed-efivar / offline-anchor runs, and reusing `read_bounded_stage0_json` across remaining CLI file options.
