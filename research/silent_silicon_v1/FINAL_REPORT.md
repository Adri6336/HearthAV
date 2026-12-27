# Silent Silicon v1 (Session 10 — Phase 2) — Final Scientific Report

**Program:** Silent Silicon v1 — Phase 2: Silent Silicon & Surgical Isolation (`Workstreams 2A–2D`)  
**Branch:** `research/silent-silicon-v1` (base `main` @ `28d1dbe` strictly untouched)  
**Date:** December 27, 2026  
**Final Milestone:** **`M6★` (Law 5b UNCONDITIONAL `ACCEPT`, `H11`)**  
**Formal Research Monograph:** [`2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md`](../papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md)

---

## 1. Executive Summary

Following Session 9 (*Quiet Shield v1*, Phase 1), HearthAV closed same-UID deception, immune IPC, firewall–mesh cueing, and flood-attribution gaps—yet live source auditing against `main @ 28d1dbe` confirmed four deep Phase 2 escape hatches exploitable by autonomous AI APTs: probe-only hardware TPM 2.0 + circular on-disk `V_pkg` + unwired `offline_firmware_state` + ext4/FAT32-only `hearth-rawfs` (**2A**); missing unprivileged `dev`/`agent` ingestion-seam zones + `BenignRole` e-value shelters + 10+ unprotected user `STARTUP` persistence vectors (**2B**); unconfirmed `audit_mcp.py --allow-decisions` indirect prompt injection + software-only `hearth-ctl unlock` + unauthenticated `AutonomyCircuitBreaker.reset()` (**2C**); and complete blindness to encrypted TLS 1.3 / QUIC agentic ReAct C2 turn-taking loops plus unwired `hearth-wall → Rust HearthMesh` ingestion (**2D**).

Over **11 falsifiable hypotheses (`H1–H11`)**, **7 controlled architectures (`M0–M6★`)**, **272** SHA-256-deduplicated KVM + offline Rust 1.95 / Clang 18 eBPF benchmark probes, and **3 Independent Read-Only Red-Team Wargame Rounds** (**88** additional SHA-256-disjoint adversarial & benign-twin probes; **360** total unique items with **0** SHA-256 overlaps), **Silent Silicon v1 (`M6★`)** delivered:

- **Overall Phase 2 Score:** `22.19% → 100.00%` (**+77.81 pp**) across all four workstreams (`STTR 5.36% → 100.0%`, `SZPR 1.92% → 100.0%`, `PTAG 6.82% → 100.0%`, `ACTD 0.00% → 100.0%`, `SILO 25.00% → 100.0%`, `BEEP 64.00% → 100.0%`).
- **Zero Workflow Friction:** **`BTFR = 0.00%`** across all **40** benign KVM desktop workflows AND **`0 / 20` (0.00%)** cumulative minimal-pair benign-twin false positives across all three Red-Team rounds (browsers, HTTP/3 QUIC, HLS/DASH, VoIP/WS, SSH, git, `apt`/`dpkg`, `cargo`/`npm`/`pip`, VS Code, GNOME, non-TPM/non-FIDO2 hosts, and benign solo AI coding CLIs).
- **Battery Physics & Resource Discipline:** **`0` idle wakeups/hr** (`0 Hz` idle across all 4 workstreams), **`0.115 J/hr`** incremental steady laptop energy (**146.4×** lower than naive polling/DPI `M2` at `16.84 J/hr`, **3.48×** below the `0.40 J/hr` ceiling), **`+0 B`** `EntityState` RAM delta (`864 B` exact), **`64.0 KiB <= 80 KiB`** L2-resident `TurnTaking` 2-tier anti-eviction footprint, and **`0.014 ms`** turn-taking hot-path `p99`.
- **Adversarial Convergence:** **19 / 19** confirmed Red-Team root causes (`RC-01..RC-19`: `3 CRITICAL`, `12 HIGH`, `4 MEDIUM`) independently verified **CLOSED** across Law 4 (`15` RCs → `REJECT`) → Law 5 (`4` RCs, `0 CRITICAL` → `REJECT`) → Law 5b (**`0` new findings → UNCONDITIONAL `ACCEPT`**).
- **Engineering Verification:** **544 / 544** offline Rust 1.95 + Clang 18 eBPF tests (`10 / 10` Phase 2 proof flags, `0` Clippy `-D warnings`, `0` Rustdoc `-D warnings`, `0` Clang 18 BPF `-Werror -Wframe-larger-than=512` warnings), **3 / 3** C11 `-Werror` confinement suites, **180+ / 180+** Python tests (including `20/20` offline-rescue + `31/31` `tests/docs`), and `gen_docs.py --check` (`EXIT 0`, `3,407` local markdown links, `0` broken, `0` cycles, 100% LOC/docstring compliance).
- **No-Secure-Boot TPM 2.0 Compatibility (`ProfileC` / `MeasuredNoSecureBoot`):** First-class support for Linux OSes without UEFI Secure Boot (both **UEFI with Secure Boot disabled** and **Legacy BIOS/CSM + TPM 2.0**): `SecureBootProfile::MeasuredNoSecureBoot` (`ProfileC`) binds TPM 2.0 measured PCRs `{0, 2, 4, 8, 9, 11}` (omitting Secure Boot PCR 7 & Shim MOK PCR 14) over the same SRK-salted AES-128-CFB128 encrypted `TPM2_Unseal` + `PolicyNV` + `PolicyAuthorize` + `TPM2_Quote` + `PCR 11` latch, wired into `hearthboot-guardian --tpm-policy FILE`, while preserving strict silicon anti-downgrade on `ProfileA`/`ProfileB`-enrolled hosts (`544/544` Rust/BPF, `20/20` offline-rescue Python, `100.00%` KVM `s10_c6_m6_nosb.json`).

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
| **`M6★`** | **Silent Silicon v1 Final (`H10/H11`, 19/19 RCs Closed)** | **100.00%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.00%** | **0** | **0.115** | **539 (10/10)** | **Law 5b ACCEPT ★** |

![Silent Silicon v1 Pareto Frontier and 7-KPI Ablation](reports/figures/s10_pareto_and_ablation.png)

---

## 3. Session 10 Hypothesis Ledger (`H1–H11`)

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

---

## 4. Independent Read-Only Red-Team Convergence (`RC-01..RC-19`)

| Round | Audit Commit | Disjoint Probes | Overlap vs. Prior | Findings Found | Cumulative Closed | Benign-Twin FP | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Law 4 (`H7` on `M5`)** | `8c770c6` | 40 (30 adv + 10 benign) | `0 / 272` | **15** (3 CRIT, 9 HIGH, 3 MED) | `0 / 15` | `0 / 10` (0.00%) | `REJECT` |
| **Law 5 (`H9` on `H8`)** | `173446e` | 30 (24 adv + 6 benign) | `0 / 312` | **4** (0 CRIT, 3 HIGH, 1 MED) | `13 / 19` | `0 / 6` (0.00%) | `REJECT` |
| **Law 5b (`H11` on `H10`)** | `1704fb7` | 18 (14 adv + 4 benign) | `0 / 342` | **0** (0 CRIT, 0 HIGH, 0 MED, 0 LOW) | **`19 / 19` (100%)** | **`0 / 4` (0.00%)** | **UNCONDITIONAL `ACCEPT` ★** |
| **Cumulative Total** | — | **88 RT + 272 Master = 360** | **`0`** | **19 Total** | **`19 / 19` CLOSED** | **`0 / 20` RT + `0 / 40` KVM** | **`M6★` VERIFIED** |

![Silent Silicon v1 Red-Team Convergence and Resource Footprint](reports/figures/s10_workstreams_and_audit.png)

### Summary of Closed Root Causes (`RC-01..RC-19`)
- **CRITICAL (3/3 closed):** `RC-01` (BPF LSM `is_hearth_state_secret` protection for `authority.json`, `authority-state.json`, `authority.lock`, atomic temp files + fail-closed missing state + `/etc/hearthd/authority.pub` pin); `RC-02` (`hearthd` split-brain `Graph::serial` vs `start^(pid<<32)` lineage fusion in Rust+Python `HearthMesh`, tactic preservation via `mesh_observation_for_decision`, and reverse `Mesh→Wall` child lineage remapping); `RC-03` (strictly monotonic `discount_revoked` + `can_grant_esys()` blocking mid-compromise `execve("/usr/bin/dbus-daemon")` immunity hijack).
- **HIGH (12/12 closed):** `RC-04` (`Backup`/`PwdMgr`/`Gaming`/`Server` discount revocation + `wall.*` `>= 3.6` / `3.2` corroborated floor); `RC-05` (`hearthav audit mark-safe`/`undo-safe` CLI FIDO2 & SSH remote-session enforcement); `RC-06` (strict `allowed_actions=("undo",)` + live `poll_control()` `reset_breaker` Polkit enforcement + unauthorized IPC reply); `RC-07` (`hearth-ctl unlock` ↔ `hearth_trust::published()` signed FIDO2/Polkit protocol unification + `flock` on persistent `/var/lib/hearthd/authority-state`); `RC-08` (Btrfs non-overlapping leaf interval verification + `64 MiB` cumulative payload cap + explicit truncation gaps); `RC-09` (Btrfs `CsumStatus` fail-closed + LUKS2 `csum_alg` fail-closed + secondary JSON keyslot divergence check); `RC-10` (OpenPGP hashed vs unhashed issuer separation, `sig_type ∈ {0x00, 0x01}`, verified `0x18` subkey bindings + revocation/expiration, incomplete-anchor accounting); `RC-11` (`policy.h` 256-byte `*.pth` bound + `Code/User/settings.json` + `labels.rs` parity + opt-in `--wayland` + standalone `--allow-domain` enforcement + 27-entry PSL wildcard blocklist); `RC-12` (`TurnTaking` 2-tier `hot(128)+cold(256)+family(128)` anti-eviction slots `<= 80 KiB`, tainted `Developer`/`Browser`, `100ms`/`50ms` cadence, tainted constant-padding, multi-port family accumulation, QUIC UDP/443); `RC-16` (`stage3.rs` `CV_ANCHOR_INCOMPLETE` / `INCOMPLETE_GAP` never returning `CLEAN` on stripped/unsupported `.deb` anchors); `RC-17` (separate `fingerprint_from_hashed` vs `key_id_from_hashed` blocking unhashed sp33 shadowing); `RC-18` (lockless read-only `commit=false` pre-check + parent `(uid, gid)` ownership alignment preventing root/`User=hearthd` `EACCES`).
- **MEDIUM (4/4 closed):** `RC-13` (`crossview_snap.py` `luks_active_keyslots` collector + fail-closed missing firmware/LUKS claims in `triangulate.rs`); `RC-14` (XFS shortform directory `total = count` mixed 32/64-bit inodes); `RC-15` (Rust `hw/mod.rs` `O_NOFOLLOW|O_NOCTTY|O_CLOEXEC` + looped 10-byte header read; `ssh_sk_migrate.py` strict `^ssh:[A-Za-z0-9._-]{1,64}$` validation + `O_NOFOLLOW` `fchmod` + dir-fd `(dev, ino)` unlink); `RC-19` (case-insensitive `is_forbidden_pass_env()` blocking `npm_config_*`, `git_config_*`, `cargo_target_*`, `NODE_EXTRA_CA_CERTS`, `RUSTFLAGS`, proxy vars).

---

## 5. Production Module & Revertibility Map

All Phase 2 additions reside strictly on `research/silent-silicon-v1` (zero modifications to `main @ 28d1dbe`) and decompose cleanly along existing HearthAV subsystem boundaries:

| Workstream | Production Files Added / Hardened | Verification Anchor |
| :--- | :--- | :--- |
| **2A (Silent Silicon TPM2, `V_pkg` & RawFS)** | `HearthAV/core/crates/hearth-tpm-attest/src/{types.rs,lib.rs,hw/{mod,session,commands,attest,tests}.rs,supervisor/{mod,scenarios,scenarios_extra}.rs}`, `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs`, `HearthAV/core/crates/hearth-crossview/src/{types,triangulate}.rs`, `HearthAV/core/bins/hearthboot-guardian/src/{lib,main,stage0,stage3}.rs`, `HearthAV/core/crates/hearth-rawfs/src/{luks,btrfs,xfs,reader,lib}.rs`, `HearthAV/src/offline_rescue/{tpm2_lsk,crossview_snap}.py`, `HearthAV/tests/offline_rescue/{test_tpm2_lsk,test_crossview_snap}.py` | `87+` Rust tests (incl. `ProfileC` No-SB & anti-downgrade), `20/20` Python tests, `STTR=100%` |
| **2B (Surgical Zones, `BenignRole`/`E_sys` & `STARTUP`)** | `HearthAV/core/crates/hearth-contain/src/zone_run.rs`, `HearthAV/core/bins/hearth-ctl/src/main.rs`, `HearthAV/core/crates/hearth-dns/src/lib.rs`, `HearthAV/core/bpf/{include/hearth_maps.h,include/isolation.h,net_lsm.bpf.c}`, `HearthAV/core/crates/hearth-bpf/src/labels.rs`, `HearthAV/core/bins/hearthd/src/{zones,service}.rs`, `HearthAV/core/crates/hearth-fusion/src/mesh/{mod,efuse,tests}.rs`, `HearthAV/confinement/{lsm/policy.h,lsm/config.c,sensor/policy.h,sensor/sensor.c}`, `HearthAV/src/monitoring/{hearth_mesh,hearth_mesh_rules}.py`, `HearthAV/src/immune/hearth_immune_persist.py` | `539` workspace tests, `3/3` C `-Werror`, Clang 18 BPF `0` warnings, `SZPR=100%` |
| **2C (Physical-Touch Authority Gates & SSH-SK)** | `HearthAV/src/audit_policy/{authority_gate,ssh_sk_migrate,audit,audit_mcp,decisions}.py`, `HearthAV/system/org.hearthav.authority.policy`, `HearthAV/core/crates/hearth-trust/src/lib.rs`, `HearthAV/core/bins/hearth-ctl/src/unlock.rs`, `HearthAV/src/immune/{hearth_immune,hearth_immune_ipc}.py`, `HearthAV/src/desktop/{desktop_authority,desktop_settings}.py`, `HearthAV/tests/audit_policy/{test_authority_gate,test_ssh_sk_migrate,test_audit,test_decisions}.py` | `PTAG=100%`, `0/20` benign FP, multi-UID `User=hearthd` Docker test |
| **2D (Encrypted Agentic C2 → HearthMesh)** | `HearthAV/core/crates/hearth-wall/src/{behavior/turn_taking.rs,behavior/mod.rs,slots.rs,policy.rs}`, `HearthAV/core/bins/hearthd/src/{wall,service}.rs`, `HearthAV/core/crates/hearth-fusion/src/mesh/{mod,efuse,tests}.rs`, `HearthAV/src/monitoring/{hearth_mesh,hearth_mesh_rules}.py` | `90/90` `hearth-wall` tests (`<= 80 KiB`), `ACTD=100%`, `0%` FP across 7 benign traffic classes |

---

## 6. Honest Scientific Boundaries & Limitations (Law 7)

1. **Synthetic & Emulated Hardware Validation:** All 360 probes (272 corpus + 88 Red-Team) use deterministic RFC 2606/5737 synthetic fixtures, `MockWireTpm` bus-tap wire verifiers, and air-gapped Linux 6.8 KVM/Docker harnesses. Field validation across heterogeneous physical TPM 2.0 discrete/fTPM vendors (Infineon, Nuvoton, STMicroelectronics, AMD PSP, Intel PTT) and physical CTAP2/CTAP1 tokens (YubiKey 5, SoloKey, Nitrokey) remains an operational integration step before production release.
2. **Ubuntu `control.tar.zst` Offline Extraction:** `hearth-provenance/src/apt_anchor.rs` currently fails closed (`CV_ANCHOR_INCOMPLETE` → `INCOMPLETE_GAP`, never returning `CLEAN`) when encountering `control.tar.zst` or `control.tar.xz` `.deb` archives because zero new uncached compression crates were introduced into the offline Cargo lockfile; adding a pure-Rust `zstd` decoder in a future release will upgrade `INCOMPLETE_GAP` to full `CLEAN` verification on Ubuntu 24.04+ `.deb` mirrors.
3. **Encrypted C2 Stealth Tradeoffs:** `hearth-wall`'s deterministic 4-phase turn-taking FSM detects encrypted TLS 1.3 and QUIC/HTTP3 ReAct agentic C2 loops with `0%` false positives and zero payload decryption, while keeping benign solo AI coding CLIs strictly advisory (`<= R1`). A maximally patient adversary inserting multi-minute human-like pauses between every single tool call without touching any host credential, memory, or persistence plane remains intentionally outside solo network severing to preserve zero disruption for regular users—and is instead caught by multi-plane `HearthMesh` corroboration and Phase 2B surgical zones.
4. **Informational Defense-in-Depth Note from Law 5b:** `hearth-trust/src/lib.rs::align_owner_to_parent` uses `std::os::unix::fs::chown` inside root/hearthd-owned `0700` `/var/lib/hearthd`; migrating to zero-unsafe `std::os::unix::fs::lchown` is a minor optional polish for future maintenance.
