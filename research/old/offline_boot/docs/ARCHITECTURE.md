# HearthAV Research Branch 2 — Unified Master Architecture: HearthBoot & HearthProbe

**Document ID:** `HAB2-MASTER-ARCH-01`  
**Role:** Principal Research Director — HearthAV Research Branch 2  
**Status:** Authoritative Cycle 1 Master Blueprint  
**Target Platform:** Ordinary x86-64 UEFI Linux Desktops (Pop!_OS, Ubuntu, Debian, Fedora, Arch; UEFI ≥ 2.7, TPM 2.0; AArch64 engine portability)  
**Companion Specifications:**
- [01_existing_stack_audit.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/01_existing_stack_audit.md) — Existing HearthAV Stack Audit, Invariants & 38 Edge Cases
- [02_validation_threat_matrix.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/02_validation_threat_matrix.md) — Defensive Evaluation & Synthetic Benchmark Matrix (`D1–D6`, `NEG-01..12`)
- [03_hearthboot_architecture.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/03_hearthboot_architecture.md) — HearthBoot Pre-OS Bootloader, TPM2 Attestation & Zero-Mount Forensics
- [04_hearthprobe_deep_engine.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/04_hearthprobe_deep_engine.md) — HearthProbe Five-Tier Deep Offline File Investigation Engine
- [HYPOTHESES_AND_TEST_MATRIX.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/HYPOTHESES_AND_TEST_MATRIX.json) — 12 Falsifiable Scientific Hypotheses (`H1–H12`) Across All 6 Pillars

---

## 1. Executive Summary & Architectural Mission

HearthAV 4.x established disciplined offline security invariants across [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py), [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c), [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py), [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py), [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/inspection.py), and [engine.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/engine.c). Yet four structural ceilings prevent the existing stack from detecting persistent Linux kernel rootkits, bootkits, early-userspace implants, and novel zero-day payloads on ordinary desktops:

1. **Manual-Media Friction:** Requiring users to prepare external non-bootable ISOs, configure live-OS LVM filters, and manually mount partitions confines offline inspection to rare post-incident triage.
2. **Ring-0 VFS & Privileged Storage-Parser Exposure:** Mounting untrusted `ext4`/`vfat` volumes (`ro,noload`) still executes hundreds of thousands of lines of Ring-0 filesystem code on attacker-crafted metadata while skipping committed `jbd2` transactions and hiding raw disk/slack/orphan-inode artifacts.
3. **Absence of Pre-OS Cryptographic Authenticity & Cross-View Ground Truth:** A compromised live OS can fake reboot/scan screens, phish LUKS passphrases, or cloak files/content/modules from live inspection without an authenticated offline baseline to expose the lie.
4. **Signature & Shallow-Heuristic Ceilings:** Stock `libclamav` and fixed-window regex heuristics fail deterministically against stripped static multi-language binaries (Go, Rust, Zig, Nim, musl-C, raw ASM), multi-segment initramfs implants, compressed `.ko*` LKMs, `EM_BPF` objects, multi-layer XOR/encoding chains, and format polyglots.

**HearthAV Research Branch 2** resolves all four ceilings by uniting two tightly coupled, zero-cloud, local-first subsystems across six research pillars (`A`–`F`):

- **HearthBoot (Pillars A, B, E):** A fire-and-forget, Authenticode-signed monolithic **Unified Kernel Image (UKI)** launched via one-shot UEFI `BootNext` hardware cold reset, attested by **TPM 2.0 SHA-256 PCR policies + `NV_MIN_VER`/`NV_SCAN_EPOCH` counters + Phase-0 PCR 11 hardware latch**, protected by **local user-verifiable anti-spoofing proofs**, executing **zero-mount userspace raw-disk & filesystem forensics** (MBR/GPT/gaps, LUKS2, LVM2, FAT32, ext4 + in-memory JBD2) and deterministic **Live-vs-Offline Cross-View Truth** triangulation.
- **HearthProbe + Kernel/Boot Structural Inspector (Pillars C, D, F):** A native-speed, zero-cloud, five-tier static forensic engine (`hearthprobe-core` in static C11 + optional `hearthprobe-py`) that combines **Tier 0 OS package provenance**, **Tier 1 information-theoretic & polyglot/structural triage**, **Tier 2 language-agnostic direct syscall & runtime capability extraction** (plus Pillar C multi-segment initramfs, UEFI PE32+/UKI, `.ko*`, and `EM_BPF` structural inspection), **Tier 3 bounded universal de-obfuscation & script AST intent**, and **Tier 4 correlation-grouped Bayesian evidence fusion** with strict fail-closed coverage accounting (`INCOMPLETE_GAP`).

### Core Engineering Tenets
1. **Zero-Cloud Sovereignty:** Every key, TPM2 object, provenance oracle, authenticity proof, and verdict operates 100% locally without network drivers or external services.
2. **Zero-Trust Toward the Live OS:** The live OS kernel and userspace are assumed potentially hostile; authenticity, anti-rollback, anti-replay, and cross-view truth are anchored in UEFI Secure Boot, TPM 2.0 silicon, and offline raw storage.
3. **Zero-Mount Evidence Immutability:** Target OS filesystems are never mounted by the Guardian kernel and never modified by a single bit (`sha256_before == sha256_after`).
4. **Structural Detection Over Brittle Signatures:** Detection targets unbypassable invariants—raw disk geometry, cryptographic provenance, kernel ABI syscall traps, information-theoretic distributions, and live-vs-offline divergence.
5. **Radical Intellectual Honesty:** Every hardware trust boundary (SPI/SMM, CSME/PSP, drive FTL firmware) and static-analysis limit (local DB poisoning without external anchor, off-disk keyed ciphertext without loader) is stated explicitly, with unambiguous escalation rules and honest `INCOMPLETE_GAP` reporting.

---

## 2. Unified End-to-End System Architecture

```mermaid
flowchart TD
    subgraph LiveOS["Live OS (Assumed Potentially Compromised)"]
        G["hearthav-guard / hearthd + ledger.py"] -->|"Periodic + systemd-shutdown Quiesce"| SNAP["Signed Live Snapshot V_live (TPM LSK 0x81000042)"]
        CTL["hearth-ctl / Schedule Timer"] -->|"Arm BootNext + ACPI Cold Reset (Never kexec)"| RESET["Hardware Cold Reset"]
    end

    subgraph RoT["Platform Firmware & TPM 2.0 Root of Trust"]
        RESET --> UEFI["UEFI Boot Manager (Clears BootNext, Arms UEFI WDT)"]
        UEFI -->|"Secure Boot Verify (Profile A or Shim+MOK) + Measure PCR 0,2,4,7,8,9,11,14"| UKI["Signed Guardian UKI A/B Slot (Immutable .cmdline, CONFIG_MODULES=n, Zero Target FS Drivers)"]
    end

    subgraph Phase0["Guardian Phase 0: Pre-Disk-Touch Attestation (Zero Target Bytes Read)"]
        UKI --> P0["Stub Clear BootNext + Arm HW WDT -> PolicyAuthorize + PolicyNV(NV_MIN_VER<=SVN) -> Salted Unseal ProofSeed -> Inc NV_SCAN_EPOCH -> Ephemeral sk_eph -> TPM2_Quote(AK)"]
        P0 --> LATCH["HARDWARE LATCH: TPM2_PCR_Extend(PCR 11, 'hearthboot:phase:disk-inspect') + zero ProofSeed"]
        LATCH --> UX["Local Anti-Spoofing Banner (Sealed Canary + Epoch HOTP + RTC TOTP + Identicon) -> Pre-LUKS Gate"]
    end

    subgraph Phase1["Guardian Phase 1: Zero-Mount Forensics, Pillar C & HearthProbe"]
        UX --> BROKER["hearthboot-broker (Static C, BLKROSET + RO dm-linear -> O_RDONLY FD via SCM_RIGHTS)"]
        BROKER --> FSPARSE["hearthboot-fsparse (6-Layer Sandbox: UID 65534, 0 Caps, Empty Landlock, ~12-Syscall W^X Seccomp, <=384 MiB AS)"]
        FSPARSE -->|"Raw Disk & FS Truth V_off"| RAW["MBR/GPT/LBA 34-2047 Gaps | Pure-Userspace LUKS2/LVM2 | Cycle-Proof FAT32/ESP | Ext4 (Extents, Dir-Slack, Orphans, Xattrs, Tail-Slack, In-Memory JBD2)"]
        FSPARSE -->|"Boot/Kernel/Module Stream"| PILLARC["Pillar C Inspector: UEFI PE32+/UKI | Multi-Segment CPIO Initramfs | Compressed .ko* ET_REL & PKCS#7 | EM_BPF Objects"]
        FSPARSE -->|"Zero-Mount Stream (or openat2 FD in Escalation Mode)"| HP["HearthProbe Core (C11 <=56 MiB) + Optional PY Worker (<=40 MiB)"]
        HP --> TIERS["Tier 0 Package Provenance -> Tier 1 Info-Theory/Polyglot/ELF -> Tier 2 Direct Syscall & Runtimes -> Tier 3 Bounded De-Obfuscation & Script AST -> Tier 4 Bayesian Fusion"]
        RAW --> CV["Cross-View Truth Triangulation (V_live vs V_off vs V_prev vs V_pkg)"]
        PILLARC --> TIERS
        SNAP -.->|"Read Raw from Ext4"| CV
        TIERS --> CV
    end

    subgraph Phase2["Guardian Phase 2: Reap Workers, Sign Verdict & Safe Return"]
        CV --> FINAL["Reap All Parsers -> Sign Canonical Report with sk_eph + Phase-0 TPM2_Quote -> Zero sk_eph"]
        FINAL --> STORE["Isolated Persistence: Ch A Evidence Ring | Ch B Contiguous ESP Ring | Ch C NVRAM Zero-Write"]
        STORE -->|"CLEAN / SUSPICIOUS"| REBOOT_OS["Hardware Cold Reset -> BootOrder[0] (Normal OS)"]
        STORE -->|"HIGH_RISK / CRITICAL_COMPROMISE"| HOLD["Pre-OS Console Hold: Findings + QR/Hash -> [P] Power Off | [E] USB Export | [R] Unsafe Reboot"]
        STORE -.->|"PCR 0/2/7 Fail or Proof Fail or Firmware Suspected"| ESC["MANDATORY ESCALATION: External Write-Protected Media on Separate Trusted Hardware"]
    end
```

### 2.1 Four-Process Privilege Separation & Dual-Transport Integration

To reconcile HearthBoot's zero-mount Guardian kernel with standalone external-hardware forensic escalation, the unified system enforces strict four-process privilege separation with a **dual-transport abstraction** feeding the identical HearthProbe engine:

| Process | Privilege & Sandbox Envelope | Responsibilities & Strict Exclusions |
| :--- | :--- | :--- |
| **`hearthboot-supervisor`** (PID 1) | Root in Phase 0 for `/dev/tpmrm0` + WDT + console only; closes TPM device permanently after PCR 11 latch; `mlock()`ed `sk_eph`. | Orchestrates Phase 0 attestation, user anti-spoofing UX, watchdog heartbeats, Cross-View diff, Phase 2 signing/ring commit. **Never parses raw disk bytes or untrusted files.** |
| **`hearthboot-broker`** (~800 LOC static C) | Minimal block-device privileges (`BLKROSET`, RO `dm-linear`). | Enumerates `/sys/block`, sets `BLKROSET=1`, creates randomly named `DM_READONLY_FLAG` `dm-linear` view, sends only `O_RDONLY \| O_CLOEXEC` FDs via `SCM_RIGHTS`. **Never parses partition or FS metadata.** |
| **`hearthboot-fsparse`** (Rust `#![forbid(unsafe_code)]` / C11) | **6-layer sandbox:** isolated namespaces + empty RO `tmpfs` `pivot_root`, UID/GID `65534`, verified 0 caps, `RLIMIT_AS=384 MiB`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE=16`, `RLIMIT_NPROC=1`, **empty Landlock (ABI ≥ 3, 0 paths)**, strict ~12-syscall W^X `seccomp-bpf`. | Parses MBR/GPT/gaps, LUKS2 (via isolated `hearthboot-blkdecrypt`), LVM2 linear extents, FAT32, and ext4 + read-only JBD2 solely via `pread64()`. Streams Tier 0 package DBs, boot/kernel artifacts, and file blobs over bounded IPC pipes. |
| **`hearthprobe-core`** (C11 static musl `< 450 KiB`) + optional **`hearthprobe-py`** (`python3 -I -B -S`) | Identical 6-layer sandbox; **zero disk FDs** in Pre-OS mode (stream-only); `hearthprobe-core` ≤ 56 MiB RSS; `hearthprobe-py` ≤ 40 MiB RSS invoked only on `< 2%` escalated scripts/bytecode. | Runs HearthProbe Tiers 0–4 + Pillar C static structural inspection. Supports **Transport 1 (Pre-OS Zero-Mount Stream)** from `hearthboot-fsparse` and **Transport 2 (Standalone `hearthprobe-walk` `openat2` FD-passing)** for external trusted-hardware recovery media & CI harnesses. |

---

## 3. Preserved HearthAV Invariants & Audit Gap Closure

All six foundational invariants audited in `01_existing_stack_audit.md` remain non-negotiable baselines, while every critical coverage gap (`GAP-01`–`GAP-08`) and concrete code-level edge case (`O-*`, `R-*`, `V-*`, `I-*`, `H-*`) is explicitly closed:

| Invariant / Audit Area | Existing HearthAV Foundation | Unified Research Branch 2 Evolution & Hardening Closure |
| :--- | :--- | :--- |
| **`INV-01` Descriptor Pinning** | `O_PATH`, `O_NOFOLLOW`, `openat2(RESOLVE_BENEATH \| RESOLVE_NO_XDEV \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)` in `offline-reader.c`, `offline.py`, `recovery.py`. | Superseded in Pre-OS mode by zero-mount raw `pread64()` parsing; strictly preserved in standalone escalation transport (`hearthprobe-walk`). Closes `O-04`, `O-05`, `V-01`, `V-03`, `R-07`. |
| **`INV-02` Priv-Open / Unpriv-Parse** | `setresuid/gid(65534)`, `setgroups(0)`, `SYS_capget` self-audit, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`. | Enforced across `hearthboot-fsparse`, `hearthboot-blkdecrypt`, `hearthprobe-core`, and `hearthprobe-py`; adds bounding/ambient cap clearing (`R-05`). |
| **`INV-03` Dual-Stage Seccomp + Landlock** | `engine.c` W^X seccomp allowlist + Landlock ABI ≥ 3. | Extended to *every* offline parser (FS, initramfs, `.ko*`, `EM_BPF`, package DB, Tier 1–4); tightened to empty 0-path Landlock in Pre-OS workers (`R-05`). |
| **`INV-04` RO Block Interposition & TTY Passphrase** | `dmsetup --readonly`, `--disable-external-tokens`, TTY-direct `cryptsetup`. | Strengthened with `BLKROSET=1`, zero external LUKS tokens, pre-LUKS TPM anti-spoofing gate, and pure-userspace LUKS2 AES-XTS decryption (eliminating kernel `dm-crypt` cleanup leaks & udev/automounter races `V-02`, `V-04`). |
| **`INV-05` Zero-Mutation Read-Only Access** | `ro,noload,nosuid,nodev,noexec`; no `vgchange`/repair. | Target FS drivers compiled out (`CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`); dirty `jbd2` journals reconstructed read-only in RAM (`GAP-02`). |
| **`INV-06` Fail-Closed Tri-State Accounting** | Exit `0` (clean), `1` (findings), `2` (incomplete/failure). | Unified with HearthProbe's 5-state verdict: `CLEAN` → `0`; `SUSPICIOUS`/`HIGH_RISK`/`CRITICAL_COMPROMISE` → `1` (with `gaps_present` flag if partial); `INCOMPLETE_GAP` → `2`. Closes silent skips (`I-08`, `O-07`), single-file DoS (`R-01`, `V-05`), and 256-slot alert flooding (`V-08`, `O-08`). |
| **Role Disambiguation: `hearth-recovery`** | [core/bins/hearth-recovery/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/bins/hearth-recovery/src/main.rs) is a live-boot early firewall policy restorer, *not* an offline forensic tool. | Preserved in its live firewall role and hardened: remove `ConditionPathExists=/etc/hearthd/firewall` from [hearth-recovery.service](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/system/hearth-recovery.service) (`H-01`), pin `/etc/hearthd/firewall` via `O_NOFOLLOW` FD + `fstat` + bounded read (`H-02`), and protect `/proc/cmdline` integrity offline via Pillar A boot-chain verification (`H-03`). |
| **Canonical Schema & Hygiene** | Disjoint `guard.py`, `offline.py`, `recovery.py` schemas; lone UTF-8 surrogates (`O-09`, `V-09`); hardcoded x86_64 paths (`O-01`). | Unified RFC 8259-strict canonical JSON/CBOR schema with raw-byte path encoding, architecture-agnostic `usrmerge` roots, case-insensitive FAT32 ESP skips (`O-02`), mountpoint-shadowing inspection (`O-03`), iterative FD-bounded walks (`V-06`), and full `st_rdev`/SUID/xattr capture (`V-07`). |

---

## 4. HearthBoot: Pre-OS Bootloader, TPM2 Attestation & Zero-Mount Forensics (Pillars A, B, E)

### 4.1 Fire-and-Forget UKI Orchestration & Zero-Brick Safety (Pillar A)
- **Single Signed UAPI UKI (`\EFI\HearthBoot\hearthboot-{a|b}.efi`):** Bundles `.osrel` (`UKI_SVN`), immutable `.cmdline` (stub hard-rejects external UEFI `LoadOptions` under Secure Boot), monolithic `.linux` kernel (`CONFIG_MODULES=n`, `CONFIG_KEXEC=n`, `CONFIG_HIBERNATION=n`, `CONFIG_BPF_SYSCALL=n`, `CONFIG_IO_URING=n`, `CONFIG_NET=n`, and all target FS drivers compiled out), minimal RAM-only `.initrd`, `.uname`, `.sbat` revocation metadata, `.pcrpkey`, and `.pcrsig`.
- **A/B Atomic Upgrades:** New signed UKI staged to inactive slot `B` → verified against release key & `UKI_SVN > current_SVN` → one-shot `BootNext` trial boot → only after new Guardian verifies its TPM policy and increments `NV_MIN_VER` is `BootXXXX` flipped atomically.
- **One-Shot `BootNext` Cold Reset (Zero `kexec`):** Triggered by weekly/idle schedule or authenticated `hearth-ctl offline-scan --reboot` after capturing a pre-boot quiesce snapshot. Always executes ACPI/EFI cold reset (`EFI_RESET_COLD`) so `TPM2_Startup(CLEAR)` resets all PCRs. Broken firmware that fails to clear `BootNext` is neutralized by **both** an early UKI-stub `RT->SetVariable("BootNext", NULL)` call before `ExitBootServices()` and a Phase-0 `efivarfs` check.
- **Three-Tier Hardware Watchdog & Zero-Brick Fallback:**
  1. **Tier 1 (UEFI Boot Services WDT):** 60 s hard reset covering stub-to-kernel handover.
  2. **Tier 2 (Linux HW WDT `/dev/watchdog0`, `CONFIG_WATCHDOG_NOWAYOUT=y`):** 90 s timeout fed *only* while supervisor confirms forward sector/entry progress.
  3. **Tier 3 (Global `CLOCK_BOOTTIME` Ceiling):** 15-minute unattended limit (paused during interactive LUKS/review prompts), persisting a partial signed `INCOMPLETE_GAP` report before cold reset. Because `BootNext` is already cleared, *every* crash, panic (`panic=5`), hang, or power cut returns cleanly to `BootOrder[0]`.

### 4.2 Secure Boot Profiles, TPM 2.0 Policy & Two-Phase Hardware Lock (Pillar A)
- **Profile A (Gold Standard — Custom `PK`/`KEK`/`db`):** Machine owner enrolls custom keys after an automated `PCR 2` Option ROM audit (preventing discrete-GPU soft-bricks before removing Microsoft 3rd-Party CA).
- **Profile B (Ordinary Desktop Default — Shim + MOK):** Boots via Microsoft-signed SBAT-protected `shimx64.efi` → MOK-signed `hearthboot-{a|b}.efi`. Neutralizes the broader `db` trust surface by binding TPM secrets to **PCR 14** (`MokList`/`MokListX`/`MokSBState`) alongside PCRs `0, 2, 4, 7, 8, 9, 11`.
- **TPM 2.0 SHA-256 PCR Allocation & Composable Policy:**
  - **PCRs `0, 2, 7`** pin firmware/OpROMs/Secure Boot state; **PCRs `8, 9` are pinned to all-zeros (`0x00...00`)**, cryptographically proving direct UKI execution with zero intermediary GRUB scripts or external `initrd`.
  - **Persistent TPM Objects:** SRK (`0x81000001`), Restricted **Guardian AK** (`0x81000040`), Sealed 256-bit **`ProofSeed`** (`0x81000041`), hardware-monotonic **`NV_MIN_VER`** (`0x01500010`), hardware-monotonic **`NV_SCAN_EPOCH`** (`0x01500011`), and separate **Live-OS Snapshot Key (LSK)** (`0x81000042`).
  - **Upgrade-Safe Anti-Rollback:** `GuardianPolicy` combines `TPM2_PolicyPCR({0,2,7,8,9[,14]})` with `TPM2_PolicyAuthorize(GuardianPolicyPubKey)` over per-release `SubPolicy_V = PolicyPCR({4,11}) || TPM2_PolicyNV(NV_MIN_VER <= UKI_SVN)`. Rolling back to an older signed UKI fails inside TPM silicon.
  - **Mandatory Bus-Sniffing Protection:** All `TPM2_Unseal(ProofSeed)` calls run inside an SRK-salted AES-128-CFB encrypted session (`TPMA_SESSION_ENCRYPT`) defeating passive LPC/SPI logic-analyzer sniffing.
- **Two-Phase Hardware Latch ("Latch & Seal-Shut"):**
  - **Phase 0 (Zero Target Disk Bytes Read):** Unseals `ProofSeed` into `mlock()`/`MADV_DONTDUMP` RAM → derives authenticity proofs → immediately `explicit_bzero()`s `ProofSeed` → increments `NV_SCAN_EPOCH` ($E$) → generates `boot_nonce` and ephemeral Ed25519 session keypair `(sk_eph, pk_eph)` → executes `TPM2_Quote(Guardian AK)` over `SHA256("HearthBoot-Session-v1" || E || boot_nonce || pk_eph)` → **executes `TPM2_PCR_Extend(PCR 11, SHA256("hearthboot:phase:disk-inspect"))`**. From that microsecond until next cold reset, neither `ProofSeed`, `Guardian AK`, nor `NV_SCAN_EPOCH` write-auth can be invoked by any code on the system.
  - **Phase 1 → Phase 2:** After workers finish and are reaped, `sk_eph` signs `(report_hash || E || boot_nonce || verdict)`, attaches the Phase-0 `TPM2_Quote`, zeroes `sk_eph`, and commits to isolated storage.
- **Local Anti-Spoofing UX & Pre-LUKS Gate:** Before any LUKS prompt or verdict, Guardian displays: **Tier 1** (zero-device personal Sealed Canary + Epoch `#E` + 5×5 Identicon + 3-word SAS), **Tier 2** (recommended offline authenticator/paper card **Epoch-bound RFC 4226 HOTP**—closing RTC-rollback replay—plus **RTC TOTP**), or **Tier 3** (optional FIDO2 `hmac-secret` mutual auth).
- **Isolated Signed Persistence (Zero Target FS Writes):**
  - **Channel A (Recommended):** Dedicated 32–64 MiB raw GPT Evidence Ring partition (64 × 512 KiB signed circular slots, zero filesystem).
  - **Channel B (Zero-Repartition Default):** Pre-allocated contiguous 8 MiB `\EFI\HearthBoot\reports.ring` written strictly inside verified pre-allocated slot LBAs in Phase 2 after all parsers terminate (zero FAT/directory edits).
  - **Channel C (Zero-Write Forensic Mode):** Compact ≤ 512 B UEFI NVRAM summary (`HearthBootLastSummary`, guarded by `QueryVariableInfo >= 64 KiB`) + console QR/hash.
  - **Critical Verdict Hold:** `HIGH_RISK` or `CRITICAL_COMPROMISE` pauses auto-reboot on the pre-OS console, offering `[P] Power Off (Recommended)`, `[E] Export to USB`, or `[R] Reboot anyway (Unsafe)`.

### 4.3 Zero-Mount Raw Disk & Filesystem Forensics (Pillar B)
Operating exclusively inside `hearthboot-fsparse` via `pread64()` over `BLKROSET` + RO `dm-linear` handles:
1. **MBR, GPT & Unallocated Gaps:** Validates LBA 0 MBR bootstrap & protective partition table, primary vs. backup GPT header/entry CRCs, unused GPT entry slots, and scans **LBA 34–2047 post-GPT gaps** and bounded inter-partition gaps for non-zero bootkit payloads (`BOOT_POST_GPT_GAP_NONZERO`).
2. **Pure-Userspace LUKS2 & LVM2:** Parses primary/secondary LUKS2 binary headers and bounded JSON metadata (≤ 4 MiB, depth ≤ 16, zero external token plugins), audits active keyslots against baseline to catch unauthorized backdoor keyslots, and decrypts via AES-NI hardware-accelerated userspace `AES-XTS-PLAIN64` inside isolated `hearthboot-blkdecrypt` (zero leaked `dm-crypt` mappings). Resolves LVM2 `LABELONE` + MDA linear extents directly in userspace (unsupported thin/striped/RAID layouts fail closed as `INCOMPLETE_GAP`).
3. **Cycle-Proof FAT32 / ESP Forensics:** Validates BPB/FSInfo, checks `FAT1` vs. `FAT2` divergence, enforces an allocated-cluster visited bitset (`MALFORMED_FAT_CYCLE` immunity), inspects deleted `0xE5` entries, orphaned LFN (`0x0F`) sequences, post-EOD directory slack, cluster tail slack, and FAT32 timestamp consistency (`WrtDate < CrtDate`, `CrtTimeTenth`).
4. **Hardened Ext4 & Read-Only In-Memory JBD2 Forensics:** Cross-checks primary/backup superblocks and group descriptors; bounds extent trees (`eh_depth <= 5`, strictly increasing logical offsets, physical range `< s_blocks_count`); walks linear & HTree directories while auditing **`rec_len` directory-entry slack** for hidden entries; inspects `s_last_orphan` **and** allocated-bitmap detached inodes (`i_links_count == 0`, `i_blocks > 0`) for hidden executables; extracts inline and external (`i_file_acl_lo`) xattrs across `security.*`, `trusted.*`, and `user.*`; audits non-zero file tail slack on Tier A paths; runs 4-timestamp MACB/nanosecond timestomping and directory-sibling inode-order outlier checks; and parses **inode 8 (`jbd2`) read-only into RAM** to surface `DIRTY_JOURNAL_WARNING` and committed-but-uncheckpointed residual artifacts without mutating disk.

### 4.4 Live-vs-Offline "Cross-View Truth" Protocol (Pillar E)
Compares four views—signed Live-OS Inventory ($V_{\text{live}}$), current Offline Raw-Disk Truth ($V_{\text{off}}$), prior TPM-signed Offline Baseline ($V_{\text{prev}}$), and Tier 0 Offline Package Provenance ($V_{\text{pkg}}$)—trapping persistent rootkits in a three-way mathematical **Catch-22**:
1. **Hide from Live OS** → omitted or hash-spoofed in $V_{\text{live}}$, visible verbatim in $V_{\text{off}}$ → deterministic `CRITICAL_COMPROMISE` (`CV_CLOAKED_FILE`, `CV_CLOAKED_CONTENT`, `CV_CLOAKED_XATTR`).
2. **Tell the Truth in Live OS** → exposed immediately to live `hearthav-guard` and offline HearthProbe Tier 0/1–4 (`CV_UNVERIFIED_OFFLINE_CHANGE`, `PROV_TAMPERED_PACKAGE`, `PROV_GHOST_SYSTEM_BINARY`).
3. **Delete/Corrupt/Suppress Live Snapshots** → breaks hash chain against `ledger.py` and $V_{\text{prev}}$ → deterministic `HIGH_RISK` (`CV_SNAPSHOT_CHAIN_BROKEN`).

**Benign Churn Suppression Without Evasion Holes:** `hearthav-guard` emits periodic (30-min) snapshots plus a final `systemd-shutdown` **quiesce snapshot** (`quiesced: true`, ordered `Before=umount.target` after `syncfs()`). On quiesced boots, any Tier A discrepancy is deterministically `CRITICAL_COMPROMISE`. On unquiesced power-loss reboots, any mismatch satisfying the **Causal Cloaking Invariant (`offline.ctime_ns <= T_snap`)** is still deterministic `CRITICAL_COMPROMISE`; post-snapshot writes (`ctime_ns > T_snap`) are cross-checked against $V_{\text{pkg}}$ and package logs—verified updates classify as `BENIGN_UPDATE_DRIFT`, while unowned binaries or forward-timestomped `crtime`/inode outliers escalate to `HIGH_RISK`/`CRITICAL_COMPROMISE`.

---

## 5. Pillar C: Boot-Chain, Initramfs, UKI, LKM (`.ko*`) & eBPF (`EM_BPF`) Structural Inspector

Bridging raw storage (`hearthboot-fsparse`) and deep file analysis (`hearthprobe-core`), Pillar C eliminates `GAP-04` and `GAP-05` entirely in sandboxed userspace:

| Surface | Structural Parsing & Forensic Verification Controls | Required Indicator Families |
| :--- | :--- | :--- |
| **UEFI PE32+ & UKI Binaries** | Bounds-checked PE32+ parser (`Machine=0x8664`, `Subsystem=10`), Authenticode `WIN_CERTIFICATE` PKCS#7 digest & `db`/`dbx` verification, `W+X` section flag & non-code entrypoint checks, trailing non-certificate overlay carving, UKI `.linux`/`.initrd`/`.cmdline`/`.sbat` section extraction. | `EFI_SIGNATURE_*`, `EFI_SECTION_WX_PERMISSIONS`, `EFI_ENTRYPOINT_NON_CODE_SECTION`, `EFI_OVERLAY_DATA_PRESENT` |
| **Bootloader Configs** | Semantic audit of `/boot/grub/grub.cfg`, `grubenv`, `/EFI/*/grub.cfg`, and `systemd-boot` `loader.conf`/`entries/*.conf` for security downgrades (`init=`, `lockdown=none`, `lsm=`, `module.sig_enforce=0`, `nokaslr`, `apparmor=0`, `selinux=0`, `systemd.debug-shell=1`), extra `initrd` args, unexpected `insmod`/`chainloader`, and `grubenv` redirects. | `BOOT_CMDLINE_SECURITY_DOWNGRADE`, `BOOT_GRUB_*`, `BOOT_SDBOOT_*` |
| **Multi-Segment Initramfs** | Streaming zero-write virtual unpacker for concatenated uncompressed microcode + `gzip`/`xz`/`zstd`/`lz4` `cpio -H newc` segments. Tracks per-segment overwrites to build the **effective merged virtual root**, detects later-segment `/init` shadowing, audits `crypttab`/`keyscript`/premount hooks, udev `RUN+=` rules, dracut/systemd-initrd units/generators, cross-checks embedded `.ko*` against rootfs `/lib/modules/`, flags trailing non-CPIO bytes, and neutralizes `../` path traversal. | `INITRAMFS_MULTI_SEGMENT_SHADOWING`, `INITRAMFS_INIT_MODIFIED`, `INITRAMFS_CRYPTTAB_TAMPERED`, `INITRAMFS_UNEXPECTED_KMOD`, `INITRAMFS_ROOTFS_KMOD_DIVERGENCE`, `INITRAMFS_UDEV_RUN_RULE_ADDED`, `INITRAMFS_TRAILING_UNPARSED_DATA`, `INITRAMFS_PATH_TRAVERSAL_ENTRY` |
| **Kernel Modules (`.ko`, `.ko.xz`, `.ko.zst`, `.ko.gz`)** | Bounded transparent decompression + `ET_REL` section-header parser (`e_shoff`/`e_shnum`): extracts `.modinfo` (`vermagic` vs target `/boot/vmlinuz-*`, `intree`, `license`, `depends`), verifies appended `~Module signature appended~\n` + `struct module_signature` PKCS#7 digest/key/length (all 4 failure modes), inspects `.symtab`/relocations for rootkit primitives (`register_ftrace_function`, `ftrace_set_filter_ip`, `register_kprobe`/`kretprobe`, `kallsyms_lookup_name`, `set_memory_rw`/`x`, `sys_call_table`, `nf_register_net_hook`, `__this_module`/`list_del`), and flags out-of-tree anomalous paths or `/etc/modules-load.d` refs. | `LKM_HOOK_SYMBOLS_*`, `LKM_KALLSYMS_RESOLUTION`, `LKM_MEMORY_PROTECTION_TAMPER`, `LKM_MODULE_HIDING_PRIMITIVES`, `LKM_SIGNATURE_*`, `LKM_ANOMALOUS_LOCATION`, `LKM_VERMAGIC_MISMATCH` |
| **Persistent eBPF Objects (`EM_BPF`)** | Detects `ET_REL` `e_machine == 247` both standalone (regardless of filename extension spoofing) and embedded inside user-space ELF `.rodata` (libbpf skeletons). Audits section attach targets (`fentry/*`, `kprobe/*`, `lsm/*`, `tracepoint/*`, `xdp`, `tc`, `cgroup/*`), `.maps`/`.BTF`, disassembles BPF `CALL` immediates for high-impact helpers (`bpf_probe_write_user=36`, `bpf_override_return=58`, `bpf_send_signal`, `bpf_copy_from_user`), and correlates companion systemd `bpftool` loader units. | `BPF_OBJECT_DETECTED`, `BPF_HIGH_RISK_ATTACH_SECTION`, `BPF_WRITE_USER_OR_OVERRIDE_HELPER`, `BPF_NETWORK_FILTER_SECTION`, `BPF_DISGUISED_EXTENSION`, `BPF_EMBEDDED_IN_USER_ELF`, `PERSISTENCE_BPF_LOADER_UNIT` |

---

## 6. HearthProbe: Five-Tier Deep Offline File Investigation Engine Beyond ClamAV (Pillar D)

HearthProbe executes natively in `hearthprobe-core` (static C11, `<= 56 MiB` RSS, zero Python required in minimal initramfs) with an optional isolated `hearthprobe-py` worker (`<= 40 MiB` RSS) invoked only on `< 2%` escalated scripts and bytecode containers.

### 6.1 Tier 0 — Cryptographic OS & Package Provenance Oracle (`<= 24 MiB` RSS)
- **Offline Zero-Chroot DB Parsers:** Streams Debian/Ubuntu `dpkg/status` + `info/*.list` + `info/*.md5sums` + `diversions` with automatic **`usrmerge`** canonicalization; reads Fedora/RHEL `rpmdb.sqlite` (`immutable=1`, `query_only=ON`, decoding RPM v3/v4 SHA-256/SHA-512 headers); parses Arch `pacman/local/*/mtree` (gzipped `#mtree v2.0` SHA-256/mode/uid/gid). Stored in a compact Robin-Hood C11 hash table (`~200 ms` build for 250k files, `< 150 ns` lookup).
- **Four-Class Taxonomy:** `PROV_VERIFIED_PACKAGE` (fast-path Tier 1 Lite `< 0.1 ms`), `PROV_TAMPERED_PACKAGE` (prior `+3.5` + hard floor), `PROV_GHOST_SYSTEM_BINARY` (unowned executable in system root, prior `-0.8`), and `PROV_USER_UNPACKAGED`.
- **Anti-Oracle-Poisoning Defenses:** Cross-checks ELF `NT_GNU_BUILD_ID` and FDO `.note.package` (`0xcafe1a7e`) JSON against package owner/version; verifies offline signed `apt/lists/*_InRelease` when pinned distro keys are present; enforces `overlay_size == 0` in Lite mode (neutralizing trivial MD5 suffix tricks); and **always** runs full Tier 1+2 on critical auth/boot/loader targets (`ld-linux*`, `libc.so.6`, `libpam*`, `sshd`, `sudo`, `su`, `login`, `systemd`, PAM `.so`, `/boot/*`).

### 6.2 Tier 1 — Fast Native Structural & Information-Theoretic Triage (`>= 400 MiB/s`)
- **Information-Theoretic Suite:** 4 KiB sliding-window Shannon entropy (stride 2 KiB, LUT-accelerated) emitting 6-tuple $(H_{\text{global}}, H_{\max}, H_{\text{p95}}, f_{>7.2}, \Delta H_{\max}, \text{cliff\_off})$ to defeat entropy dilution; Pearson $\chi^2$ uniformity test ($Z_{\chi^2}$) separating stream ciphertext from framed compression and XOR; 256×256 first-order Markov conditional entropy $H(X_t \mid X_{t-1})$, mutual information, and 64-bin KL divergence against 5 embedded reference models (`x86_64_code`, `aarch64_code`, `ascii_script`, `utf8_text`, `uniform_cipher`); and **Container-Conditioned LZ Compressibility Delta** ($\Delta_{\text{comp}} = R_c(B) - \mu_c(\tau)$) plus diff-1 rolling-XOR pre-check.
- **Exact $\text{SOF}/\text{EOF}$ Polyglot & Overlay Carver:** Computes overflow-checked logical boundaries for **ELF, PE/COFF, PNG (`IEND`), ZIP (EOCD/ZIP64 + prepend/gap/duplicate-name shadowing), and PDF (`%PDF`..`%%EOF` + chained filters)**, carving prepend polyglots, trailing overlays, and secondary multi-magic hits into child analysis nodes.
- **Hardened ELF Structural Invariants:** Overflow-checked detection of `ELF_NO_SHDRS`, `ELF_WX_SEGMENT`, `ELF_EXEC_STACK` (`PT_GNU_STACK`), `ELF_ENTRY_ANOMALY`, `ELF_DYNAMIC_ANOMALY` (insecure `DT_RUNPATH`/`DT_RPATH`, non-standard `PT_INTERP`, unexpected `DT_NEEDED`), `ELF_PACKER_UPX` (even with zeroed `UPX!` magic), and `ELF_PACKER_CRYPTER`.

### 6.3 Tier 2 — Language-Agnostic Direct Syscall & Capability Graph Extraction
- **Zero-Dependency x86-64/AArch64 Instruction Decoder (~850 LOC C11):** 15-byte-bounded x86-64 decoder (plus 32-bit fixed-width AArch64 `svc #0` counterpart) operating in dual mode: aligned linear sweep from code roots + backward resynchronization around `0f 05`/`cd 80` for stripped/obfuscated code and raw shellcode.
- **Bounded Backward Abstract Interpreter & 1-Hop Wrapper Resolution:** Tracks GPRs + 8-slot abstract stack over a 24-instruction window with exact 32-bit zero-extension, constant folding (`add`/`sub`/`xor`/`shl`/`lea` defeating arithmetic-obfuscated syscall numbers), shellcode `push imm; pop rax` idioms, and 1-hop conditional joins. When `RAX` resolves to `Arg(r_in)` or `StackArg(off)` inside shared syscall wrappers (Go, Rust, Zig, Nim, musl), scans `PF_X` callsites (`call rel32`, capped at 512/wrapper) to recover the **exact syscall set** even after `strip -s` and `garble`. Computes **Opaque Syscall Ratio** ($\rho_\top$) to turn indirect syscall obfuscation into an explicit feature (`CAP_OPAQUE_SYSCALL_DISPATCH`).
- **12-Axis Syscall Capability Vector (`C1–C12`):** Maps resolved inline syscalls and `.dynsym` imports identically onto `CAP_EXEC`, `CAP_MEMFD_FILELESS`, `CAP_PROC_INJECT`, `CAP_NET_ACTIVE`, `CAP_NET_RAW_BPF`, `CAP_KERNEL_MOD`, `CAP_PRIV_ESC_NS`, `CAP_MEM_RWX`, `CAP_PERSIST_FS`, `CAP_CRYPTO_BULK_FS`, `CAP_ANTI_DEBUG_EVADE`, and `CAP_IO_URING_STEALTH`.
- **Multi-Language Runtime Fingerprinting:** Offline structural parsing of **Go** (`.gopclntab` function/package recovery + `garble` entropy detection), **Rust**, **Nim**, **Zig**, **WebAssembly** (`.wasm` LEB128 section/import/data-segment walker), **Python `.pyc`** (safe iterative non-executing `marshal` walker), **PyInstaller** (`MEI` CArchive TOC), **Lua `.luac`** constant-pool extractor, and **raw shellcode** heuristics.

### 6.4 Tier 3 — Bounded Universal De-Obfuscation & Script AST Pipeline
Operates as a strict zero-backtracking priority-queue DAG capped at **$D_{\max}=6$ layers, $B_{\max}=2\text{ MiB}$, $F_{\max}=32$ fanout, $N_{\max}=128$ nodes, $\rho_{\max}=32:1$ expansion ratio, $T_{\max}=250\text{ ms}$**, with BLAKE3/SHA-256 deduplication:
- **Stage 3A (C11 Statistical Cryptanalysis):** 64-bit/SIMD exhaustive 1-byte XOR (`< 0.4 ms`), multi-byte repeating XOR ($L \in [2, 64]$) via **Normalized Index of Coincidence (IoC)** + per-column ASCII/ELF-null-mode solver with strict post-decrypt verification gate, plus additive/Caesar, CBC self-XOR, linear rolling XOR, and bitwise-rotation solvers.
- **Stage 3B (C11 Nested Encoding/Compression Peeler):** Zero-width Unicode stripping, string-concat & `chr()`/`fromCharCode` folding, hex/octal/ANSI-C unescaping, reversal/ROT13, Base64/Base32/Base85/Hex extraction, and streaming chunk-bounded `zlib`/`gzip`/`xz`/`zstd`/`bzip2` decompression feeding decoded artifacts back into Tier 1/2/3C.
- **Stage 3C (Multi-Language Script Capability IR):** Deterministic non-executing parsers for **Python** (`ast.parse` iterative visitor, 25k-node/depth-64 cap), **Bash/POSIX sh**, **JavaScript/Node.js**, **Perl**, **Lua/LuaJIT (FFI)**, and **Awk/Gawk** emitting unified predicates (`SCRIPT_REMOTE_TO_EXEC`, `SCRIPT_REVERSE_SHELL`, `SCRIPT_MEMORY_LOADER`, `SCRIPT_CRED_EXFIL`, `SCRIPT_PERSIST_INSTALL`, `SCRIPT_MULTI_LAYER_OBF`).

### 6.5 Tier 4 — Correlation-Grouped Bayesian Evidence Fusion & Calibrated Verdicts
Partitions findings into **6 conditionally independent domains** ($\text{PROV}, \text{STRUCT}, \text{CAP}, \text{DEOBF}, \text{LANG}, \text{CTX}$), collapsing within-domain correlated cliques via max-LLR inside capped bounds $[\Lambda_{d,\min}, \Lambda_{d,\max}]$ and adding 5 cross-domain structural-impossibility synergy terms ($\Psi_c$: `SYN_FILELESS_C2`, `SYN_GHOST_ROOTKIT`, `SYN_POLYGLOT_DROPPER`, `SYN_OBF_PERSIST`, `SYN_PACKED_OPAQUE`):

$$\text{logit}\bigl(P(M \mid E)\bigr) = \text{logit}\bigl(P_0(\text{PROV}, \text{CTX})\bigr) + \sum_{d \neq \text{PROV}} \Lambda_d(E_d) + \sum_{c} \Psi_c(E)$$

- **Deterministic Hard-Rule Floors:** `H1` (`CRITICAL_COMPROMISE`) for tampered Tier-A critical binaries/boot artifacts or untrusted `/etc/ld.so.preload`; `H2` (`HIGH_RISK`) for any tampered packaged executable/library; `H3` (`HIGH_RISK`) for decompression bombs in ghost/persistence paths.
- **Honest Coverage Gate:** Any non-zero `gap_bits` with $P(M \mid E) < 0.65$ forces **`INCOMPLETE_GAP` (exit `2`)**—never `CLEAN`.
- **Offline Empirical Calibration:** All LLRs and Platt/temperature scaling ($\text{ECE} \le 0.03$) are frozen offline against $\ge 50{,}000$ clean multi-distro files and synthetic Red-Team PoCs, targeting $\text{FPR} \le 0.05\%$ on distro files and $\le 0.50\%$ on unpackaged developer files.

---

## 7. Unified Resource Budgets, Fuzzing Hardening & Verification Strategy (Pillar F)

### 7.1 Consolidated Resource & Safety Envelope

| Subsystem / Parameter | Hard Limit | Fail-Closed Behavior |
| :--- | :--- | :--- |
| **Total Pre-OS Guardian RSS** | `<= 256 MiB` (`hearthprobe-core` ≤ 56 MiB, `hearthprobe-py` ≤ 40 MiB, `fsparse` RSS ≤ 128 MiB / `RLIMIT_AS` 384 MiB) | Worker abort → `INCOMPLETE_GAP: memory_budget`; supervisor continues remaining targets. |
| **Per-File Deep Analysis Wall Time** | `<= 250 ms` (Tier 3 cap); `<= 300 s` / partition; `<= 15 min` global | Cooperative deadline abort → `INCOMPLETE_GAP: timeout`; HW WDT resets if supervisor stalls. |
| **Filesystem Traversal Bounds** | Depth ≤ 128; Path ≤ 4,095 B; Entries ≤ 20M/vol; Ext4 extent depth ≤ 5 / ≤ 65,536 nodes; FAT32 visited bitset; Inode deduplication for hardlinks | Stop offending branch/inode → `MALFORMED_*` + `INCOMPLETE_GAP`; zero OOM/infinite loops. |
| **Archive & De-Obfuscation Bounds** | Depth ≤ 6 (Tier 3) / ≤ 8–16 (nested archives); Ratio ≤ 32:1; Decoded bytes ≤ 2 MiB/file; LUKS2 JSON ≤ 4 MiB / depth 16 | Stream abort → `T3_DECOMP_BOMB_SUSPECT` / `RESILIENCE_*` + `INCOMPLETE_GAP`. |
| **Output & Terminal Hygiene** | Strict RFC 8259 JSON/CBOR; escape all C0 (`0x00–0x1F`), `0x7F`, C1 (`0x80–0x9F`), ANSI CSI/OSC; flag Unicode Bidi `U+202E`; raw non-UTF-8 hex/base64 encoding (zero lone surrogates) | Zero terminal spoofing; 100% `json.loads` / `serde_json` parseability; severity-prioritized non-floodable report queues. |

### 7.2 Falsifiable Scientific Verification Harness
1. **QEMU + OVMF Secure Boot + `swtpm` Harness:** End-to-end automated tests for `BootNext` cold reset, broken-firmware `BootNext` clearing, `iTCO_wdt` 90 s zero-brick fallback, Profile A & B PCR enforcement, `NV_MIN_VER` anti-rollback, Phase-0 `PCR 11` latch, and Cross-View Catch-22 detection.
2. **Inert Synthetic Arena (`02_validation_threat_matrix.md`):** 64 positive fixtures (`D1–D6`) + 12 negative controls (`NEG-01..12`) governed by the EICAR inertness rule, **Variant B marker-free anti-overfitting scoring**, pre/post image SHA-256 immutability checks, blind-seed holdout verification (`<= 5%` TPR drop gate), and head-to-head $\Delta_{\text{ClamAV}}$ benchmarking (`>= +60 pp` target on Domain 5).
3. **Clean Linux Distribution Calibration Set:** Authentic Ubuntu/Debian/Pop!_OS `/boot`, ESP, initramfs, 50 vendor `.ko.zst`/`.ko.xz`, 200+ stripped Go/Rust/C++ `/usr/bin` binaries, and benign media/docs rejecting any release candidate with `> 1.0%` review-tier or `> 0.1%` high-confidence FPR.
4. **Continuous Fuzzing:** 10M-exec LibFuzzer campaigns (`fuzz_elf_t1_t2`, `fuzz_containers`, `fuzz_t3_deobf`, raw ext4/FAT32/GPT/LUKS2 parsers) under ASan/UBSan.

---

## 8. Explicit Trust Boundaries, Honest Engineering Limits & Mandatory Escalation Protocol

HearthAV Research Branch 2 strictly separates **provable engineering guarantees** from **residual boundaries that no local software or TPM2 stack can close alone**:

| Layer / Threat Class | Coverage Status | Exact Technical Scope & Honest Engineering Limit |
| :--- | :---: | :--- |
| **Ring-3 Persistence, Malware, `LD_PRELOAD`, Trojanized Binaries, Stripped Static Implants, Polyglots** | **Covered (High)** | Inert offline; caught by Cross-View Truth, Tier 0 Provenance, and HearthProbe Tiers 1–4. |
| **Ring-0 Linux Kernel Rootkits (LKM, ftrace, kprobe, eBPF, VFS hooks)** | **Covered (High)** | Terminated by hardware cold reset; cannot forge TPM2 PCRs; caught by Pillar C + Cross-View Catch-22. |
| **Live-OS Fake Reboot, UI Spoofing, LUKS Phishing, UKI Tamper/Rollback, Report Replay** | **Covered (High)** | Blocked by Secure Boot + TPM2 `PolicyAuthorize`/`PolicyNV` + `NV_SCAN_EPOCH` + Epoch-bound HOTP/Canary + Phase-0 `PCR 11` latch. |
| **Adversarial Crafted-FS Exploit Targeting Offline Recovery Kernel** | **Covered (High)** | Eliminated by Zero-Mount Guardian kernel (zero target FS drivers) + 6-layer seccomp/Landlock userspace workers. |
| **Passive Discrete-TPM LPC/SPI Bus Sniffing** | **Mitigated** | Mitigated via mandatory SRK-salted AES-128-CFB parameter encryption (`TPMA_SESSION_ENCRYPT`). |
| **Phase-1 Guardian Core-Kernel 0-Day (Residual Window)** | **Partially Mitigated** | Phase-0 `PCR 11` latch permanently protects `ProofSeed` and `Guardian AK` against future forgery, but a hypothetical Guardian kernel 0-day chained out of ~12-syscall seccomp could read RAM-resident `sk_eph` and forge *that single scan's* verdict. |
| **Local Package DB Poisoning Without External Baseline** | **Partially Mitigated** | Hardened via `.note.package`/Build-ID, offline GPG `InRelease`, and always-scan critical targets—but without an external signed manifest or dm-verity, a root attacker who strips `apt/lists` and forges both DB and binaries reduces Tier 0 certainty. |
| **Off-Disk Keyed Strong Encryption (AES/ChaCha20) / Fine-Grained Media LSB Steganography / Benign-Syntax LotL / Runtime-Decrypted Syscalls** | **Honest Static Limit** | HearthProbe catches the **loader/stager** (Tier 1/2) and flags `CAP_OPAQUE_SYSCALL_DISPATCH` + `SYN_PACKED_OPAQUE`, but cannot break strong off-disk-keyed ciphertext, statically recover runtime-decrypted syscall numbers without unsafe emulation, or distinguish an unlinked inert GPG-like blob or benign-syntax admin script without persistence context. |
| **SPI Flash / UEFI Firmware Implant or SMM (Ring -2) Rootkit** | **Outside Trust Boundary** | Executes prior to or as CRTM; can perform PCR 0 TOCTOU measurement spoofing or inspect/forge framebuffer/RAM from SMM. |
| **Intel CSME/ME, AMD PSP/ASP, or BMC (Ring -3) Compromise** | **Outside Trust Boundary** | Out-of-band co-processors operate below UEFI/TPM visibility with independent memory/display access. |
| **Compromised SSD/NVMe Controller Firmware (Split-View FTL)** | **Outside Trust Boundary** | Malicious storage controller firmware could serve clean sectors during offline scan and malicious sectors during normal OS boot. |
| **Active Physical Hardware Interposer / Pre-Boot DMA** | **Outside Trust Boundary** | Strict IOMMU mitigates post-boot PCIe DMA only, not pre-boot DMA or active SPI/display interposers. |

### Mandatory Escalation Rules (Switch to External Write-Protected Media on Separate Trusted Hardware)
Operators **MUST HALT** local HearthBoot use, **NEVER type a LUKS passphrase on the suspect host**, cut power, and inspect the drive read-only using external write-protected recovery media on **separate trusted hardware** (`HearthAV/RECOVERY.md` + HearthProbe Transport 2) whenever ANY of the following occurs:
1. **Unexpected `PCR 0` or `PCR 2` mismatch** without an authorized BIOS/UEFI or hardware update.
2. **Authenticity Proof failure** (wrong Epoch HOTP, missing/mismatched Sealed Canary, unexpected Epoch regression or jump).
3. **Unexplained Secure Boot disablement, Setup Mode re-entry, or `PK`/`KEK`/`db` (`PCR 7`) drift.**
4. **`CRITICAL_COMPROMISE`** affecting UEFI ESP binaries, firmware capsules, or confirmed bootkit/kernel rootkit artifacts (treat host firmware as untrusted before remediation/SPI reflash).
5. **High-assurance / targeted threat models** where physical Evil-Maid tampering, SPI/SMM implants, or drive-controller firmware compromise are in scope.

---

## 9. Scientific Validation Contract & Hypotheses Index

Every architectural claim in this blueprint maps to one or more of the **12 falsifiable scientific hypotheses (`H1`–`H12`)** formally specified in [HYPOTHESES_AND_TEST_MATRIX.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/HYPOTHESES_AND_TEST_MATRIX.json):

| Pillar | Hypotheses | Core Scientific Claims Validated |
| :--- | :---: | :--- |
| **`A_pre_os_bootloader`** | `H1`, `H2` | TPM2 anti-spoofing/anti-rollback/Phase-0 latch + zero-brick watchdog (`H1`); raw MBR/GPT/LBA-gap & UEFI PE32+/bootloader integrity (`H2`). |
| **`B_raw_disk_forensics`** | `H3`, `H4` | Zero-mount userspace ext4/FAT32/JBD2 concealment detection & 100% RO immutability (`H3`); MACB/nanosecond timestomp & inode-order outlier forensics (`H4`). |
| **`C_kernel_initramfs_lkm_ebpf`** | `H5`, `H6` | Multi-segment CPIO initramfs virtual-root & shadowing detection (`H5`); compressed/uncompressed `.ko*` `ET_REL` & disguised/embedded `EM_BPF` inspection (`H6`). |
| **`D_deep_file_engine_beyond_clamav`** | `H7`, `H8` | Tier 0 provenance + Tier 2 direct syscall/wrapper/runtime extraction on stripped static binaries (`H7`); Tier 1/3 bounded XOR/rolling/nested de-obfuscation, polyglots & script AST IR (`H8`). |
| **`E_persistence_and_cross_view`** | `H9`, `H10` | Live-vs-Offline Cross-View Truth Catch-22 & benign churn suppression (`H9`); unified canonical persistence graph & `hearth-recovery` failsafe hardening (`H10`). |
| **`F_adversarial_hardening_fuzzing`** | `H11`, `H12` | 6-layer sandbox + parser/bomb fail-closed resilience & 10M-exec LibFuzzer (`H11`); RFC 8259 JSON/terminal escaping, determinism & blind-seed anti-overfitting (`H12`). |
