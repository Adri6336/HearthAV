# HearthBoot: Fire-and-Forget, Zero-Cloud, Cryptographically Verifiable Pre-OS Integrity & Compromise-Detection Architecture

**Document ID:** `HAB2-DOC-03`  
**Program:** HearthAV Research Branch 2 — Offline Bootloader, Pre-OS Rootkit Detection & Deep Compromise Forensics  
**Role:** Principal Pre-OS Bootloader & Measured-Boot Architect  
**Status:** Cycle 1 Architectural Specification  
**Target Platform:** Ordinary x86-64 UEFI Linux Desktops (Pop!_OS, Ubuntu, Debian, Fedora, Arch; UEFI ≥ 2.7, TPM 2.0)

---

## Executive Summary & Design Principles

HearthAV 4.x already provides strong offline inspection invariants via `recovery.py`, `offline.py`, and `offline-reader.c` (descriptor pinning via `openat2`, privilege dropping, read-only device-mapper views, and `ro,noload,nosuid,nodev,noexec` mounting). However, its current offline model suffers from three structural limitations for ordinary Linux desktop users:

1. **Operational Friction:** Requiring users to prepare external USB recovery media, verify ISO signatures, disable LVM autoactivation, and manually mount partitions ensures offline scanning happens only *after* a user already suspects catastrophic compromise—not routinely.
2. **Kernel VFS Exposure:** Mounting untrusted target ext4/FAT32 partitions through the recovery kernel's filesystem drivers exposes hundreds of thousands of lines of Ring-0 C code to crafted filesystem booby-traps.
3. **Absence of Local Cryptographic Anti-Spoofing & Cross-View Truth:** A compromised live OS can fake a shutdown/scan screen, silently suppress checks, or lie to live userspace tools (`ls`, `stat`, `/proc/modules`) without a deterministic offline ground truth to expose the lie.

**HearthBoot** eliminates these gaps without introducing cloud dependencies, external SOC infrastructure, or fragile manual workflows. It rests on six non-negotiable engineering principles:

- **Zero-Cloud, Local-First Sovereignty:** All keys, policies, TPM2 objects, authenticity proofs, and scan verdicts are generated, stored, and verified locally on hardware owned by the user.
- **Fire-and-Forget Ergonomics, Zero-Brick Safety:** Scans trigger automatically via one-shot UEFI `BootNext` cold reboots (scheduled or on-demand) and are protected by hardware watchdogs so any hang, panic, or power loss seamlessly returns the machine to its normal OS.
- **Zero-Trust Toward the Live OS:** HearthBoot assumes the live OS kernel and userspace may already be compromised. Every anti-spoofing, anti-rollback, and anti-replay control is anchored in UEFI Secure Boot + TPM 2.0 hardware state.
- **Zero-Mount Userspace Forensics:** Target OS partitions are **never** mounted by the Guardian kernel. Target filesystem drivers are compiled out; all MBR, GPT, LUKS2, LVM2, FAT32, and ext4 parsing occurs in memory-bounded, seccomp+Landlock sandboxed userspace workers over `O_RDONLY` block handles.
- **Deterministic Cross-View Truth:** Signed periodic and pre-shutdown live-OS inventory snapshots are diffed against offline raw-disk truth, trapping rootkits in a cryptographic Catch-22.
- **Radical Intellectual Honesty:** Every hardware trust boundary (including SPI flash/SMM, management engines, and storage-controller firmware) is documented explicitly, along with unambiguous escalation rules for when external write-protected recovery media on separate hardware remains mandatory.

---

## System Architecture Overview & End-to-End Lifecycle

```mermaid
flowchart TD
    subgraph LiveOS["Live OS (Assumed Potentially Compromised)"]
        G["hearthav-guard.service / hearthd"] -->|"Periodic + Pre-Boot Quiesce"| SNAP["Signed Live-OS Inventory Snapshot (Chained to ledger.py + TPM LSK)"]
        SCHED["Scheduler / User CLI"] -->|"Set BootNext = HearthBoot and ACPI Cold Reset"| REBOOT["Hardware Cold Reboot"]
    end

    subgraph Firmware["Platform Firmware and TPM 2.0 Root of Trust"]
        REBOOT --> UEFI["UEFI Boot Manager (Consumes/Clears BootNext, Arms UEFI WDT)"]
        UEFI -->|"Secure Boot Verify and Measure PCR 0,2,4,7,8,9,11,14"| STUB["Signed Guardian UKI (Immutable .cmdline + Monolithic Kernel + Initrd)"]
    end

    subgraph Guardian["HearthBoot Pre-OS Guardian (Air-Gapped, Zero Target FS Drivers)"]
        STUB --> P0["Phase 0: Pre-Disk-Touch Attestation (HW WDT, NV_MIN_VER check, Encrypted Unseal ProofSeed, Increment NV_SCAN_EPOCH, Ephemeral Key, TPM2_Quote)"]
        P0 --> LOCK["HARDWARE LATCH: TPM2_PCR_Extend PCR 11 'phase:disk-inspect' (ProofSeed and Guardian AK permanently locked)"]
        LOCK --> UX["User Anti-Spoofing Screen (Sealed Canary + Identicon + Epoch HOTP/TOTP + Pre-LUKS Gate)"]
        UX --> P1["Phase 1: Zero-Mount Forensic Inspection (BLKROSET + RO dm-linear -> seccomp/Landlock Userspace Parsers + Cross-View Diff + HearthProbe)"]
        P1 --> P2["Phase 2: Verdict, Ephemeral Report Seal, Atomic Evidence Ring Append, Auto-Return or CRITICAL Hold"]
    end
```

---

## 1. Fire-and-Forget Boot Orchestration

### 1.1 Guardian UKI Packaging & Dedicated Read-Only A/B Slots

HearthBoot packages its entire pre-OS environment into a single Authenticode-signed **Unified Kernel Image (UKI)** conforming to the UAPI Group UKI Specification. Packing the kernel, immutable command line, minimal initramfs, and revocation metadata into one signed PE/COFF binary eliminates split-artifact tampering (such as swapping an unmeasured `initrd` or appending `init=/bin/sh` to kernel parameters).

#### UKI PE/COFF Section Layout

| PE Section | Contents | Integrity & Enforcement |
| :--- | :--- | :--- |
| `.osrel` | `hearthboot-os-release` (version, build ID, security version `UKI_SVN`) | Measured into PCR 11 by stub; parsed by verifier. |
| `.cmdline` | **Immutable baked kernel command line** (see below) | Signed inside PE; stub **hard-rejects** external UEFI `LoadOptions` under Secure Boot. |
| `.linux` | Hardened, **monolithic** Linux kernel (`CONFIG_MODULES=n`) | Measured into PCR 11; zero loadable kernel module surface. |
| `.initrd` | Compressed CPIO Guardian userspace (static C/Rust binaries + minimal policy/signatures) | Measured into PCR 11; lives exclusively in RAM (`tmpfs`/`rootfs`). |
| `.uname` | Exact kernel version string | Measured into PCR 11. |
| `.sbat` | SBAT generation metadata (`hearthboot,1,HearthAV,hearthboot,...`) | Enables firmware/shim-level revocation of vulnerable Guardian releases. |
| `.pcrpkey` | Public key of HearthBoot PCR Policy Signing Authority | Embedded for `TPM2_PolicyAuthorize` verification. |
| `.pcrsig` | JSON-encoded signatures over expected PCR 11 digests + `NV_MIN_VER` policy | Authorizes TPM unseal for this specific UKI version without re-enrolling on updates. |

#### Hardened Guardian Kernel Configuration (`.linux` + `.cmdline`)

The Guardian kernel is compiled specifically for offline forensics, stripping attack surface that ordinary distribution kernels must carry:

- **Compiled Out (`=n`):** `CONFIG_MODULES`, `CONFIG_KEXEC`, `CONFIG_KEXEC_FILE`, `CONFIG_HIBERNATION`, `CONFIG_SWAP`, `CONFIG_DEVMEM`, `CONFIG_DEVKMEM`, `CONFIG_PROC_KCORE`, `CONFIG_BPF_SYSCALL`, `CONFIG_IO_URING`, `CONFIG_USERFAULTFD`, `CONFIG_NET` (fully air-gapped — no TCP/IP, Wi-Fi, Bluetooth, or NIC drivers at all; local `AF_UNIX` only if `CONFIG_UNIX=y` with zero network interfaces), and **all target filesystem drivers**: `CONFIG_EXT4_FS=n`, `CONFIG_EXT2_FS=n`, `CONFIG_EXT3_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_FAT_FS=n`, `CONFIG_NTFS3_FS=n`, `CONFIG_BTRFS_FS=n`, `CONFIG_XFS_FS=n`, `CONFIG_FUSE_FS=n`.
- **Compiled In (`=y`):** `CONFIG_BLK_DEV_NVME`, `CONFIG_AHCI`, `CONFIG_SCSI`, `CONFIG_MMC_BLOCK`, `CONFIG_BLK_DEV_DM` (only `dm-linear`, optional `dm-crypt`), `CONFIG_TCG_TPM`, `CONFIG_TCG_CRB`, `CONFIG_TCG_TIS`, `CONFIG_WATCHDOG`, `CONFIG_WATCHDOG_NOWAYOUT`, `CONFIG_ITCO_WDT`, `CONFIG_SP5100_TCO`, `CONFIG_WDAT_WDT`, `CONFIG_SECURITY_LANDLOCK`, `CONFIG_SECCOMP_FILTER`, `CONFIG_SECURITY_LOCKDOWN_LSM`, `CONFIG_INTEL_IOMMU`, `CONFIG_AMD_IOMMU`, `CONFIG_SIMPLEDRM` / `CONFIG_FB_EFI` (pre-OS display without complex GPU drivers), USB HID (keyboard only, no USB mass-storage auto-bind by default).
- **Immutable `.cmdline`:**
  ```text
  ro quiet lockdown=confidentiality oops=panic panic=5 rd.lvm=0 rd.md=0 rd.dm=0 rd.luks=0
  noresume noswap init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1
  intel_iommu=on amd_iommu=on iommu.strict=1 mitigations=auto
  ```

#### Dedicated Read-Only Measured A/B Guardian Slots

On ordinary Linux desktops, HearthBoot installs two alternating UKI slots on the EFI System Partition (ESP):
- `\EFI\HearthBoot\hearthboot-a.efi` (Active slot, pointed to by UEFI `BootXXXX` entry `"HearthBoot Guardian"`)
- `\EFI\HearthBoot\hearthboot-b.efi` (Staging/Standby slot for atomic upgrades)

**Why ESP-resident UKI + A/B Slots?**
1. UEFI firmware natively loads PE/COFF executables from the ESP without requiring custom bootloaders or risky disk repartitioning.
2. Any unauthorized write to `hearthboot-a.efi` by a compromised live OS **immediately invalidates** both its UEFI Secure Boot Authenticode signature AND its TPM2 PCR 4 / PCR 11 measurements—causing the firmware to refuse boot or the TPM to refuse unsealing.
3. **Atomic Upgrades:** Upgrades follow `hearth-trust`'s signed-transition philosophy (`HearthAV/core/crates/hearth-trust/src/lib.rs`). The new signed UKI is written to the inactive slot (`B`), verified against the pinned release public key and `UKI_SVN > current_SVN`, tested via a one-shot `BootNext` trial boot, and ONLY after the new Guardian boots genuinely, verifies its own TPM policy, and increments `NV_MIN_VER` (see §2.3) is the UEFI `BootXXXX` entry atomically flipped to slot `B`. If the trial boot fails, the hardware watchdog falls back to the normal OS with slot `A` untouched.

*(Optional High-Security Hardware Profile: On systems supporting GPT partition write-protection or separate eMMC/SPI/secondary partition lock, the Guardian UKI can reside on a dedicated read-only GPT partition with `GPT_ATTR_READ_ONLY` (`bit 60`), while still relying on Secure Boot + TPM2 PCRs as the cryptographic root of integrity rather than advisory partition flags.)*

---

### 1.2 UEFI `BootNext` One-Shot Cold-Boot Triggering

HearthBoot supports two ergonomic trigger modes:
1. **Scheduled Unattended Scan:** A `systemd` timer (`hearthboot-schedule.timer`) configures the next reboot/shutdown (e.g., weekly on Sunday at 03:00 or on the next user-initiated reboot/shutdown via an idle/poweroff hook) to stage a pre-boot quiesce snapshot and arm `BootNext`.
2. **On-Demand Scan:** The user clicks *"Run Deep Offline Scan"* in the HearthAV desktop UI or runs `hearth-ctl offline-scan --reboot` (authenticated via PolicyKit / `hearth-trust`).

#### Trigger Protocol

1. **Pre-Boot Quiesce Snapshot:** `hearthav-guard.service` captures and signs the final live-OS inventory snapshot (§4.2) right before filesystem sync/unmount (`systemd-shutdown` drop-in `/usr/lib/systemd/system-shutdown/hearthboot-quiesce`).
2. **UEFI `BootNext` Arming:** The privileged helper locates the enrolled `BootXXXX` entry matching `\EFI\HearthBoot\hearthboot-{a|b}.efi` (verifying its DevicePath and SHA-256 against the enrolled slot manifest), writes the 2-byte little-endian `XXXX` value to UEFI variable:
   - GUID: `8be4df61-93ca-11d2-aa0d-00e098032b8c` (`EFI_GLOBAL_VARIABLE`)
   - Name: `BootNext`
   - Attributes: `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS` (`0x00000007`)
3. **Mandatory Hardware Cold Reset (Zero `kexec`):** The orchestrator invokes an ACPI/EFI cold reset (`reboot(LINUX_REBOOT_CMD_RESTART)` / `EFI_RESET_COLD`), **never** `kexec`.
   - *Cryptographic Justification:* `kexec` transfers control directly between kernels in RAM without resetting the platform hardware or the TPM. Consequently, `TPM2_Startup(CLEAR)` never occurs, PCRs are NOT reset to `0`, and a compromised live kernel retains Ring-0 control across a `kexec` transition. Only a true firmware reset resets TPM PCRs and forces the UEFI Boot Manager to re-measure the boot chain from CRTM (PCR 0) upward.

#### Mitigating Broken UEFI Firmware (`BootNext` Non-Clearing Quirk)

Per UEFI Spec §3.1.1, the UEFI Boot Manager MUST delete `BootNext` before transferring control to the selected boot option. In practice, a small fraction of consumer desktop motherboards exhibit a firmware bug where `BootNext` persists across boots, risking an infinite scan loop. HearthBoot eliminates this hazard defensively:
1. **Enrollment Self-Test:** During initial enrollment, HearthBoot runs a 1-second dry-run `BootNext` verification boot and inspects `/sys/firmware/efi/efivars/BootNext-*` immediately upon entry to classify firmware behavior.
2. **Early Defensive Clear:** Inside Guardian Phase 0 (before mounting/reading any target disk and before watchdog risks), `hearthboot-init` checks if `BootNext` still exists in `efivarfs`; if present, it immediately deletes `BootNext` (`unlink` after clearing immutable flag `FS_IMMUTABLE_FL`) so any subsequent watchdog reset is guaranteed to return to `BootOrder[0]`.
3. **Stub-Level Loop Guard (UEFI Boot Services):** If a firmware bug prevents even reaching the Linux kernel while failing to clear `BootNext`, the HearthBoot UEFI stub itself deletes `BootNext` via `RT->SetVariable(L"BootNext", &EFI_GLOBAL_VARIABLE, 0, 0, NULL)` *before* `ExitBootServices()`. This runs in <5 ms immediately after Secure Boot verification.

---

### 1.3 Hardware Watchdog & Zero-Brick Automatic Fallback

An ordinary desktop user must never be stranded in a hung pre-OS scanner. HearthBoot implements a **two-tier hardware watchdog architecture**:

| Watchdog Tier | Coverage Window | Mechanism | Timeout & Action |
| :--- | :--- | :--- | :--- |
| **Tier 1: UEFI Boot Services WDT** | UKI stub start → Kernel init handover | `BS->SetWatchdogTimer(60, 0x10001, 0, NULL)` (kept active until just before `ExitBootServices`, then hardware WDT takes over) | 60 s hard reset if UKI stub, TPM init, or early decompression hangs. |
| **Tier 2: Linux Hardware WDT** | `hearthboot-init` PID 1 → Final reboot | Opens `/dev/watchdog0` (`iTCO_wdt`, `sp5100_tco`, `wdat_wdt`) with `CONFIG_WATCHDOG_NOWAYOUT=y` and `WDIOC_SETTIMEOUT = 90s`. | Fed **only** by the main supervisor heartbeat loop when forward progress (sector/entry counter advancing) is verified. Deadlock, OOM, kernel panic (`panic=5`), or supervisor crash forces hardware reset in ≤ 90 s. |
| **Tier 3: Global Wall-Clock Ceiling** | Entire scan session | Monotonic `CLOCK_BOOTTIME` deadline enforced by supervisor (default: **15 minutes** unattended; extended when interactive LUKS/review prompt is active). | Cleanly aborts remaining targets, records `INCOMPLETE_GAP: timeout`, persists partial signed report, and invokes `EFI_RESET_COLD`. |

**Fallback Guarantee:** Because `BootNext` was consumed by UEFI (and double-cleared by the UKI stub before `ExitBootServices`), **every** hardware watchdog reset, kernel panic, AC power loss, or timeout automatically boots `BootOrder[0]` (the normal Linux OS) with zero user intervention and zero disk writes to target OS partitions.

*(Fallback for Machines Lacking Exposed Hardware WDT: On rare VMs/boards where no hardware WDT driver binds, HearthBoot logs `wdt_unavailable` in its report metadata and relies on `panic=5`, `oops=panic`, and the strict `CLOCK_BOOTTIME` supervisor timer + `watchdog` softlockup/hardlockup detectors (`nmi_watchdog=1`, `hardlockup_panic=1`, `softlockup_panic=1`).)*

---

### 1.4 Strict Read-Only Target Disk Handling & Isolated Report Persistence

#### Enforcing Absolute Read-Only Target Disks

HearthBoot preserves and strengthens every read-only invariant from `HearthAV/RECOVERY.md` and `HearthAV/offline-reader.c`:
1. **Zero Kernel VFS Mounts:** Target ext4, FAT32, XFS, Btrfs, and NTFS partitions are never passed to `mount(2)`. Their filesystem drivers do not exist in the Guardian kernel.
2. **No Auto-Activation / No Swap / No Resume:** Guardian initramfs ships zero `lvm2`, `mdadm`, `udisks2`, `swapon`, or `systemd-udevd` volume-activation rules; kernel cmdline enforces `rd.lvm=0 rd.md=0 rd.luks=0 noresume noswap`.
3. **Kernel Block-Layer Write Lock:** Before opening any target partition, `hearthboot-broker` executes `ioctl(fd, BLKROSET, &one)` on both the partition and parent block device (excluding the isolated evidence ring, if on a separate partition, which is unlocked strictly *after* all target descriptors are closed—see below), and constructs a randomly named `DM_READONLY_FLAG` `dm-linear` device-mapper view covering the target sector range.
4. **Descriptor-Level Enforcement:** Parser workers receive only an `O_RDONLY | O_CLOEXEC` file descriptor via `SCM_RIGHTS` and have `pwrite64`/`write` to block FDs blocked at both kernel (`O_RDONLY` + `DM_READONLY_FLAG` + `BLKROSET`) and seccomp layers.

#### Isolated Signed Report Persistence (Without Touching Target OS Filesystems)

How does a strictly read-only Guardian deliver its signed report to the user and the live OS without ever mounting or writing to target OS partitions (`/` or `/boot`)? HearthBoot supports three ordered persistence channels, selected automatically at enrollment:

| Channel | Storage Medium | How Writes Are Isolated | Best For |
| :--- | :--- | :--- | :--- |
| **Channel A (Recommended): Dedicated HearthBoot Evidence Ring Partition** | Small 32–64 MiB GPT partition (`TypeGUID = 7a4c9e21-8b3d-4f6a-91c2-5e8d0a3b7f14`, label `HEARTH_EVIDENCE`) | **No filesystem at all.** Fixed circular array of 64 × 512 KiB slots. Each slot has a 64-byte header (`magic`, `slot_seq`, `epoch`, `payload_len`, `sha256`, `sig_ed25519`). Opened `O_RDWR | O_DSYNC` **only in Phase 2** after all target FDs are closed and all parser sandboxes are reaped. Power-loss atomic: oldest slot is overwritten only after new slot's checksum & signature commit. | New installs or systems with 64 MiB free space. Zero FAT/ext4 write code ever runs. |
| **Channel B (Zero-Repartitioning Desktop Default): Pre-Allocated Contiguous ESP Ring File** | `\EFI\HearthBoot\reports.ring` (8 MiB, pre-allocated once at enrollment as contiguous FAT32 clusters) | At enrollment, the ring file is created and its LBA extent list is verified. In Phase 2 (after all target parsers terminate), a tiny isolated `hearthboot-ringwriter` parses the ESP BPB/FAT read-only, verifies the exact cluster chain of `reports.ring` has not moved or overlapped any other file, verifies the ring header magic, and writes **strictly inside the pre-allocated slot LBAs** (zero FAT table edits, zero directory edits, zero file growth!). | Existing ordinary Linux desktops (Pop!_OS/Ubuntu/Fedora) without repartitioning. |
| **Channel C: UEFI NVRAM Compact Summary + Console/QR (Zero-Write Forensic Mode)** | UEFI Variable `HearthBootLastSummary` (≤ 512 bytes: `epoch`, `verdict`, `report_sha256`, `ak_sig_short`) + on-screen summary & QR code | Zero block-device writes whatsoever. Guarded against NVRAM wear (max 1 tiny variable overwritten in place, checked against `QueryVariableInfo` free-space threshold ≥ 64 KiB so NVRAM exhaustion cannot brick firmware). | Strict forensic "Zero-Write" mode or read-only media checks. |

**Critical Verdict Hold Policy:** If Phase 1 produces `CRITICAL_COMPROMISE` or `HIGH_RISK` (e.g., a Cross-View cloaked file or tampered kernel/EFI binary), HearthBoot **does not silently reboot back into the compromised OS**. Instead, it:
1. Displays the high-contrast pre-OS authenticity proof + concise human-readable forensic findings + QR/hash digest directly on the local framebuffer console,
2. Writes the signed evidence bundle to Channel A/B (unless Zero-Write mode is enabled),
3. Waits for explicit local user keypress (`[P] Power Off (Recommended)`, `[E] Export full report to inserted USB`, `[R] Reboot to OS anyway (Unsafe)`), pausing the automatic reboot while still honoring explicit user action.

---

## 2. Anti-Spoofing, Measured Boot & Honest Trust Boundaries

### 2.1 Threat Model: When the Live OS Is Already Hostile

Assume an adversary has already achieved Ring-0 (kernel rootkit) or Ring-3 root persistence on the live Linux desktop. When the user triggers or expects a HearthBoot offline scan, the adversary has six concrete attack vectors:

| # | Adversary Attack | Mechanism | HearthBoot Cryptographic Countermeasure |
| :---: | :--- | :--- | :--- |
| **A1** | **Fake Reboot / Userspace UI Spoof** | Compromised OS dims display, simulates BIOS splash, draws a counterfeit "HearthBoot: System Clean!" screen, then returns to desktop without ever rebooting. | **TPM2-Sealed User Proof of Authenticity (§2.4):** Live OS cannot unseal `ProofSeed` (wrong PCR 4/11) and cannot predict Epoch-bound HOTP / personal sealed canary. |
| **A2** | **LUKS Passphrase Phishing** | Compromised OS displays a fake Guardian LUKS prompt to capture the user's disk passphrase. | **Pre-Prompt Authenticity Gate:** Guardian displays the TPM-verified Proof of Authenticity **before** requesting any LUKS passphrase. User never types passphrase unless proof matches. |
| **A3** | **UKI Replacement / `kexec` Hijack / Cmdline Injection** | Rootkit overwrites `hearthboot-a.efi`, launches a trojanized kernel via `kexec`, or passes `init=/bin/evil`. | **UEFI Secure Boot + Immutable `.cmdline` + TPM PCR 4/7/11:** Modified UKI fails Secure Boot; `kexec` cannot reset TPM PCRs; TPM refuses to unseal `ProofSeed` or sign with Guardian AK. |
| **A4** | **UKI Downgrade / Rollback** | Attacker replaces current UKI with an older, validly signed HearthBoot UKI containing a patched parser bug. | **TPM2 NV Monotonic Anti-Rollback Counter (`NV_MIN_VER`):** Older UKI fails `TPM2_PolicyNV(NV_MIN_VER <= UKI_SVN)`. |
| **A5** | **Clean-Report Replay or Forgery** | Attacker replays an older genuinely signed "Clean" report, or forges a new report after a real compromise. | **TPM2 Hardware `NV_SCAN_EPOCH` Counter + Guardian AK `TPM2_Quote`:** Live OS cannot invoke Guardian AK (wrong PCRs); replayed reports carry stale `epoch < current_epoch`. |
| **A6** | **Silent Scan Suppression (DoS)** | Compromised OS silently ignores scheduled `BootNext` or blocks reboot so offline scans never run. | **Visible Schedule & Epoch Continuity + Firmware Boot Menu Entry:** User notices missing scheduled scan / stale `epoch`; user can always invoke `"HearthBoot Guardian"` directly from the UEFI F12/F8 boot menu, bypassing the live OS entirely. |

---

### 2.2 UEFI Secure Boot Profiles

HearthBoot supports two explicitly documented Secure Boot deployment profiles so both security enthusiasts and ordinary Linux desktop users can deploy safely:

#### Profile A (Gold Standard): Custom PK / KEK / db
- **Trust Root:** Machine owner places UEFI firmware in Setup Mode and enrolls a locally generated Platform Key (`PK`), Key Exchange Key (`KEK`), and Signature Database (`db`) containing only:
  1. The HearthBoot Release/Owner Signing Certificate (verifying `hearthboot-{a|b}.efi`),
  2. The user's OS kernel/UKI signing key,
  3. *(Optional, explicitly prompted)* Microsoft UEFI Third-Party CA **only if** Option ROM audit detects discrete GPU/NIC/storage firmware signed by it.
- **Honest Operational Caveat:** Dropping Microsoft's 3rd-Party UEFI CA on consumer PCs with discrete GPUs or Thunderbolt/NVMe Option ROMs can soft-brick display output during POST. HearthBoot's enrollment wizard **scans loaded Option ROM certificates (`PCR 2` event log) first** and refuses to drop the 3rd-Party CA unless all active OpROMs are verified safe or the user explicitly acknowledges hardware recovery instructions.

#### Profile B (Ordinary Desktop Pragmatic Default): Shim + MOK
- **Trust Root:** Works out-of-the-box on Ubuntu, Pop!_OS (when Secure Boot is enabled), Fedora, Debian, and openSUSE without touching platform `PK`/`KEK`.
- **Boot Chain:** `UEFI Firmware (db)` → `shimx64.efi` (Microsoft-signed, SBAT-protected) → `hearthboot-{a|b}.efi` (signed by HearthBoot MOK enrolled via `MokManager` at physical console with one-time password).
- **Critical Security Delta & Mitigation:** Under Profile B, `db` still trusts Microsoft's 3rd-Party CA and the distro shim, meaning Secure Boot *alone* would allow any Microsoft-signed bootloader (e.g., an unhardened distro GRUB) to boot. **HearthBoot neutralizes this gap via TPM2 PCR binding:** the Guardian `ProofSeed` and `Guardian AK` unseal **only** when PCR 4, PCR 7, PCR 11, **and PCR 14** (`MokList`/`MokListX`/`MokSBState`) match the exact authorized HearthBoot UKI state—so booting any other Microsoft-signed binary cannot access Guardian secrets.

---

### 2.3 TPM 2.0 Measured Boot, Policy Composition & Hardware Phase Lock

HearthBoot exclusively uses the **TPM 2.0 SHA-256 PCR bank** (SHA-1 bank measurements are rejected; TPM 1.2 is unsupported).

#### Exact PCR Allocation & Semantics

| PCR | Measured By | Contents Covered | Direct-UKI (Profile A) | Shim + MOK (Profile B) | Included in Seal Policy? |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **0** | Platform CRTM / UEFI | Core UEFI firmware code, PEI/DXE volumes | Exact firmware hash | Exact firmware hash | **Yes** (pinned; re-authorized on verified BIOS update) |
| **2** | UEFI Firmware | External PCIe/USB Option ROMs & UEFI drivers | Exact OpROM chain | Exact OpROM chain | **Yes** |
| **4** | UEFI Boot Manager | Boot Manager code, `EV_EFI_ACTION`, PE Authenticode hash of loaded EFI binary | Hash of `hearthboot.efi` | Hash of `shimx64.efi` + `hearthboot.efi` | **Yes** (or via `PolicyAuthorize` on PCR 11 + exact loader) |
| **7** | UEFI Firmware | `SecureBoot=1`, `PK`, `KEK`, `db`, `dbx`, and exact authority cert that verified the booted EFI binary | Custom `PK`/`db` + HearthBoot cert | Platform `db` + Microsoft CA | **Yes (Mandatory)** |
| **8** | Bootloader (GRUB/Shim) | External bootloader commands / kernel cmdline | `0x00...00` (all zero — proves no GRUB intermediary!) | `0x00...00` (Direct Shim→UKI, no GRUB!) | **Yes (Pinned to all-zero)** |
| **9** | Bootloader (GRUB/Linux) | Externally loaded `initrd` or config files | `0x00...00` (all zero — proves self-contained UKI!) | `0x00...00` | **Yes (Pinned to all-zero)** |
| **11** | `systemd-stub` / HearthBoot Stub | UKI PE sections (`.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname`, `.sbat`) + **Runtime Phase Extensions** | Exact UKI Phase-0 digest | Exact UKI Phase-0 digest | **Yes (via `PolicyAuthorize`)** |
| **14** | `shimx64.efi` | `MokList`, `MokListX`, `MokSBState` (enforces MOK validation is enabled) | N/A (all zero) | Exact enrolled MOK state | **Yes (Profile B)** |

*Architectural Note on PCR 8 & PCR 9:* Pinning PCR 8 and PCR 9 to `0000...0000` (all zeros) provides a crisp cryptographic invariant: it proves the Guardian UKI booted directly from UEFI (or directly from `shimx64.efi`) with **zero** intermediary GRUB scripts, zero mutable `grub.cfg`, and zero externally loaded initramfs archives.

#### TPM 2.0 Object & NV Index Map

| Handle / Index | Type | Attributes | Purpose |
| :--- | :--- | :--- | :--- |
| `0x81000001` | Persistent SRK (ECC P-256) | `fixedTPM`, `fixedParent`, `restricted`, `decrypt` | Storage Root Key in Owner Hierarchy; also used to establish **salted encrypted parameter sessions**. |
| `0x81000040` | Persistent **Guardian AK** (ECC P-256, ECDSA-SHA256) | `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `restricted`, `sign`, `userWithAuth=0`, `authPolicy = GuardianPolicy` | Hardware-bound Restricted Attestation Key. Can execute `TPM2_Quote` **only** in Guardian Phase 0. Cannot be exported or called by the live OS. |
| `0x81000041` | Sealed Data Object (**`ProofSeed`**, 32 bytes) | `fixedTPM`, `fixedParent`, `userWithAuth=0`, `adminWithAuth=0`, `authPolicy = GuardianPolicy` | 256-bit TPM-generated CSPRNG secret (`TPM2_GetRandom`) deriving all local user authenticity proofs (§2.4). |
| `0x01500010` | **`NV_MIN_VER`** (`TPMA_NV_COUNTER`, 8 bytes) | `TPMA_NV_COUNTER`, `TPMA_NV_POLICYWRITE`, `TPMA_NV_POLICYREAD`, `TPMA_NV_AUTHREAD` | Hardware-monotonic **Anti-Rollback Counter**. Holds the minimum allowed Guardian Security Version Number (`UKI_SVN`). Write policy requires genuine Guardian Phase 0 + signed upgrade authorization. |
| `0x01500011` | **`NV_SCAN_EPOCH`** (`TPMA_NV_COUNTER`, 8 bytes) | `TPMA_NV_COUNTER`, `TPMA_NV_POLICYWRITE`, `TPMA_NV_AUTHREAD` | Hardware-monotonic **Anti-Replay Scan Counter** ($E$). Incremented exactly once on every genuine Guardian Phase 0 boot. Write policy requires Guardian Phase 0. |
| `0x81000042` | Persistent **Live-OS Snapshot Key (LSK)** (ECC P-256) | `fixedTPM`, `fixedParent`, `sign` (non-restricted, bound to Live OS PCR 7) | Signs live-OS inventory snapshots (§4.2) to prevent unprivileged tampering and anchor the live chain. Strictly separated from Guardian AK. |

#### Composable Policy Without Upgrade Fragility (`TPM2_PolicyAuthorize` + `TPM2_PolicyNV`)

Naive PCR pinning breaks every time HearthBoot ships a security update (because PCR 11 and PCR 4 change). HearthBoot solves this cleanly using TPM 2.0's native **Authorized Policy** mechanism:

1. **Enrollment (`GuardianPolicy` Root Digest):**
   - At enrollment, HearthBoot constructs the immutable root `authPolicy` digest attached to `ProofSeed` (`0x81000041`), `Guardian AK` (`0x81000040`), and `NV_SCAN_EPOCH` write-auth:
     ```text
     GuardianPolicy = PolicyHash(
         TPM2_PolicyPCR(PCRs = {0, 2, 7, 8, 9 [, 14]}, digest = enrolled_platform_digest)
         || TPM2_PolicyAuthorize(keySign = GuardianPolicyPubKey, policyRef = "HearthBoot-v1")
     )
     ```
2. **Per-Release Authorized Sub-Policy (`.pcrsig` inside UKI):**
   - For each HearthBoot UKI release with Security Version $V = \text{UKI\_SVN}$, the release/owner authority signs the sub-policy digest:
     ```text
     SubPolicy_V = PolicyHash(
         TPM2_PolicyPCR(PCRs = {4, 11}, digest = expected_phase0_digest_V)
         || TPM2_PolicyNV(nvIndex = 0x01500010 [NV_MIN_VER], operandB = uint64_be(V), operation = TPM2_EO_UNSIGNED_LE)
     )
     ```
   - **Anti-Rollback Proof:** In TPM 2.0 Part 3 §23.11, `TPM2_PolicyNV` evaluates `NV_contents <op> operandB`. With `operation = TPM2_EO_UNSIGNED_LE`, the TPM checks:
     $$\text{NV\_MIN\_VER} \le V$$
     When the user upgrades from $V_1$ to $V_2$ ($V_2 > V_1$), the newly booted $V_2$ Guardian increments `NV_MIN_VER` up to $V_2$. Because `NV_MIN_VER` is a hardware `TPMA_NV_COUNTER`, it can **never** be decremented (short of a full TPM Clear, which permanently destroys the SRK, `ProofSeed`, and `Guardian AK`!). Any subsequent attempt by a compromised OS to roll back to the validly signed $V_1$ UKI fails `NV_MIN_VER <= V_1` inside the TPM silicon, blocking unsealing and attestation.
3. **Surviving Legitimate BIOS/UEFI Firmware Updates:**
   - Legitimate motherboard BIOS updates change PCR 0 (and occasionally PCR 2). Before applying a BIOS update, the user invokes `hearth-ctl prepare-firmware-update` (or if unexpected, HearthBoot detects `PCR 0` mismatch, refuses to auto-unseal, displays an explicit **"Platform Firmware Measurement Changed (PCR 0)"** warning on the pre-OS console with old vs. new PCR 0 digests and firmware version strings, and requires deliberate user-confirmed re-enrollment after verifying the update was intentional).

#### Defeating Passive dTPM Bus Sniffing (Mandatory TPM2 Parameter Encryption)

Discrete TPM 2.0 chips connected over LPC or SPI buses are vulnerable to passive logic-analyzer bus sniffing during `TPM2_Unseal` if secrets travel in plaintext over the bus. HearthBoot **mandates TPM 2.0 Parameter Encryption** on every sensitive command:
1. Establish an encrypted salted policy/HMAC session via `TPM2_StartAuthSession(tpmKey = SRK_0x81000001, sessionType = TPM2_SE_POLICY, symmetric = AES-128-CFB, authHash = SHA-256)`.
2. Set `TPMA_SESSION_ENCRYPT` on the `TPM2_Unseal(ProofSeed)` response so `ProofSeed` is encrypted with the session AES-128-CFB key inside the TPM silicon before crossing the LPC/SPI bus into CPU RAM.

#### Two-Phase Hardware Lock ("Latch & Seal-Shut")

Even though HearthBoot uses zero-mount sandboxed userspace parsers (§3), defense-in-depth demands that a hypothetical vulnerability during disk inspection can **never** reach the long-term TPM secrets. HearthBoot enforces a strict **Hardware Phase Lock**:

1. **Phase 0 (`enter-guardian`, Zero Target Disk Bytes Read):**
   - `hearthboot-init` verifies TPM2 clock/epoch, runs `TPM2_PolicyPCR` + `TPM2_PolicyNV` + `TPM2_PolicyAuthorize`.
   - Unseals `ProofSeed` (over encrypted session) into `mlock()`ed, `MADV_DONTDUMP` memory, computes the user authenticity proofs (§2.4), and **immediately `explicit_bzero()`s `ProofSeed` from RAM**!
   - Increments `NV_SCAN_EPOCH` via `TPM2_NV_Increment(0x01500011)` and reads the new epoch $E$.
   - Generates a fresh 256-bit `boot_nonce` (XOR of `TPM2_GetRandom(32)` and kernel `getrandom(32)`) and an **ephemeral Ed25519 session keypair** `(sk_eph, pk_eph)` held solely in `mlock()`ed memory of the tiny supervisor process.
   - Invokes hardware `TPM2_Quote(Guardian AK)` over:
     $$\text{qualifyingData} = \text{SHA256}(\text{"HearthBoot-Session-v1"} \parallel E \parallel \text{boot\_nonce} \parallel \text{pk\_eph})$$
   - **HARDWARE LATCH:** Immediately executes:
     ```text
     TPM2_PCR_Extend(PCR 11, SHA256("hearthboot:phase:disk-inspect"))
     ```
   - **Effect:** From this microsecond until the next hardware cold reset, PCR 11 no longer matches `SubPolicy_V`. Neither `ProofSeed`, nor `Guardian AK`, nor `NV_SCAN_EPOCH` write access can be invoked by **any** code on the machine—not even by a hypothetical Ring-0 exploit inside the Guardian kernel!
2. **Phase 1 (`disk-inspect`):** Sandboxed userspace workers parse target disks read-only and stream structured findings to the supervisor.
3. **Phase 2 (`finalize`):** Supervisor terminates/reaps all parser workers, computes the canonical report hash, signs `(report_hash || E || boot_nonce || verdict)` using `sk_eph`, attaches the Phase-0 hardware `TPM2_Quote` certifying `pk_eph`, immediately `explicit_bzero()`s `sk_eph`, and commits the report bundle.

*Honest Residual Note:* Binding the report to `sk_eph` means a hypothetical Guardian *kernel* 0-day during Phase 1 could theoretically read `sk_eph` from supervisor RAM and forge *that single scan's* report, **but** it still cannot extract `ProofSeed` or misuse `Guardian AK` to forge future boots or phish future authenticity screens. Because target filesystem drivers are compiled out and all parsing runs in seccomp+Landlock userspace, reaching Guardian Ring-0 requires chaining a userspace parser RCE with a Linux core-kernel sandbox escape using only ~10 allowed syscalls.

---

### 2.4 Local User-Verifiable Proof of Authenticity (Anti-Spoofing UX)

To defeat fake-reboot screens (A1) and LUKS passphrase phishing (A2) with **zero cloud servers**, Guardian derives human-verifiable authenticity proofs from `ProofSeed` in Phase 0 and renders them on the pre-OS framebuffer **before** any LUKS prompt or verdict is displayed.

#### Closing the RTC-Rollback Replay Attack

A subtle flaw in naive local TOTP-only designs is **RTC rollback replay**: although a compromised live OS cannot compute future TOTP codes (it lacks `ProofSeed`), if an attacker somehow learned a TOTP code displayed during an earlier boot (e.g., via shoulder-surfing or camera), they could set the hardware RTC backwards to that timestamp. HearthBoot eliminates this completely by binding proofs to the **hardware-monotonic `NV_SCAN_EPOCH` ($E$)**:

#### Cryptographic Key Derivation (All Executed in Phase 0, Then `ProofSeed` Zeroed)

```text
K_hotp     = HKDF-SHA256(ikm=ProofSeed, salt="HearthBoot-v1", info="epoch-hotp",     len=32)
K_totp     = HKDF-SHA256(ikm=ProofSeed, salt="HearthBoot-v1", info="rtc-totp",       len=32)
K_canary   = HKDF-SHA256(ikm=ProofSeed, salt="HearthBoot-v1", info="sealed-canary",  len=32)
SAS_bytes  = HKDF-SHA256(ikm=ProofSeed, salt=E || boot_nonce, info="sas-identicon",  len=32)
```

#### Three User Verification Tiers (Supporting Zero-Phone to High-Assurance Users)

| Tier | User Hardware Needed | What Guardian Displays Before LUKS Prompt / Verdict | Security Guarantee |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Zero-Device Baseline)** | None | **1.** User's personal enrollment **Sealed Canary Phrase** (decrypted with `K_canary`, never stored in plaintext on disk or accessible to live OS).<br/>**2.** Monotonic **Scan Epoch `#E`** + deterministic **5×5 Geometric Visual Identicon** & **3-Word PGP SAS** derived from `HKDF(K_hotp, E)`. | Defeats 100% of live-OS software spoofing & fake-reboot screens (live OS cannot read pre-OS framebuffer or unseal `ProofSeed`). Vulnerable only to physical shoulder-surfing of the static canary across boots. |
| **Tier 2 (Recommended Standard — Anti-Shoulder-Surfing)** | Any offline phone authenticator app (Aegis, FreeOTP, Ente) **OR** a printed 100-entry **Paper Verification Card** generated at enrollment | **1.** **Epoch-Bound 6-Digit HOTP** (`RFC 4226(K_hotp, counter=E)`) alongside displayed `Epoch #E` (user checks counter `#E` on phone or crosses off line `#E` on paper card).<br/>**2.** **Time-Bound 6-Digit TOTP** (`RFC 6238-SHA256(K_totp, floor(RTC_UTC/30))`) + displayed hardware RTC UTC clock. | Defeats live-OS spoofing, RTC-rollback replay (HOTP counter $E$ is strictly monotonic in TPM NV), and passive shoulder-surfing of prior boots (one-time per epoch!). |
| **Tier 3 (Optional Hardware Token)** | FIDO2 token with `hmac-secret` (e.g., YubiKey / SoloKey) | Mutual challenge-response: Guardian challenges plugged token with `HKDF(ProofSeed, E)`, verifies signed response, and displays green token-confirmed badge. | Hardware mutual authentication without typing or reading codes. |

#### Pre-OS Anti-Spoofing Banner Example (Displayed Before LUKS Unlock)

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║  HEARTHBOOT PRE-OS GUARDIAN v1.0  │  SECURE BOOT: ENFORCED  │  TPM2: LOCKED ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  VERIFY AUTHENTICITY BEFORE ENTERING ANY PASSPHRASE:                        ║
║                                                                              ║
║   Scan Epoch : #00042  (Hardware Monotonic)     [ ■ □ ■ □ ■ ]                ║
║   Epoch HOTP : 847 291  <-- Match Phone/Card    [ □ ■ ■ ■ □ ]  Identicon     ║
║   Clock TOTP : 319 044  (RTC 2026-12-18 06:14Z) [ ■ ■ □ ■ ■ ]  #42           ║
║   Personal   : "copper-owl-lantern"             [ □ ■ □ ■ □ ]                ║
║   SAS Words  : delta · cobalt · spruce          [ ■ □ ■ □ ■ ]                ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  [!] If Epoch #42, HOTP, or Personal Canary DO NOT MATCH, DO NOT TYPE YOUR  ║
║      PASSPHRASE. Power off immediately and boot external recovery media.    ║
╚══════════════════════════════════════════════════════════════════════════════╝
Enter LUKS passphrase for target nvme0n1p3 (or press ESC for unencrypted scan):
```

---

### 2.5 Honest Hardware Trust-Boundary Analysis & Escalation Criteria

Consistent with HearthAV's commitment to intellectual honesty (`HearthAV/PLATFORM.md`, `HearthAV/RECOVERY.md`), HearthBoot **explicitly documents where local UKI + TPM2 trust ends**.

#### Trust-Boundary Coverage Matrix

| Threat / Attack Layer | Covered by HearthBoot (UKI + TPM2)? | Technical Explanation & Residual Gap |
| :--- | :---: | :--- |
| Ring-3 Malware, Persistence, `LD_PRELOAD`, Cron/Systemd/PAM/SSH Backdoors | **YES (High)** | Not executing offline; caught deterministically by Cross-View Truth + HearthProbe. |
| Ring-0 Linux Kernel Rootkits (LKM, ftrace, kprobe, eBPF, VFS/syscall hooks) | **YES (High)** | Dead after cold reset; cannot forge TPM2 PCRs; cloaking caught by Cross-View Truth. |
| Live-OS Fake Reboot, UI Spoofing, LUKS Passphrase Phishing | **YES (High)** | Blocked by TPM2-sealed `ProofSeed` + Epoch-bound HOTP/Canary gate. |
| ESP / Bootloader / Initramfs / Kernel Disk Bootkits (GRUB, systemd-boot, EFI apps) | **YES (High)** | Caught by UEFI Secure Boot + PCR 4/7/8/9/11 + offline raw FAT32/PE inspection. |
| Guardian UKI Tampering or Downgrade to Older Vulnerable UKI | **YES (High)** | Blocked by Secure Boot + `TPM2_PolicyAuthorize` + `NV_MIN_VER` counter. |
| Malicious Crafted Filesystem Exploit Targeting Offline Scanner Kernel | **YES (High)** | Eliminated by Zero-Mount architecture (no target FS drivers in Guardian kernel + seccomp/Landlock userspace parsers). |
| Passive Physical LPC/SPI Bus Sniffing on Discrete TPM | **YES (Mitigated)** | Mitigated by mandatory TPM2 salted parameter encryption (`TPMA_SESSION_ENCRYPT`). |
| **SPI Flash / UEFI Firmware Implant or SMM (Ring -2) Rootkit** | **NO (Outside Trust Boundary)** | Platform firmware executes *before* or *as* CRTM. A compromised SPI flash can perform a TOCTOU measurement attack (measure clean bytes into PCR 0 while executing malicious DXE/SMM code) or intercept RAM/framebuffer from SMM. |
| **Intel CSME/ME, AMD PSP/ASP, or BMC (Ring -3) Compromise** | **NO (Outside Trust Boundary)** | Out-of-band co-processors operate below UEFI/TPM visibility and can access host memory/display independently. |
| **Compromised SSD/NVMe Controller Firmware (Split-View FTL)** | **NO (Outside Trust Boundary)** | A malicious drive controller could serve benign sectors during HearthBoot's read-only scan and malicious sectors during normal OS boot. |
| **Active Physical Hardware Interposer / DMA Implant (Evil Maid with Tools)** | **PARTIAL / NO** | IOMMU strict mode mitigates unprivileged PCIe DMA after kernel boot, but not pre-boot DMA or active SPI/display interposers. |

#### Mandatory Escalation Rules: When External Write-Protected Recovery Media on Separate Hardware Is Required

Users and operators **MUST STOP** relying on local HearthBoot, **NEVER enter a LUKS passphrase on the suspect machine**, power off via hardware power cut, and switch to HearthAV's external write-protected recovery media on **separate trusted hardware** (`HearthAV/RECOVERY.md`) whenever ANY of the following occurs:

1. **Unexpected `PCR 0` or `PCR 2` Mismatch** with no authorized BIOS/UEFI or hardware change (potential SPI flash / Option ROM tampering).
2. **Authenticity Proof Failure** (wrong HOTP, wrong/missing Personal Canary, unexpected Epoch jump or regression) — indicates active spoofing or TPM tampering.
3. **Unexplained Secure Boot Disablement / Setup Mode Re-Entry / `PK`/`KEK`/`db` Drift** (`PCR 7` mismatch).
4. **HearthBoot Reports `CRITICAL_COMPROMISE`** involving UEFI ESP binaries, firmware capsules, or confirmed kernel/bootkit rootkit artifacts — treat the machine's firmware as potentially untrusted for remediation; image the drive read-only on separate trusted hardware before wiping/reflashing SPI firmware.
5. **High-Value / Targeted Threat Model** where physical Evil-Maid access, nation-state firmware implants, or storage-controller implants are plausible.

---

## 3. Zero-Mount Userspace Forensic Isolation

### 3.1 Eliminating Host Kernel VFS Attack Surface

Mounting an untrusted ext4 or FAT32 filesystem—even with `ro,noload,nosuid,nodev,noexec`—executes hundreds of thousands of lines of privileged Linux kernel filesystem code on attacker-controlled on-disk metadata (superblocks, extent trees, HTree directory indices, inline xattrs, FAT tables). Historically, crafted ext4/FAT images have repeatedly yielded Ring-0 out-of-bounds reads/writes and kernel panics.

HearthBoot eliminates this entire attack class:
- **Zero Target Filesystem Drivers in Kernel:** `CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_BTRFS_FS=n`, `CONFIG_XFS_FS=n`, `CONFIG_NTFS3_FS=n`, `CONFIG_FUSE_FS=n`. Even if an attacker attempted to call `mount(2)`, the Guardian kernel literally lacks the code to parse target filesystems.
- **Zero Automounters / Zero Block Probers:** No `blkid` auto-hooks, no `udisks`, no `lvm2` activation, no `mdadm`, no swap.

### 3.2 Privileged Minimal Broker (`hearthboot-broker`) & Privilege Separation

HearthBoot splits its pre-OS userspace into **four strictly separated processes**:

```
┌────────────────────────────────────────────────────────────────────────────┐
│  1. hearthboot-supervisor (PID 1 / Attestation & Orchestration)            │
│     • Holds TPM2 access in Phase 0 ONLY; closes /dev/tpmrm0 before Phase 1 │
│     • Holds ephemeral sk_eph in mlock() RAM; NEVER parses raw disk bytes   │
│     • Drives UI, watchdog heartbeat, Cross-View diff, and Phase 2 commit   │
└───────────────┬─────────────────────────────────────────┬──────────────────┘
                │ control socket                          │ findings IPC (bounded CBOR)
┌───────────────▼──────────────────────────┐  ┌───────────▼──────────────────────────────┐
│  2. hearthboot-broker (~800 LOC static C)│  │  3. hearthboot-fsparse (Unprivileged)    │
│     • Enumerates /sys/block              │  │     • UID/GID 65534, 0 caps, empty ns    │
│     • ioctl(BLKROSET, 1) on target dev   │  │     • Landlock ABI>=3 (0 paths allowed!) │
│     • Creates RO dm-linear view          │  │     • Seccomp-BPF strict ~12-syscall list│
│     • Opens O_RDONLY|O_CLOEXEC FD        ├─►│     • RLIMIT_AS=384MiB, RLIMIT_FSIZE=0   │
│     • Sends ONLY RO FD via SCM_RIGHTS    │  │     • Parses MBR/GPT/LUKS2/LVM2/FAT32/   │
│     • NEVER parses partition/FS metadata │  │       Ext4 purely via pread64() on FD    │
└──────────────────────────────────────────┘  └───────────┬──────────────────────────────┘
                                                          │ extracted file chunks (pipe)
                                              ┌───────────▼──────────────────────────────┐
                                              │  4. hearthprobe-worker (Unprivileged)    │
                                              │     • Same seccomp+Landlock+empty ns     │
                                              │     • No disk FD at all! Stream-only     │
                                              │     • Runs Tier 0–4 Deep File Analysis   │
                                              └──────────────────────────────────────────┘
```

### 3.3 Multi-Layer Sandbox Specification (`hearthboot-fsparse` & `hearthprobe-worker`)

Building directly on the defensive engineering patterns in `HearthAV/sandbox/sandbox.c` and `HearthAV/offline-reader.c`, every parser worker executes under **six independent kernel confinement layers**:

1. **Namespaces:** `CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWNS` with `pivot_root` into an empty, read-only `tmpfs` directory containing **zero** files and **zero** device nodes.
2. **Identity & Capabilities:** `setgroups(0, NULL)`, `setresgid(65534, 65534, 65534)`, `setresuid(65534, 65534, 65534)`, `PR_SET_NO_NEW_PRIVS=1`, `PR_SET_KEEPCAPS=0`, `PR_SET_DUMPABLE=0`, verified via `SYS_capget` that effective/permitted/inheritable capability sets are strictly zero.
3. **Hard Resource Limits (`setrlimit`):**
   - `RLIMIT_CORE = 0` (no core dumps)
   - `RLIMIT_FSIZE = 0` (cannot write any bytes to regular files)
   - `RLIMIT_AS = 384 MiB` (hard virtual memory cap per worker; prevents OOM amplification)
   - `RLIMIT_NOFILE = 16` (only `stdin=/dev/null`, `stderr=log_pipe`, `ipc_sock`, and `target_ro_block_fd`)
   - `RLIMIT_NPROC = 1` (cannot fork/spawn children)
   - `RLIMIT_CPU = 300s` (hard CPU budget per partition)
4. **Landlock LSM (ABI ≥ 3, plus ABI 4/6/10 Net/IPC Scoping):** Creates a ruleset handling all available FS, network, and IPC access rights and adds **zero** `LANDLOCK_RULE_PATH_BENEATH` rules before calling `landlock_restrict_self()`. The worker cannot open any path anywhere—even if a bug somehow bypassed seccomp.
5. **Seccomp-BPF Strict Allowlist (`SECCOMP_RET_KILL_PROCESS` default):**
   - **Allowed:** `pread64` (on the pre-opened `O_RDONLY` block FD), `read`, `write` (strictly to IPC pipe/socket; writing to the `O_RDONLY` block FD returns `EBADF` at VFS regardless), `brk`, `mmap`/`mprotect` (**only when `(prot & (PROT_WRITE|PROT_EXEC)) != (PROT_WRITE|PROT_EXEC)`** — strict W^X enforcement!), `munmap`, `madvise` (`MADV_DONTNEED`/`MADV_DONTDUMP`), `fstat`, `clock_gettime`, `getrandom`, `futex`, `rt_sigreturn`, `exit`, `exit_group`.
   - **Explicitly Killed (`SECCOMP_RET_KILL_PROCESS`):** `open`, `openat`, `openat2`, `ioctl`, `pwrite64`, `pwritev`, `mount`, `umount2`, `socket`, `connect`, `execve`, `execveat`, `clone`, `fork`, `ptrace`, `bpf`, `io_uring_setup`, `memfd_create`, `perf_event_open`, `add_key`, `keyctl`.
6. **Crash Isolation & Fail-Closed Handling:** If a malformed disk triggers an assertion, `RLIMIT_AS`, or `SECCOMP_RET_KILL_PROCESS` in `hearthboot-fsparse`, the supervisor detects abnormal termination immediately, records a mandatory `INCOMPLETE_GAP: parser_fault` (preventing silent bypass), and does not hang or panic the Guardian.

### 3.4 Userspace Block, Crypto & Filesystem Parsers

All parsers are implemented in memory-safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used)]`, matching `hearth-trust`) or hardened bounds-checked C11, using explicit overflow-checked arithmetic and zero recursive unbounded calls.

#### 1. MBR, GPT & Inter-Partition Gap Parser
- **MBR (LBA 0):** Validates signature `0x55AA`, hashes bootstrap code (`0..446`), checks for unexpected active-boot flags or non-protective MBR entries on GPT disks, detects overlapping partition extents.
- **GPT (Primary LBA 1 & Backup Last LBA):** Validates `EFI PART` signature, header size, CRC32 of header and partition entry array, checks **Primary vs. Backup GPT divergence**, and validates non-overlapping partition LBA ranges.
- **Unallocated Gap Inspection (Critical Anti-Bootkit Check):** Scans the **post-GPT gap (LBA 34 through `first_partition_start - 1`, typically LBA 34–2047)** and small inter-partition gaps (bounded cap e.g., first 8 MiB per gap) for non-zero regions! Any non-zero data in LBA 34–2047 is hashed, analyzed for ELF/PE/x86 bootcode signatures and entropy, and flagged (`BOOT_GAP_NONZERO`) unless explicitly whitelisted (e.g., documented BIOS Boot Partition `21686148-6449-6E6F-744E-656564454649` with matching baseline hash).

#### 2. LUKS2 & LVM2 Pure-Userspace Readers
- **LUKS2 (Zero-Kernel-Exposure Default):**
  - Parses both primary and secondary LUKS2 binary headers (`LUKS\xba\xbe`, version 2), verifies SHA-256 header checksums, and parses the bounded JSON metadata area (hard limit: 4 MiB, max JSON depth: 16, strict key/type allowlist—zero external LUKS token plugins!).
  - **LUKS Metadata Forensics:** Records active keyslot IDs, KDF parameters, digests, and token metadata into the scan report and compares against the enrolled baseline to detect **unauthorized backdoor keyslots** added by an attacker!
  - **Passphrase Unlock & Userspace AES-XTS Decryption:** After the user verifies the Phase-0 authenticity banner (§2.4), the passphrase is read directly on the console TTY (`termios` echo off), passed over an isolated pipe to `hearthboot-blkdecrypt` (sandboxed with `RLIMIT_CORE=0`, `MADV_DONTDUMP`, `mlock`), which runs Argon2id/PBKDF2 (bounded memory/iterations), validates the LUKS2 volume-key digest, zeroes the passphrase immediately, and exposes a pure-userspace decrypted sector stream via AES-NI hardware-accelerated `AES-XTS-PLAIN64` (`aes-256-xts-plain64` / `aes-512-xts-plain64`) directly to `hearthboot-fsparse`.
  - **Major Advantage Over `recovery.py`:** Because no kernel `dm-crypt` mapping is created in the default pure-userspace mode, there is **zero** global device-mapper state that could leak or remain unlocked after an abnormal exit—completely solving the cleanup failure risk documented in `HearthAV/RECOVERY.md`!
  - *(Optional Read-Only `dm-crypt` Fallback: Only if the user explicitly opts in for non-AES exotic ciphers, `hearthboot-broker` creates a `DM_READONLY_FLAG` `dm-crypt` mapping over the `DM_READONLY_FLAG` `dm-linear` base, matching `recovery.py`'s safety guarantees.)*
- **LVM2 (Pure-Userspace Linear Extent Resolver):**
  - Reads the LVM2 PV label (`LABELONE` in sectors 0–3) and raw text Metadata Area (`MDA`, bounded ≤ 1 MiB) directly in userspace—no `lvm2` binaries, no `lvmetad`, no kernel device activation.
  - Parses linear segment tables (`start_extent`, `extent_count`, `stripes = ["pv0", start_pe]`), validates strict bounds within the PV, and maps logical offsets directly to underlying ciphertext/plaintext LBAs. Unsupported complex layouts (thin pools, striped, RAID) fail closed with `INCOMPLETE_GAP: unsupported_lvm_layout`.

#### 3. FAT32 Userspace Parser (EFI System Partition)
- Parses BIOS Parameter Block (BPB) and FSInfo, validates cluster geometry (`bytes_per_sector ∈ {512, 4096}`, `sectors_per_cluster` power of 2).
- **FAT1 vs. FAT2 Divergence Check:** Compares primary and backup FAT tables; any divergence is flagged as `FAT_TABLE_DIVERGENCE`.
- **Cycle-Proof Cluster Walking:** Maintains an allocated-cluster **visited bitset** (e.g., 1 bit per cluster; 1 MiB covers 8 million clusters / 32 GiB of 4 KiB clusters) so adversarial circular FAT chains terminate immediately with `MALFORMED_FAT_CYCLE` instead of looping infinitely.
- **Forensic Extras:** Inspects deleted (`0xE5`) directory entries in `\EFI\`, validates Long File Name (LFN) checksums, checks cluster tail slack on `.efi` binaries, and enumerates all PE/COFF UEFI executables, bootloader configs (`grub.cfg`, `loader.conf`, `entries/*.conf`), and unexpected files outside standard vendor paths.

#### 4. Ext4 Userspace Parser (Root & `/boot`)
- **Superblock & Group Descriptors:** Reads primary superblock at byte offset `1024` (and cross-checks backup superblock consistency), verifies `EXT4_SUPER_MAGIC (0xEF53)`, feature flags (`64BIT`, `EXTENTS`, `FLEX_BG`, `METADATA_CSUM`), and block-group descriptor checksums.
- **Extent Tree & Indirect Block Traversal:** Enforces strict depth limit (`eh_depth <= 5`), `eh_entries <= eh_max`, strictly increasing `ee_block` logical offsets (preventing overlapping/cyclic extent bombs), and physical block range validation (`< s_blocks_count`). Supports legacy direct/indirect/double/triple-indirect blocks with identical cycle/bounds checks.
- **Directory Traversal (Linear & HTree) + Slack Forensics:**
  - Walks directory blocks checking `rec_len >= 8`, 4-byte alignment, non-zero progress, and no crossing of block boundaries.
  - **Directory Entry Slack Inspection:** Inspects unreferenced bytes between `8 + align4(name_len)` and `rec_len` (and deleted entries with `inode == 0`) in critical directories (`/boot`, `/etc`, `/usr/bin`, `/lib/modules`) to detect stealth payloads hidden in directory slack.
- **Orphan Inode & Unlinked Executable Detection:**
  - Walks the superblock orphan list (`s_last_orphan`) AND scans allocated-bitmap inodes with `i_links_count == 0` and `i_blocks > 0` (bounded scan on critical block groups / full inode table when within budget). Any unlinked inode containing an ELF header (`\x7fELF`) or script shebang is flagged as `CV_ORPHAN_INODE_EXECUTABLE`.
- **Read-Only JBD2 Journal Inspection (No Replay):**
  - Parses journal inode (`inode 8`) read-only to detect whether the filesystem was **uncleanly unmounted** (dirty journal transactions present). If dirty, HearthBoot explicitly records `DIRTY_JOURNAL_WARNING` (rather than silently returning an inconsistent view) and can extract committed-but-uncheckpointed metadata blocks read-only into an overlay buffer in RAM without touching a single byte on disk!
- **Extended Attributes (`xattr`) & File Tail Slack:**
  - Parses both inline xattrs (in large 256-byte inodes) and external xattr blocks (`i_file_acl_lo`), hashing `security.capability`, `security.selinux`, `trusted.*`, and `user.*` namespaces, and inspects non-zero **file tail slack** (bytes between `i_size` and `round_up(i_size, block_size)`) on sensitive system binaries.

### 3.5 Deterministic Resource Budgets & Fail-Closed Fuzzing Invariants

| Budget Parameter | Hard Limit | Behavior on Exceeding |
| :--- | :--- | :--- |
| Worker Virtual Memory (`RLIMIT_AS`) | 384 MiB | Fail-closed worker abort → `INCOMPLETE_GAP: memory_budget` |
| Partition Parse Wall-Clock | 300 s (15 min global) | Clean abort → `INCOMPLETE_GAP: timeout` |
| Directory Recursion Depth | 128 levels | Stop descending branch → `INCOMPLETE_GAP: max_depth` |
| Total Entries Per Volume | 20,000,000 | Stop traversal → `INCOMPLETE_GAP: entry_cap` |
| Path Length | 4,095 bytes | Record escaped hash + `INCOMPLETE_GAP: path_len` |
| Extent Tree Depth / Nodes Visited | Depth ≤ 5; Nodes ≤ 65,536/file | Reject inode → `MALFORMED_EXTENT_LOOP` + `INCOMPLETE_GAP` |
| FAT32 Cluster Chain Length | ≤ `ceil(file_size / cluster_size)` & visited bitset | Reject file → `MALFORMED_FAT_CYCLE` + `INCOMPLETE_GAP` |
| LUKS2 JSON Header Size / Depth | ≤ 4 MiB; Depth ≤ 16 | Refuse unlock → `MALFORMED_LUKS2_HEADER` |
| Untrusted Filename Escaping | Strict JSON/ASCII escaping (strip/escape C0/C1/ANSI CSI) | Prevents terminal escape-sequence injection on pre-OS console and reports. |

---

## 4. Live-vs-Offline Differential ("Cross-View Truth") Protocol

### 4.1 The Rootkit Catch-22 (Dilemma Trap)

Signature-based AV struggles against bespoke kernel rootkits, and live integrity monitors can be deceived by Ring-0 hooks (`getdents64`, `vfs_read`, `proc_readdir`, `ftrace`). HearthBoot's **Cross-View Truth Protocol** systematically compares what the live OS *claimed* existed on disk against what the offline zero-mount raw-disk parser *actually* finds when the rootkit is inert.

This places any persistent rootkit in a **mathematical three-way Catch-22**:
1. **If the rootkit hides its files, content modifications, capabilities, or modules from the live OS:** The signed live-OS inventory snapshot omits them (or records spoofed hashes), while HearthBoot's offline raw-disk parser sees them verbatim → **Deterministic `CRITICAL_COMPROMISE` (`CV_CLOAKED_*`) with near-zero false positives.**
2. **If the rootkit tells the truth in the live snapshot (does not hide):** Its artifacts are directly visible to both live `hearthav-guard` / `hearthd` AND offline HearthProbe (Tier 0 OS package provenance verification flags modified system binaries or unowned ghost binaries immediately).
3. **If the rootkit deletes, corrupts, or suppresses live snapshots to avoid comparison:** The missing/broken hash chain against the prior offline checkpoint is deterministically flagged as **`CV_SNAPSHOT_CHAIN_BROKEN`**.

---

### 4.2 Signed Live-OS Inventory Snapshot Protocol

#### Capture Cadence & Pre-Boot Quiesce Hook
1. **Periodic Snapshots:** `hearthav-guard.service` (extending `HearthAV/guard.py` and `HearthAV/ledger.py`) captures a canonical inventory snapshot every 30 minutes and appends its digest to the existing `ledger.py` hash chain.
2. **Pre-Boot Quiesce Snapshot (Zero-Churn Anchor):** Immediately prior to a scheduled or on-demand HearthBoot cold reboot, a `systemd` shutdown hook (`hearthboot-quiesce.service`, ordered `Before=umount.target`, after user sessions and package managers stop) takes a final **quiesced snapshot** right as the root filesystem syncs (`syncfs()`) and prepares for read-only remount. This eliminates virtually 100% of benign filesystem churn between snapshot and offline boot.

#### Snapshot Schema (Canonical Deterministic CBOR / Sorted JSON)

```json
{
  "schema": "hearthboot-live-snap-v1",
  "machine_id_hash": "<sha256>",
  "boot_id": "<uuid from /proc/sys/kernel/random/boot_id>",
  "snap_seq": 1048,
  "prev_snap_sha256": "<64-hex>",
  "ledger_seq": 19402,
  "ledger_head": "<64-hex from ledger.py activity_meta>",
  "utc_epoch_ns": 1797574400123456789,
  "quiesced": true,
  "kernel_release": "6.12.10-generic",
  "live_claims": {
    "uid0_accounts": ["root"],
    "loaded_modules_proc": ["...sorted..."],
    "loaded_modules_sysfs": ["...sorted..."],
    "pinned_bpf_paths": ["/sys/fs/bpf/..."],
    "efi_boot_order": ["0001", "0002"],
    "efi_secure_boot": 1,
    "efi_pk_sha256": "<64-hex>",
    "efi_db_sha256": "<64-hex>",
    "luks_active_keyslots": {"nvme0n1p3": [0]}
  },
  "tier_a_inventory": [
    {
      "vol": "root",
      "path": "/usr/sbin/sshd",
      "ino": 524918,
      "type": "reg",
      "size": 918432,
      "mode": "0100755",
      "uid": 0,
      "gid": 0,
      "mtime_ns": 1795001122000000000,
      "ctime_ns": 1795001122000000000,
      "sha256": "<64-hex>",
      "xattr_sha256": "<64-hex or null>"
    }
  ],
  "signature": {
    "alg": "TPM2-ECDSA-P256-SHA256",
    "key_handle": "0x81000042",
    "sig_hex": "<128-hex>"
  }
}
```

#### Scope & Bounds of `tier_a_inventory`
- **Included Tier A (High-Value System & Persistence Paths):**
  - `/boot/**`, `/efi/**` (or `/boot/efi/**`, excluding `loader/random-seed`),
  - `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/**`,
  - `/etc/sudoers`, `/etc/sudoers.d/**`, `/etc/pam.d/**`, `/etc/passwd`, `/etc/shadow` (metadata + SHA-256 only, never raw contents), `/etc/ssh/sshd_config*`,
  - `/etc/systemd/system/**`, `/usr/lib/systemd/system/**`, `/etc/init.d/**`, `/etc/cron*/**`, `/var/spool/cron/**`,
  - `/etc/modules-load.d/**`, `/etc/modprobe.d/**`, `/etc/udev/rules.d/**`, `/lib/modules/<active_kver>/**`,
  - `/usr/bin/*`, `/usr/sbin/*`, `/bin/*`, `/sbin/*`, `/usr/lib/x86_64-linux-gnu/security/**` (PAM modules).
- **Excluded Tier B (Volatile Paths):** `/var/log/**`, `/var/cache/**`, `/tmp/**`, `/run/**`, `/home/*/.cache/**`, `/var/lib/systemd/random-seed`, `*/loader/random-seed`.
- **Snapshot Storage:** Written to `/var/lib/hearthav/snapshots/latest.cbor` (chained history of last 8 snapshots, each ≤ 8 MiB compressed) so HearthBoot's offline ext4 parser reads it directly from raw disk without mounting `/var`.
- **Honest Trust Note on the Live Snapshot Signature:** Because the Live-OS Snapshot Key (`0x81000042`) is usable by the live OS, a Ring-0 rootkit *could* sign a fabricated snapshot. **That does not break Cross-View Truth—it is the exact mechanism Cross-View Truth exploits:** signing binds the live OS's claims so unprivileged tampering or silent deletion is caught, while any lie inside the signed snapshot is exposed deterministically against the raw offline disk!

---

### 4.3 Three-Way Truth Triangulation & Benign Churn Suppression

HearthBoot evaluates every Tier A path against **three independent views** plus **Tier 0 OS Package Provenance**:

1. **$V_{\text{live}}$:** Signed Live-OS Inventory Snapshot (taken at $T_{\text{snap}}$).
2. **$V_{\text{off}}$:** Current Offline Raw-Disk Parse (zero-mount ext4/FAT32).
3. **$V_{\text{prev}}$:** Previous TPM-Signed Offline HearthBoot Baseline (from Epoch $E - 1$, stored in the isolated Evidence Ring).
4. **$V_{\text{pkg}}$:** Offline Distro Package Provenance (`/var/lib/dpkg/info/*.md5sums`, RPM DB, etc. parsed offline by HearthProbe Tier 0).

#### Suppressing Benign Churn Without Opening Evasion Holes

Ordinary Linux desktops occasionally experience unclean power loss or legitimate updates between a periodic snapshot and reboot. HearthBoot distinguishes benign churn from malicious cloaking using strict causal invariants:

- **Causal Cloaking Invariant (`ctime <= T_snap`):**
  Suppose a file $f$ in Tier A is **present in $V_{\text{off}}$** and **absent in $V_{\text{live}}$** (or its content hash differs: $H_{\text{off}}(f) \ne H_{\text{live}}(f)$):
  - **If `quiesced == true`:** No legitimate writes occur to Tier A paths after the pre-boot quiesce snapshot. Any mismatch in Tier A is immediately escalated to **`CRITICAL_COMPROMISE`** (`CV_CLOAKED_FILE` / `CV_CLOAKED_CONTENT`).
  - **If `quiesced == false` (e.g., hard power-off / crash before reboot):**
    - If `offline.ctime_ns <= T_snap` (the file *already existed in its current state before* the live snapshot ran, yet the live OS omitted it or returned different bytes): **Deterministic `CRITICAL_COMPROMISE`**!
    - If `offline.ctime_ns > T_snap` (could be a legitimate post-snapshot write OR a rootkit attempting forward-timestomping):
      - Cross-check against $V_{\text{pkg}}$ (offline package database) and `/var/log/dpkg.log` / `/var/log/dnf.log` timestamps.
      - If verified by a legitimate signed package update ($f \in V_{\text{pkg}}$ with matching digest): classify as `BENIGN_UPDATE_DRIFT` (informational).
      - If **unowned by any package** (`Ghost Binary` / unauthorized persistence unit) OR ext4 `crtime` / inode allocation number precedes $T_{\text{snap}}$ while `ctime` was artificially forward-stamped: escalate to **`HIGH_RISK` / `CRITICAL_COMPROMISE` (`CV_SUSPECT_POST_SNAP_OR_TIMESTOMP`)**!
- **Dirty Journal Handling:** If the JBD2 journal shows uncommitted transactions (power loss mid-write), HearthBoot flags `DIRTY_JOURNAL_WARNING`, applies read-only journal-overlay reconstruction in RAM where possible, and downgrades *only* ambiguous dirty-block discrepancies to `INCOMPLETE_GAP` while still flagging hard Tier A cloaking anomalies where `ctime << T_snap`.

---

### 4.4 Deterministic Cross-View Anomaly Taxonomy & Verdict Rules

| Anomaly Code | Trigger Condition | Default Severity | Explanation |
| :--- | :--- | :---: | :--- |
| **`CV_CLOAKED_FILE`** | Tier A file present in $V_{\text{off}}$, absent in $V_{\text{live}}$, AND (`quiesced == true` OR `ctime_off <= T_snap` OR `inode` predates $T_{\text{snap}}$). | `CRITICAL_COMPROMISE` | Live OS actively hid an existing file (classic `getdents64`/VFS rootkit). |
| **`CV_CLOAKED_CONTENT`** | Tier A file present in both $V_{\text{off}}$ and $V_{\text{live}}$, yet `sha256_off != sha256_live` while (`quiesced == true` OR `ctime_off <= T_snap` OR same `(ino, size, mtime)` claimed). | `CRITICAL_COMPROMISE` | Live OS returned forged file contents on `read()` (e.g., cloaked `/etc/ld.so.preload`, `/etc/passwd`, or trojanized binary). |
| **`CV_CLOAKED_XATTR`** | Offline inode holds `security.capability` or `trusted.*`/`user.*` xattr hash differing from $V_{\text{live}}$ under causal invariant. | `CRITICAL_COMPROMISE` | Hidden privileged Linux capabilities or stealth xattr payload. |
| **`CV_ORPHAN_INODE_EXEC`** | Ext4 orphan/unlinked inode (`i_links_count == 0`, `i_blocks > 0`) contains ELF binary or executable script. | `HIGH_RISK` | Unlinked on-disk executable (fileless-style persistence or running deleted rootkit payload). |
| **`CV_SLACK_OR_GAP_PAYLOAD`** | Non-zero executable/high-entropy/structured payload in LBA 34–2047 post-GPT gap, ext4 dir-entry slack, or Tier A binary tail slack. | `CRITICAL_COMPROMISE` | Stealth bootkit stage or anti-forensic slack hiding. |
| **`CV_PHANTOM_LIVE_ENTRY`** | Tier A file present in $V_{\text{live}}$ but absent in $V_{\text{off}}$ without legitimate deletion record (`quiesced == true`). | `HIGH_RISK` | Memory-only overlay/tmpfs mount masking disk, or dropper that self-wiped at shutdown. |
| **`CV_FIRMWARE_BOOT_DRIFT`** | Live snapshot's claimed `SecureBoot`, `BootOrder`, `PK`/`db`, or ESP hashes disagree with Guardian's direct UEFI/raw-FAT32 observations, OR unexpected LUKS2 keyslot added vs. $V_{\text{prev}}$. | `CRITICAL_COMPROMISE` | Live OS lied about firmware/boot security state or unauthorized LUKS backdoor keyslot was added. |
| **`CV_SNAPSHOT_CHAIN_BROKEN`** | Live snapshot missing, signature invalid, `snap_seq` regressed vs. $V_{\text{prev}}$, or `prev_snap_sha256` chain broken. | `HIGH_RISK` | Live snapshot history was suppressed, rolled back, or tampered with. |
| **`CV_UNVERIFIED_OFFLINE_CHANGE`** | File changed between $V_{\text{prev}}$ and $V_{\text{off}}$ AND present in $V_{\text{live}}$, NOT matching $V_{\text{pkg}}$ (unowned system binary / modified distro file). | `HIGH_RISK` (escalated by HearthProbe) | Catches the non-hiding branch of the Catch-22! |

---

## 5. Integration with Existing HearthAV 4.x Stack & Verification Roadmap

### Concrete Integration Touchpoints

| Existing HearthAV Component | How HearthBoot Integrates & Preserves Invariants |
| :--- | :--- |
| [`HearthAV/offline-reader.c`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c) | Preserves descriptor-pinning, privilege drop (`65534:65534`, zero caps verified via `capget`), `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, and strict size/entry caps; supersedes kernel VFS mounting with zero-mount `pread64` block descriptors. |
| [`HearthAV/recovery.py`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py) & [`RECOVERY.md`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/RECOVERY.md) | Preserves read-only `dm-linear` wrapping, zero-write guarantees, and strict exit/gap semantics (`INCOMPLETE_GAP`). External `recovery.py` media remains the official **Tier-Escalate fallback** when hardware/firmware compromise is suspected (§2.5). |
| [`HearthAV/sandbox/sandbox.c`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/sandbox/sandbox.c) | Directly reuses the Landlock ABI ≥ 3 (with ABI 4/6/10 network & IPC scoping) + Seccomp-BPF confinement model for `hearthboot-fsparse` and `hearthprobe-worker`, tightened further to an empty Landlock ruleset (zero path access). |
| [`HearthAV/guard.py`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/guard.py) & [`ledger.py`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/ledger.py) | Extended to emit periodic + `systemd-shutdown` quiesced `hearthboot-live-snap-v1` snapshots bound to `ledger.py`'s `activity_meta` hash chain and signed with TPM2 LSK (`0x81000042`). |
| [`HearthAV/core/crates/hearth-trust`](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-trust/src/lib.rs) | Boot-bound Ed25519 transition approvals govern authorized Guardian A/B UKI updates and deliberate `PCR 0` firmware-update re-enrollment. |

### Falsifiable Verification Harness (QEMU + OVMF + `swtpm`)

To validate every security invariant reproducibly without requiring physical lab hardware on every commit, HearthBoot is tested end-to-end in an automated QEMU/KVM harness extending `HearthAV/UEFI-VM-TESTS.md`:
1. **OVMF Secure Boot (`OVMF_CODE.secboot.fd`)** configured in both Profile A (Custom PK/KEK/db) and Profile B (Shim+MOK).
2. **`swtpm` (Software TPM 2.0)** providing full SHA-256 PCR banks, NV monotonic counters (`0x01500010`, `0x01500011`), `TPM2_PolicyAuthorize`, `TPM2_PolicyNV`, and salted parameter encryption verification.
3. **Adversarial Automated Tests:**
   - *T1 (Fire-and-Forget & Watchdog Fallback):* Trigger `BootNext` → verify cold boot into Guardian → inject simulated parser deadlock → confirm hardware `iTCO_wdt` resets VM cleanly back into normal OS within 90 s with zero boot loop.
   - *T2 (Anti-Spoofing & Anti-Rollback):* Attempt `TPM2_Unseal(ProofSeed)` from live OS (MUST fail); attempt booting older `UKI_SVN=1` after `NV_MIN_VER=2` (MUST fail `TPM2_PolicyNV`); attempt calling `TPM2_Unseal` or `TPM2_Quote` *after* Phase-0 PCR 11 latch (MUST fail).
   - *T3 (Zero-Mount Resilience):* Feed malformed ext4 extent loops, FAT32 cluster cycles, and truncated LUKS2 JSON headers into `hearthboot-fsparse` → verify zero kernel crashes, bounded RAM ≤ 384 MiB, deterministic `INCOMPLETE_GAP` reporting, and zero writes (`sha256sum` of target disk image identical before and after scan).
   - *T4 (Cross-View Catch-22):* Inject synthetic hidden file, spoofed file content, hidden `security.capability` xattr, orphan ELF inode, and LBA 34–2047 gap payload into target disk image while omitting them from signed live snapshot → verify 100% deterministic `CV_*` detection and 0% FPR on clean quiesced Pop!_OS/Ubuntu disk images.
