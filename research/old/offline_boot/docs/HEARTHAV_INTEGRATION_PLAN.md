# HearthAV 4.2 / 5.0 Upstream Integration & Remediation Plan (Research Branch 2)

**Document ID:** `HAB2-INTEGRATION-PLAN-01`  
**Role:** Principal HearthAV Integration & Upstream Remediation Architect (Research Branch 2)  
**Target Upstream Releases:** HearthAV `4.1.x` (Immediate Hardening Patch) → `4.2` (Shared Engine & Live Snapshot) → `4.3 / 5.0 Beta` (HearthBoot Pre-OS Guardian UKI) → `5.0 GA` (Full Zero-Python UKI & Profile A Custom Secure Boot)  
**Companion Patch:** [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch) (verified clean via `git apply --check`)  
**Source Architecture & Audit Baselines:**
- [01_existing_stack_audit.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/01_existing_stack_audit.md) — Preserved Invariants (`INV-01`–`INV-06`), Coverage Gaps (`GAP-01`–`GAP-08`), and 38 Code-Level Audit Defects
- [ARCHITECTURE.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/ARCHITECTURE.md) — Unified Master Blueprint for HearthBoot (Pillars A, B, E) & HearthProbe (Pillars C, D, F)
- [03_hearthboot_architecture.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/03_hearthboot_architecture.md) — Pre-OS UKI, TPM 2.0 Attestation, Zero-Mount Forensics & Cross-View Protocol
- [04_hearthprobe_deep_engine.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/04_hearthprobe_deep_engine.md) — Five-Tier Deep Offline File Investigation Engine Beyond ClamAV
- [STATE.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/STATE.json) & [LAB_NOTEBOOK.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/LAB_NOTEBOOK.md) — Cycles 2–6 Quantitative Verification Evidence

---

## 1. Executive Summary & Architectural Alignment

HearthAV's existing offline verification and recovery stack ([offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py), [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c), [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py), [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py), [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/inspection.py), [engine.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/engine.c)) establishes six non-negotiable security invariants (`INV-01`–`INV-06`): descriptor pinning (`O_PATH`/`O_NOFOLLOW`/`openat2`), irreversible privilege dropping (`65534:65534` with `SYS_capget` self-audit), dual-stage seccomp + Landlock sandboxing, read-only block interposition, non-mutating inspection, and fail-closed tri-state accounting (`0`/`1`/`2`).

Research Branch 2 preserves every one of these invariants while eliminating all eight architectural blind spots (`GAP-01`–`GAP-08`) via two modular, zero-cloud subsystems that integrate cleanly alongside **Research Branch 1** (live detection, live daemon `hearthd`, and live file scanning):

1. **HearthBoot (Pre-OS Signed UKI + TPM 2.0 Attestation + Zero-Mount Raw Disk Forensics + Pillar C Kernel/Initramfs/eBPF + Cross-View Truth):** Gives HearthAV an authenticated, zero-mount pre-OS vantage point immune to Ring-0 rootkits, live-OS UI spoofing, Ring-0 `ext4`/`vfat` driver exploits, and `noload` dirty-journal hiding.
2. **HearthProbe (5-Tier Deep File Investigation Engine Beyond ClamAV):** Native C11 core ([hearthprobe_core.c](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/blue/hearthprobe_core.c) → `libhearthprobe.so`) plus bounded AST/script/bytecode workers ([hearthprobe.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/blue/hearthprobe.py)) shared by **both** Branch 1 (live scanning) and Branch 2 (offline pre-OS & external recovery media).

### Verified Prototype Readiness (Cycles 2–6 Quantitative Gates)

| Subsystem / Research Prototype | Verified Metrics (Cycles 2–6) | Upstream Integration Target |
| :--- | :--- | :--- |
| Zero-Mount Raw Disk & Boot-Chain (`rawscan_fast.c` + `hearthboot_rawfs.py`) | `100.0%` TPR (`H2`–`H4`), `0.0%` FPR, `248.2 MB/s`, `27.21 MiB` Peak RSS, `75/75` RO immutable, `4/4` bypasses defeated | Phase 2 (HearthBoot Guardian `hearthboot-fsparse`) |
| HearthProbe 5-Tier Engine (`hearthprobe_core.c` / `libhearthprobe.so` + `hearthprobe.py`) | `100.0%` TPR (`H7`–`H8`), **+100.0 pp lift** over existing `HearthAV/scanner.py`, **`0.00%` FPR on 500 real `/usr/bin` binaries** with Tier 0 (`0.20%` unpackaged), `58.10 MB/s`, `90.03 MiB` RSS, `5/5` bypasses defeated | Phase 1 (Shared Branch 1 + Branch 2 engine) |
| Pillar C Initramfs, `.ko*` & `EM_BPF` (`hearthboot_kernel_forensics.py`) | `100.0%` TPR (`H5`–`H6`), **`0.00%` FPR on 100 real `/lib/modules/` `.ko*`**, `415.54 MB/s` initramfs stream, `30.36–33.95 MiB` RSS, `4/4` bypasses defeated | Phase 1 (External recovery) & Phase 2 (Pre-OS UKI) |
| TPM 2.0 Attestation, 3-Way Cross-View & Persistence (`hearthboot_tpm_protocol.py`, `hearthboot_crossview.py`, `hearthboot_persistence.py`) | `100.0%` TPR (`H1`, `H9`, `H10`), `0.0%` FPR (incl. quiesced & mid-`apt` churn), `15.93 MiB` RSS, `4/4` bypasses defeated | Phase 1 (Live snapshot producer) & Phase 2 (Pre-OS UKI) |
| Integrated 5-Stage Guardian Pipeline (`hearthboot_guardian.py`) | `18/18` (`100.0%`) APT stages, `30/30` (`100.0%`) attacks, `0.0%` clean-OS FPR, **`150.07 MB/s`** whole-disk, **`30.72 MiB`** Max Peak RSS, `3/3` seam bypasses defeated (`0` unique seam gaps) | Phase 2–3 (HearthAV `4.3` / `5.0`) |

---

## 2. Phased Rollout Plan (HearthAV 4.1.x → 4.2 → 4.3 / 5.0)

```mermaid
flowchart LR
    P0["Phase 0: HearthAV 4.1.x<br/>Immediate Hardening Patch<br/>(H-01/02, O-02/03/09, V-08, I-03/04)"]
    P1["Phase 1: HearthAV 4.2<br/>Shared libhearthprobe.so + Pillar C<br/>+ Live Snapshot Producer V_live<br/>+ Desktop UI Report Verifier"]
    P2["Phase 2: HearthAV 4.3 / 5.0 Beta<br/>HearthBoot Pre-OS Signed UKI<br/>(Profile B Shim+MOK, TPM2 Latch,<br/>Zero-Mount Raw FS, Cross-View Truth)"]
    P3["Phase 3: HearthAV 5.0 GA<br/>Static Rust/C11 Zero-Python UKI<br/>+ Profile A Custom PK/KEK/db<br/>+ XFS/Btrfs + AArch64 + Fuzz Gate"]

    P0 --> P1 --> P2 --> P3
```

### Phase 0 — HearthAV `4.1.x` (Immediate Upstream Hardening Patch — Zero Breaking UX Changes)

**Goal:** Close immediately exploitable service-bypass, TOCTOU, alert-flooding, and JSON-corruption bugs in the existing `HearthAV/` tree before introducing new subsystems.

- **Ship [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch):**
  1. [hearth-recovery.service](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/system/hearth-recovery.service) + [core/bins/hearth-recovery/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/bins/hearth-recovery/src/main.rs): Remove `ConditionPathExists=/etc/hearthd/firewall` (`H-01`), ensure managed enrollment links trigger fail-closed recovery even if `/etc/hearthd` or `/etc/hearthd/firewall` is deleted offline, preserve clean no-op `Ok(())` on unmanaged hosts, and eliminate the `/etc/hearthd/firewall` TOCTOU (`H-02`) via single `O_NOFOLLOW | O_NONBLOCK` open + `file.metadata()` + bounded `take(4097)` read.
  2. [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py): Case-insensitive FAT32 `esp/loader/random-seed` exclusion (`O-02`), full `/etc/sudoers.d/*` single-component drop-in coverage in `PROTECTED` (`O-03`/`O-07`), and lossless collision-checked RFC 8259 non-UTF-8 safe encoding (`O-09`).
  3. [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py): Severity-prioritized, non-floodable `first_matches` / `first_reviews` / `first_gaps` queues plus oversize double-counting fix (`V-08`).
- **Companion Phase 0 Follow-Up PR (same `4.1.x` train):**
  - Update [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c) to enumerate safe single-component `/etc/sudoers.d/*` files (matching `offline.py`'s broadened `PROTECTED`) plus `R-01`–`R-06` (`EINTR` EOF probe, per-file error isolation, post-drop seccomp+Landlock, `initrd`/`initramfs` coverage), and update [test_offline_reader.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/test_offline_reader.py#L53) (replacing the obsolete `"etc/sudoers.d/other"` rejection case with traversal/backup rejections like `"etc/sudoers.d/.."`, `"etc/sudoers.d/a/b"`, `"etc/sudoers.d/bak~"`).
  - Fix `I-03` (relative `root/...` `STARTUP` path normalization in [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py)) and `I-04` (scope `_archive_stores()` to prevent `.jar`/`.whl` `ARCHIVE_PARTIAL` gap storms in [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/inspection.py)).

### Phase 1 — HearthAV `4.2` (Shared `libhearthprobe.so`, Pillar C Offline Media & Live Snapshot Producer)

**Goal:** Deliver immediate detection breakthroughs (+100 pp over stock ClamAV/regex heuristics) to **both** Branch 1 (live) and Branch 2 (external recovery media) while laying the live-OS snapshot foundation required for Pre-OS Cross-View Truth.

1. **Shared C11 `libhearthprobe.so` Integration (Branch 1 + Branch 2):**
   - Package `hearthprobe_core.c` into `HearthAV/core/crates/` / `HearthAV/build.sh` as `/usr/lib/hearthav/libhearthprobe.so` (GPLv2, zero external dependencies beyond `libc`/`libm`).
   - **Branch 1 (Live Scanning):** Link `libhearthprobe.so` inside the sandboxed live worker (`hearth-scan-worker` and `scanner.py` worker process) under the existing Stage-2 W^X seccomp + Landlock envelope (`engine.c`), adding Tier 0 package provenance fast-path, Tier 1 entropy/polyglot/ELF checks, Tier 2 x86-64 direct syscall extraction, and Tier 3 XOR/rolling de-obfuscation alongside ClamAV.
   - **Branch 2 (External Recovery Media — Transport 2):** Embed `libhearthprobe.so`, `hearthprobe.py`, and Pillar C (`hearthboot_kernel_forensics.py`) into `HearthAV-offline-tools-x86_64.iso` and wire them into `recovery.py --worker` so external recovery immediately inspects multi-segment initramfs, compressed `.ko*` LKMs, `EM_BPF` objects, and UEFI PE32+ binaries while preserving `openat2` FD pinning.
2. **Live Snapshot Producer (`hearthboot-live-snap-v1`) in Branch 1:**
   - Extend [guard.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/guard.py) and [ledger.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/ledger.py) to emit canonical `hearthboot-live-snap-v1` snapshots every 30 minutes to `/var/lib/hearthav/snapshots/latest.cbor` (8-entry chained ring, `<= 8 MiB` compressed each), anchored to `ledger.py`'s `activity_meta` hash chain and signed by the TPM 2.0 Live-OS Snapshot Key (`0x81000042`, or software Ed25519 key on non-TPM hosts with explicit `tpm_backed: false` flag).
   - Ship `hearthboot-quiesce.service` (`Before=umount.target`, post-`syncfs()`) to emit a zero-churn `quiesced: true` snapshot on clean shutdown/reboot.
3. **Desktop UI Offline Report Verifier ([desktop.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/desktop.py) & [core.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core.py)):**
   - Add an "Offline Forensics" card in `desktop.py` capable of importing and verifying signed `hearthboot-report-v1` payloads (and upgraded `hearthav-recovery-v1` reports), displaying coverage gaps, Pillar C findings, and Cross-View alerts with strict terminal/GTK control-char & Unicode Bidi (`U+202E`) sanitization.

### Phase 2 — HearthAV `4.3 / 5.0 Beta` (HearthBoot Pre-OS Signed UKI & Full Cross-View Truth)

**Goal:** Eliminate manual recovery ISO friction (`GAP-01`), eliminate Ring-0 target filesystem parsing (`GAP-02`), and activate automated fire-and-forget pre-OS rootkit detection (`GAP-03`, `GAP-08`).

1. **Guardian UKI Build & A/B Atomic Deployment:**
   - Build monolithic Authenticode-signed UAPI UKIs (`\EFI\HearthBoot\hearthboot-{a|b}.efi`) using the hardened kernel config in §4.
   - Default to **Profile B (Shim + MOK + PCR 14)** for ordinary Ubuntu/Pop!_OS/Debian/Fedora/Arch desktops so users never risk Option ROM GPU soft-bricks.
   - Gate A/B UKI slot upgrades and authorized BIOS/PCR-0 re-enrollments through [hearth-trust](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-trust/src/lib.rs) boot-bound Ed25519 approvals, flipping `BootXXXX` only after a trial `BootNext` boot passes `TPM2_PolicyAuthorize` + `TPM2_PolicyNV` and increments `NV_MIN_VER` (`0x01500010`).
2. **One-Shot `BootNext` Orchestration & Watchdog Safety:**
   - Add `hearth-ctl offline-scan --reboot` (and optional weekly idle timer) in `hearth-ctl` / `hearthd`: triggers `hearthboot-quiesce.service`, sets one-shot `BootNext`, and invokes hardware cold reset (`EFI_RESET_COLD` — **never `kexec`**).
   - Enforce dual `BootNext` clearing (UKI stub `RT->SetVariable("BootNext", NULL)` before `ExitBootServices()` + Phase-0 `efivarfs` check) and 3-tier hardware watchdog (`60 s` UEFI WDT → `90 s` `CONFIG_WATCHDOG_NOWAYOUT` Linux HW WDT → `15 min` global `CLOCK_BOOTTIME` cap).
3. **TPM 2.0 Phase-0 Latch, Anti-Spoofing UX & Zero-Mount Forensics:**
   - Execute Phase 0 before reading a single byte from target disks: SRK-salted encrypted `TPM2_Unseal(ProofSeed 0x81000041)` → derive Sealed Canary + Epoch-bound RFC 4226 HOTP + RTC TOTP + 5×5 Identicon → `explicit_bzero(ProofSeed)` → increment `NV_SCAN_EPOCH` (`0x01500011`) → generate `mlock()`ed ephemeral Ed25519 `(sk_eph, pk_eph)` → `TPM2_Quote(AK 0x81000040)` → **`TPM2_PCR_Extend(PCR 11, "hearthboot:phase:disk-inspect")`** → permanently close `/dev/tpmrm0`.
   - Run 4-process sandboxed zero-mount pipeline: `hearthboot-supervisor` → `hearthboot-broker` (`BLKROSET=1` + RO `dm-linear`) → `hearthboot-fsparse` (6-layer sandbox, MBR/GPT/LBA-gaps, pure-userspace LUKS2/LVM2, FAT32/ESP, ext4 + in-memory JBD2) → `hearthprobe-core` (Tiers 0–4 + Pillar C) → 3-way Cross-View Truth (`V_live` vs `V_off` vs `V_prev` vs `V_pkg`).
   - Persist signed `hearthboot-report-v1` via Channel B (pre-allocated contiguous 8 MiB `\EFI\HearthBoot\reports.ring` written strictly inside verified pre-allocated slot LBAs in Phase 2 after reaping all workers), Channel A (dedicated 32–64 MiB raw GPT Evidence Ring partition), or Channel C (UEFI NVRAM zero-write fallback). Hold pre-OS console on `HIGH_RISK`/`CRITICAL_COMPROMISE`.

### Phase 3 — HearthAV `5.0 GA` (Zero-Python Minimal UKI, Profile A Custom Keys & Extended Platforms)

1. **Zero-Python Minimal Pre-OS Initramfs:** Port `hearthboot_rawfs.py`, `hearthboot_kernel_forensics.py`, `hearthboot_crossview.py`, and `hearthboot_persistence.py` to static Rust (`#![forbid(unsafe_code)]`) + static musl C11 (`hearthprobe-core`, `librawscan`), targeting `<= 12 MiB` UKI initramfs and `<= 64 MiB` total Guardian RSS (keeping isolated `hearthprobe-py` `<= 40 MiB` strictly optional for `< 2%` escalated AST/bytecode targets).
2. **Profile A Custom Secure Boot Enrollment Wizard:** Automated `PCR 2` Option ROM audit verifying discrete-GPU firmware signing before allowing users to enroll custom `PK`/`KEK`/`db` and drop Microsoft 3rd-Party CA.
3. **Filesystem & Architecture Expansion:** Add read-only userspace XFS and Btrfs readers (`hearthboot-fsparse`), AArch64 `svc #0` Tier 2 decoder parity, and mandatory 10M-exec ASan/UBSan LibFuzzer + QEMU/OVMF/`swtpm` CI release gates.

---

## 3. Research Branch 1 ↔ Research Branch 2 Interface Contracts

Research Branch 1 (Live OS daemon, live scanning, desktop UI) and Research Branch 2 (Offline Pre-OS Guardian UKI & external recovery) communicate strictly across **three immutable, versioned, fail-closed interface contracts**. Neither branch accesses the other's private internal state.

```mermaid
sequenceDiagram
    participant B1_Guard as Branch 1: hearthd / guard.py + ledger.py
    participant B1_Scan as Branch 1: hearth-scan-worker (Live)
    participant LibHP as Shared C11: libhearthprobe.so
    participant Disk as Target Disk (Raw Ext4 / ESP / Ring)
    participant B2_UKI as Branch 2: HearthBoot Guardian UKI (Pre-OS)
    participant B1_UI as Branch 1: core.py + desktop.py (UI)

    B1_Scan->>LibHP: Contract 2: Pure buffer-in / struct-out (T0/T1/T2/T3)
    LibHP-->>B1_Scan: Calibrated features + syscall vector C1..C12 + deobf hits
    B1_Guard->>Disk: Contract 1: Write signed hearthboot-live-snap-v1 (LSK 0x81000042)
    B1_Guard->>B2_UKI: One-shot BootNext + ACPI Cold Reset (zero kexec)
    Note over B2_UKI: Phase 0: Unseal ProofSeed -> Quote(AK, E, pk_eph) -> PCR 11 Latch
    B2_UKI->>Disk: Phase 1: Zero-Mount pread64() raw disk + V_live + V_pkg
    B2_UKI->>LibHP: Contract 2: Identical T0/T1/T2/T3 + Pillar C (Stream Transport)
    LibHP-->>B2_UKI: Deep static verdicts + capability graph
    Note over B2_UKI: Phase 2: Reap workers -> Sign hearthboot-report-v1 with sk_eph -> Zero sk_eph
    B2_UKI->>Disk: Contract 3: Commit signed report to Isolated Ring (Ch A/B/C)
    B2_UKI->>B1_UI: Hardware Cold Reset -> Normal OS Boot
    B1_UI->>Disk: Read latest Ring slot
    B1_UI->>B1_UI: Verify TPM2_Quote(AK) + PCRs + sk_eph sig + NV_SCAN_EPOCH > last
```

### 3.1 Contract 1 — Live-to-Offline Snapshot (`hearthboot-live-snap-v1`)

- **Producer (Branch 1):** `HearthAV/guard.py` + `HearthAV/ledger.py` (periodic 30-min cadence) and `hearthboot-quiesce.service` (ordered `Before=umount.target` after `syncfs()`, setting `"quiesced": true`).
- **Storage Location:** `/var/lib/hearthav/snapshots/latest.cbor` + 8-slot chained ring (`snap_seq` monotonic, `prev_snap_sha256` hash-linked, `<= 8 MiB` zstd-compressed per snapshot).
- **Consumer (Branch 2):** `hearthboot-fsparse` reads `/var/lib/hearthav/snapshots/` directly from raw ext4 blocks (zero mount) and passes the verified bytes to `hearthboot_crossview`.
- **Canonical Wire Schema:**

| Field | Type | Validation / Fail-Closed Rule |
| :--- | :--- | :--- |
| `schema` | `string` | Exact literal `"hearthboot-live-snap-v1"`. Unknown schemas reject as `CV_SNAPSHOT_CHAIN_BROKEN`. |
| `machine_id_hash`, `boot_id` | `hex64`, `uuid` | Binds snapshot to this host and live boot session. |
| `snap_seq`, `prev_snap_sha256` | `uint64`, `hex64` | Strictly monotonic vs. prior offline baseline $V_{\text{prev}}$; rollback or broken link triggers `CV_SNAPSHOT_CHAIN_BROKEN` (`HIGH_RISK`). |
| `ledger_seq`, `ledger_head` | `uint64`, `hex64` | Cross-bound to `ledger.py` `activity_meta` chain head to detect silent history truncation. |
| `utc_epoch_ns` ($T_{\text{snap}}$) | `int64` | Checked against Guardian RTC & prior snapshot (`CV_SNAPSHOT_TIMESTAMP_ROLLBACK` / stale-snapshot rules defeat backdated-$T_{\text{snap}}$ evasion). |
| `quiesced` | `bool` | `true` only when captured by `hearthboot-quiesce.service` after `syncfs()`. Any Tier-A discrepancy under `quiesced: true` is deterministic `CRITICAL_COMPROMISE`. |
| `live_claims` | `object` | `uid0_accounts`, `loaded_modules_proc`, `loaded_modules_sysfs`, `pinned_bpf_paths`, `efi_boot_order`, `efi_secure_boot`, `efi_pk_sha256`, `efi_db_sha256`, `luks_active_keyslots`. Disagreement with Guardian's direct UEFI/raw-disk observations triggers `CV_FIRMWARE_BOOT_DRIFT`. |
| `tier_a_inventory` | `array<object>` | Canonical entries `{vol, path_utf8 | path_b64, ino, type, size, mode, uid, gid, mtime_ns, ctime_ns, sha256, xattr_sha256}` covering `/boot/**`, ESP (excluding `loader/random-seed` case-insensitively), `/etc/{ld.so.*,sudoers*,pam.d/**,passwd,shadow,ssh/sshd_config*,systemd/system/**,cron*/**,modules-load.d/**,modprobe.d/**,udev/rules.d/**}`, `/usr/{bin,sbin,lib/systemd/system,lib/modules/<kver>,lib/*/security}/**`. |
| `signature` | `object` | `{alg: "TPM2-ECDSA-P256-SHA256", key_handle: "0x81000042", sig_hex}` (or software fallback clearly flagged `tpm_backed: false`). |

- **Security Semantics:** Because the Live-OS Snapshot Key (`0x81000042`) is accessible to live root, a Ring-0 rootkit *could* sign a forged snapshot. That does **not** weaken Cross-View Truth—it enforces the 3-way Catch-22: any forged omission or hash inside `V_live` is deterministically exposed against raw offline storage `V_off` (`CV_CLOAKED_FILE` / `CV_CLOAKED_CONTENT` / `CV_CLOAKED_XATTR`), while telling the truth exposes the implant to HearthProbe Tiers 0–4, and deleting snapshots breaks the chain (`CV_SNAPSHOT_CHAIN_BROKEN`).

### 3.2 Contract 2 — Shared Native C11 Engine ABI (`libhearthprobe.so`)

Both Branch 1 (`hearth-scan-worker` / `scanner.py`) and Branch 2 (`hearthprobe-core` in Pre-OS UKI & external recovery ISO) share the exact same C11 static/shared library compiled from [hearthprobe_core.c](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/blue/hearthprobe_core.c) (`-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -Wl,-z,relro,-z,now`).

| Exported C11 Symbol | Tier | Signature & Pure-Buffer Sandbox Contract | Branch 1 (Live) Usage | Branch 2 (Offline) Usage |
| :--- | :---: | :--- | :--- | :--- |
| `hp_analyze_entropy` | T1 | `int hp_analyze_entropy(const uint8_t *buf, size_t len, HpEntropyResult *out)` — 4 KiB sliding Shannon entropy, $\chi^2$ uniformity, Markov $H(X_t \mid X_{t-1})$, KL divergence, LZ compressibility delta. **Zero syscalls, zero heap leaks.** | Real-time intake & fanotify triage inside `hearth-scan-worker` W^X seccomp sandbox. | Pre-OS zero-mount stream triage (`>= 400 MiB/s`) & polyglot cliff detection. |
| `hp_extract_x86_64_syscalls` | T2 | `int hp_extract_x86_64_syscalls(const uint8_t *code, size_t len, uint64_t vaddr, HpSyscallSummary *out)` — 15-byte x86-64 decoder + 24-insn backward constant-folding abstract interpreter + 1-hop wrapper callsite resolver + 12-axis capability mask (`C1–C12`) + opaque ratio $\rho_\top$. **Zero syscalls.** | Static binary inspection of downloaded/executed stripped Go/Rust/Zig/Nim/musl-C ELFs. | Offline deep binary audit + carved xattr/slack/initramfs ELF re-escalation. |
| `hp_xor_cryptanalyze` / `hp_crypt_decrypt` | T3 | `int hp_xor_cryptanalyze(const uint8_t *buf, size_t len, HpCryptResult *out)` — Exhaustive 1-byte XOR, IoC multi-byte XOR ($L \in [2,64]$), rolling XOR, additive, and bit-rotation cryptanalysis. **Bounded `<= 2 MiB`, `<= 250 ms`, zero syscalls.** | De-obfuscates staged droppers & encoded blobs in live worker without spawning shells. | Feeds decrypted child artifacts back into Tier 1/2 & Pillar C (defeated `SEAM-01`). |
| `hp_dpkg_new` / `hp_dpkg_add_diversion` / `hp_dpkg_load_md5sums_file` / `hp_dpkg_load_list_file` / `hp_dpkg_finalize` / `hp_dpkg_lookup` / `hp_dpkg_free` | T0 | Compact 128-bit-hashed Robin-Hood package provenance oracle (`<= 24 MiB` C11 table for 250k files, `< 150 ns` lookup, `usrmerge` canonicalization). | Pre-loaded read-only in live daemon (rebuilt on dpkg/rpm transaction triggers) to cut live FPR to `0.00%` on distro binaries. | Stream-loaded from raw offline ext4 `/var/lib/dpkg/` in `hearthprobe-core` (zero chroot, zero mount). |

**ABI Compatibility & Confinement Rules:**
- Every Tier 1/2/3 function operates strictly on caller-owned read-only buffers (`const uint8_t *`) and fixed-size output structs—requiring **zero filesystem, network, or process syscalls** inside Stage-2 W^X seccomp-BPF (`engine.c` & `hearthprobe-core`).
- Tier 0 `hp_dpkg_*` is initialized **before** locking the worker's Landlock/seccomp stage-2 allowlist (or fed pre-read buffers via IPC pipe in Pre-OS zero-mount mode).
- Shared ABI version constant `HEARTHPROBE_ABI_VERSION = 1` checked on `dlopen()` / startup; mismatch fails closed (`INCOMPLETE_GAP`).

### 3.3 Contract 3 — Offline-to-Live Signed Report (`hearthboot-report-v1` → Desktop UI)

- **Producer (Branch 2):** `hearthboot-supervisor` in Phase 2, strictly **after** all parser workers (`hearthboot-fsparse`, `hearthprobe-core`, `hearthprobe-py`) have terminated and been reaped.
- **Persistence Channels (Zero Target Rootfs Writes):**
  - **Channel A (Recommended):** Dedicated 32–64 MiB raw GPT Evidence Ring partition (`GUID: HEARTHBOOT_RING`), 64 × 512 KiB circular signed slots, zero filesystem.
  - **Channel B (Zero-Repartition Default):** Pre-allocated contiguous 8 MiB `\EFI\HearthBoot\reports.ring` on ESP; Phase 2 verifies cluster contiguity and writes strictly inside pre-allocated slot LBAs (zero FAT or directory-table edits).
  - **Channel C (Zero-Write Forensic Mode):** Compact `<= 512 B` UEFI NVRAM summary (`HearthBootLastSummary`, guarded by `QueryVariableInfo >= 64 KiB`) + pre-OS console QR/SHA-256 hash.
- **Canonical Wire Schema (`hearthboot-report-v1`, strict RFC 8259 JSON / deterministic CBOR):**
  ```json
  {
    "schema": "hearthboot-report-v1",
    "nv_scan_epoch": 42,
    "uki_svn": 3,
    "boot_nonce": "<64-hex>",
    "started_utc": "2026-12-18T03:00:01Z",
    "finished_utc": "2026-12-18T03:01:44Z",
    "verdict": "CLEAN | SUSPICIOUS | HIGH_RISK | CRITICAL_COMPROMISE | INCOMPLETE_GAP",
    "exit_code": 0,
    "gaps_present": false,
    "pcr_profile": "B_SHIM_MOK",
    "attestation": {
      "ak_handle": "0x81000040",
      "ak_pub_sha256": "<64-hex>",
      "tpm2_quote_b64": "<TPMS_ATTEST>",
      "tpm2_sig_b64": "<TPMT_SIGNATURE>",
      "pk_eph_ed25519_hex": "<64-hex>",
      "report_sig_ed25519_hex": "<128-hex>"
    },
    "summary": {
      "disks_scanned": 1,
      "files_inspected": 148920,
      "crossview_anomalies": 0,
      "pillar_c_anomalies": 0,
      "hearthprobe_high_risk": 0,
      "coverage_gaps": 0
    },
    "findings": [ /* Severity-prioritized, non-floodable, RFC 8259 + ANSI/Bidi-sanitized */ ],
    "gaps": [ /* Explicit INCOMPLETE_GAP records */ ]
  }
  ```
- **Mandatory Verification Checklist in Branch 1 (`HearthAV/core.py` → `HearthAV/desktop.py`):**
  The live desktop UI **MUST NEVER** display a green/verified offline scan badge unless **all 6 checks pass** (failure displays an explicit red **"Unverified / Tampered Offline Report"** warning):
  1. `attestation.ak_pub_sha256` matches the locally pinned `/etc/hearthd/guardian_ak.pub` enrolled during HearthBoot setup.
  2. `tpm2_sig_b64` cryptographically verifies over `tpm2_quote_b64` using `Guardian AK` (`0x81000040`).
  3. `TPMS_ATTEST.extraData == SHA256("HearthBoot-Session-v1" || nv_scan_epoch || boot_nonce || pk_eph)` AND the quoted PCR digest matches an authorized `GuardianPolicy` (`PCR 0, 2, 4, 7, 8=0, 9=0, 11=phase0[, 14]`).
  4. `report_sig_ed25519_hex` cryptographically verifies under `pk_eph` over canonical `SHA256(report_without_sig) || nv_scan_epoch || boot_nonce || verdict`.
  5. `nv_scan_epoch` is strictly greater than the last verified epoch stored in `ledger.py` AND `<=` live read-only TPM `NV_SCAN_EPOCH` (`0x01500011`) (blocking replay of stale "CLEAN" reports).
  6. All untrusted `path` and `reason` strings pass strict RFC 8259 parsing and strip/escape C0/C1 control bytes, ANSI escapes, and Unicode Bidi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`) before GTK rendering.
- **Unified Verdict Mapping:**
  - `CLEAN` (`gaps_present == false`) → Exit `0` → Green UI badge ("Verified Offline Scan Clean").
  - `SUSPICIOUS` / `HIGH_RISK` / `CRITICAL_COMPROMISE` → Exit `1` → Amber/Red UI alert with forensic evidence drill-down (`HIGH_RISK`/`CRITICAL_COMPROMISE` also triggers Pre-OS Console Hold before normal boot).
  - `INCOMPLETE_GAP` (or any report verification failure) → Exit `2` → Orange UI warning ("Incomplete Coverage / Escalate").

---

## 4. Hardened UKI Kernel Config, Worker Isolation & End-User Trust Boundaries

### 4.1 Concrete Guardian UKI Kernel Configuration Checklist

Every Guardian UKI build MUST pass an automated `.config` linter in CI enforcing every line below:

| Category | Required `Kconfig` Settings | Security Rationale |
| :--- | :--- | :--- |
| **Zero Target Filesystem Drivers (`=n`)** | `CONFIG_EXT4_FS=n`, `CONFIG_EXT3_FS=n`, `CONFIG_EXT2_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_FAT_FS=n`, `CONFIG_EXFAT_FS=n`, `CONFIG_NTFS3_FS=n`, `CONFIG_BTRFS_FS=n`, `CONFIG_XFS_FS=n`, `CONFIG_F2FS_FS=n`, `CONFIG_FUSE_FS=n`, `CONFIG_ISO9660_FS=n`, `CONFIG_UDF_FS=n`, `CONFIG_SQUASHFS=n`, `CONFIG_OVERLAY_FS=n` | Eliminates Ring-0 VFS filesystem-driver attack surface (`GAP-02`). Even a compromised supervisor cannot `mount(2)` an untrusted target partition. Guardian runs solely on RAM `tmpfs`/`ramfs`. |
| **Air-Gapped & Zero-Module Surface (`=n`)** | `CONFIG_MODULES=n`, `CONFIG_NET=n` *(or `CONFIG_INET=n`, `CONFIG_WIRELESS=n`, `CONFIG_BT=n`, `CONFIG_ETHERNET=n` with `CONFIG_UNIX=y` only for local `SOCK_SEQPACKET` IPC)*, `CONFIG_KEXEC=n`, `CONFIG_KEXEC_FILE=n`, `CONFIG_HIBERNATION=n`, `CONFIG_SWAP=n` | Monolithic kernel cannot load rootkit `.ko` modules, cannot be chained via `kexec`, cannot exfiltrate data over any NIC/Wi-Fi/BT, and never writes RAM secrets to swap. |
| **Attack-Surface Elimination (`=n`)** | `CONFIG_BPF_SYSCALL=n`, `CONFIG_IO_URING=n`, `CONFIG_USERFAULTFD=n`, `CONFIG_DEVMEM=n`, `CONFIG_DEVKMEM=n`, `CONFIG_PROC_KCORE=n`, `CONFIG_KPROBES=n`, `CONFIG_FTRACE=n`, `CONFIG_DEBUG_FS=n`, `CONFIG_BINFMT_MISC=n`, `CONFIG_COMPAT=n`, `CONFIG_X86_X32_ABI=n`, `CONFIG_USB_STORAGE=n` *(off during scan; explicit `[E]` export path only)* | Removes major Linux privilege-escalation & kernel-exploitation gadgets (`io_uring`, `ebpf`, `userfaultfd`, 32-bit/x32 syscall ABI bypasses, physical RAM write paths). |
| **Mandatory Kernel Hardening (`=y`)** | `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`, `CONFIG_STRICT_KERNEL_RWX=y`, `CONFIG_RANDOMIZE_BASE=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`, `CONFIG_HARDENED_USERCOPY=y`, `CONFIG_FORTIFY_SOURCE=y`, `CONFIG_INTEL_IOMMU=y`, `CONFIG_INTEL_IOMMU_DEFAULT_ON=y`, `CONFIG_AMD_IOMMU=y` | Enforces W^X kernel memory, confidentiality lockdown, zeroed allocations, DMA isolation via IOMMU, and kernel-enforced seccomp/Landlock worker sandboxing. |
| **Storage, TPM 2.0, Watchdog & Display (`=y`)** | `CONFIG_BLK_DEV_NVME=y`, `CONFIG_AHCI=y`, `CONFIG_SCSI=y`, `CONFIG_MMC_BLOCK=y`, `CONFIG_BLK_DEV_DM=y` *(dm-linear only)*, `CONFIG_TCG_TPM=y`, `CONFIG_TCG_CRB=y`, `CONFIG_TCG_TIS=y`, `CONFIG_WATCHDOG=y`, `CONFIG_WATCHDOG_NOWAYOUT=y`, `CONFIG_ITCO_WDT=y`, `CONFIG_SP5100_TCO=y`, `CONFIG_WDAT_WDT=y`, `CONFIG_SIMPLEDRM=y`, `CONFIG_FB_EFI=y`, `CONFIG_USB_HID=y` | Minimal monolithic hardware support for NVMe/SATA/eMMC read-only block reads, TPM 2.0 CRB/TIS, unbypassable hardware watchdogs, and firmware framebuffer console without complex GPU drivers. |
| **Immutable UKI `.cmdline`** | `panic=5 oops=panic lockdown=confidentiality slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 iommu=force intel_iommu=on amd_iommu=force_isolation rd.emergency=reboot quiet` | Compiled into signed `.cmdline` section; UKI stub **hard-rejects** external UEFI `LoadOptions` under Secure Boot (closing `H-03` cmdline injection). |

### 4.2 Six-Layer Seccomp-BPF & Landlock Worker Isolation Checklist

Every untrusted-data parser (`hearthboot-fsparse`, `hearthboot-blkdecrypt`, `hearthprobe-core`, and optional `hearthprobe-py`) MUST enforce all six isolation layers **before** receiving its first disk FD or data chunk (extending [engine.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/engine.c) and [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c)):

1. **Namespace & Root Isolation:** `CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS` + `pivot_root` into an empty read-only `tmpfs` (zero host paths, zero `/proc`, zero `/dev`).
2. **Irreversible Privilege & Capability Drop:** `PR_SET_NO_NEW_PRIVS=1`, `PR_SET_KEEPCAPS=0`, clear ambient (`PR_CAP_AMBIENT_CLEAR_ALL`) and bounding sets (`PR_CAPBSET_DROP`), `setgroups(0, NULL)`, `setresgid(65534)` + `setresuid(65534)`, `PR_SET_DUMPABLE=0`, followed by mandatory `getresuid`/`getresgid`/`getgroups`/`SYS_capget` self-audit verifying `0` effective/permitted/inheritable capabilities.
3. **Hard Resource Ceilings (`setrlimit`):** `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE=16`, `RLIMIT_NPROC=1`, `RLIMIT_AS=384 MiB` (`hearthboot-fsparse`) / `96 MiB` (`hearthprobe-core` static C11) / `128 MiB` (`hearthprobe-py`).
4. **Empty Landlock Ruleset (`ABI >= 3`, negotiating `ABI 4/6/10`):** Zero allowed filesystem paths, zero TCP bind/connect, scoped abstract UNIX sockets & signals—followed by a live `open("/etc/passwd", O_RDONLY) == -EACCES` self-check before accepting any input.
5. **Default-Deny W^X Seccomp-BPF Allowlist (~12 Syscalls):** Reject wrong architecture (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) and x32 ABI; allow only `read`, `pread64`, `write`, `close`, `fstat`, `brk`, `mmap`/`mprotect` **strictly rejecting `PROT_EXEC`**, `munmap`, `rt_sigreturn`, `clock_gettime`, `futex`, `exit_group` (`SECCOMP_RET_KILL_PROCESS` on all others)—verified with a live `mmap(PROT_READ|PROT_EXEC) == -EPERM` self-check.
6. **Zero TPM / Zero Target-Write Access:** `/dev/tpmrm0` is closed by PID 1 *after* the Phase-0 `PCR 11` latch and never passed to any worker. `hearthboot-broker` sets `BLKROSET=1` and wraps disks in `DM_READONLY_FLAG` `dm-linear` before sending `O_RDONLY | O_CLOEXEC` FDs via `SCM_RIGHTS`.

### 4.3 Honest Hardware & Firmware Trust-Boundary Guidance for End Users

HearthAV documentation, installer dialogs, and the desktop UI (`desktop.py`) MUST state clearly and honestly what HearthBoot guarantees versus what lies outside any local software or TPM 2.0 trust boundary:

| Threat / Attack Layer | HearthBoot Protection | Plain-Language Guidance for End Users |
| :--- | :---: | :--- |
| **Linux Malware, `LD_PRELOAD`, Trojanized Binaries, Stripped Static Implants, Polyglots** | **Strong (Covered)** | Completely inert offline; exposed by Tier 0 package provenance, HearthProbe Tiers 1–4, and Cross-View Truth. |
| **Linux Kernel Rootkits (`.ko` LKMs, ftrace/kprobe hooks, persistent eBPF)** | **Strong (Covered)** | Terminated by hardware cold reset; cannot forge TPM 2.0 PCRs; exposed by Pillar C + Cross-View Catch-22. |
| **Live-OS Fake Reboot, Spoofed Scan Screen, LUKS Phishing, UKI Rollback, Replay** | **Strong (Covered)** | Blocked by Secure Boot, TPM 2.0 `PolicyAuthorize`/`PolicyNV` (`NV_MIN_VER`), `NV_SCAN_EPOCH`, Epoch-HOTP/Sealed Canary, and Phase-0 `PCR 11` latch. |
| **Malicious Filesystem Crafted to Exploit Recovery Kernel** | **Strong (Covered)** | Target FS drivers (`ext4`/`vfat`/etc.) are compiled out of Guardian's kernel; all parsing runs in 6-layer sandboxed userspace. |
| **Passive Discrete-TPM Bus Sniffing (LPC/SPI)** | **Mitigated** | Mitigated via mandatory SRK-salted AES-128-CFB parameter encryption (`TPMA_SESSION_ENCRYPT`) on `TPM2_Unseal`. |
| **Residual Guardian Phase-1 Kernel 0-Day** | **Partially Mitigated** | Phase-0 `PCR 11` latch permanently protects `ProofSeed` and `Guardian AK` against future scans, though a hypothetical Guardian kernel 0-day chained out of ~12-syscall seccomp could forge *that single scan's* verdict using RAM-resident `sk_eph`. |
| **Local Package DB Poisoning (No External Anchor)** | **Partially Mitigated** | Hardened via `.note.package`/Build-ID, offline signed `InRelease`, and always-scanning critical auth/boot binaries—but without an external baseline or `dm-verity`, a root attacker who wipes `apt/lists` and rewrites both DB and binaries lowers Tier 0 certainty. |
| **Off-Disk-Keyed Ciphertext / Benign-Syntax LotL / Runtime-Decrypted Syscalls** | **Honest Static Limit** | HearthProbe catches the loader/stager and flags `CAP_OPAQUE_SYSCALL_DISPATCH` + `SYN_PACKED_OPAQUE`, but no static scanner can break strong off-disk-keyed encryption or distinguish an unlinked benign-syntax admin script without persistence context. |
| **UEFI / SPI Flash Implant or SMM (Ring -2) Rootkit** | **Outside Local Trust Boundary** | Runs before or as CRTM; can spoof `PCR 0` measurements or read/modify RAM and display from SMM. |
| **Intel CSME/ME, AMD PSP/ASP, or Server BMC (Ring -3)** | **Outside Local Trust Boundary** | Independent management co-processors operate below UEFI/TPM visibility with full DMA/display access. |
| **Compromised SSD/NVMe Controller Firmware (Split-View FTL)** | **Outside Local Trust Boundary** | Malicious drive firmware could theoretically serve clean sectors to Guardian and malicious sectors during normal boot. |
| **Physical Hardware Interposer / Pre-Boot DMA** | **Outside Local Trust Boundary** | IOMMU blocks post-boot PCIe DMA, not pre-boot DMA or physical SPI/display hardware interposers. |

#### Five Mandatory Escalation Rules (Displayed in Guardian UI & `RECOVERY.md`)
Users MUST **STOP**, **NEVER enter a LUKS passphrase on the suspect host**, cut power immediately, and inspect the storage drive read-only using external write-protected media on **separate trusted hardware** (`HearthAV/RECOVERY.md` + HearthProbe Transport 2) whenever ANY of the following occurs:
1. **Unexpected `PCR 0` or `PCR 2` mismatch** without an authorized BIOS/UEFI or hardware update.
2. **Anti-spoofing proof failure** (wrong Epoch HOTP, missing/altered Sealed Canary, or unexpected `NV_SCAN_EPOCH` jump/regression).
3. **Unexplained Secure Boot disablement, Setup Mode re-entry, or `PK`/`KEK`/`db` (`PCR 7`) drift.**
4. **`CRITICAL_COMPROMISE`** affecting UEFI ESP binaries, firmware capsules, MBR/GPT boot code, or confirmed kernel rootkits (treat host firmware as untrusted until externally inspected/reflashed).
5. **High-assurance / targeted threat models** where physical Evil-Maid tampering, SPI/SMM implants, or drive-controller compromise are in scope.

---

## 5. Exact Prioritized Upstream Bug & Defect Remediation List

Every concrete defect discovered in [01_existing_stack_audit.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/01_existing_stack_audit.md) is mapped below to its exact priority, file locus, remediation design, and current patch status.

### 5.1 P0 — Critical Failsafe & Integrity Defects

| Defect ID | Upstream Locus | Root Cause & Impact | Concrete Remediation | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`H-01`** | [hearth-recovery.service](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/system/hearth-recovery.service#L4) & [main.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/bins/hearth-recovery/src/main.rs#L12-L34) | `ConditionPathExists=/etc/hearthd/firewall` lets offline deletion of `/etc/hearthd/firewall` cause systemd to skip `hearth-recovery.service` completely, bypassing managed-mode failsafe recovery in `main.rs`. Also deleting `/etc/hearthd` errored before `managed_boot_enabled()`. | Remove `ConditionPathExists=/etc/hearthd/firewall` from `hearth-recovery.service`; check `managed_boot_enabled()` even when `/etc/hearthd` is missing; return clean `Ok(())` on unmanaged hosts when `/etc/hearthd/firewall` is absent. | **Fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)** |
| **`H-02`** | [core/bins/hearth-recovery/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/bins/hearth-recovery/src/main.rs#L30-L34) | `symlink_metadata("/etc/hearthd/firewall")` followed by path-string `read_to_string("/etc/hearthd/firewall")` creates a classic symlink/swap TOCTOU window and unbounded read. | Pin `/etc/hearthd/firewall` via single `OpenOptions::new().read(true).custom_flags(O_NOFOLLOW \| O_NONBLOCK).open(...)`, validate `file.metadata()` (`fstat`), and read via `file.take(4097)`. Zero new Cargo deps. | **Fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)** |
| **`H-03`** | [core/bins/hearth-recovery/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/bins/hearth-recovery/src/main.rs#L8-L10) | `/proc/cmdline` read without `PROC_SUPER_MAGIC` verification; offline bootloader tampering can inject `hearth.safemode=1` / `avfw.safemode=1`. | Phase 0 follow-up: validate `/proc` `fstatfs() == PROC_SUPER_MAGIC` via `O_NOFOLLOW` open in `main.rs`. Phase 2 full closure: Pillar A immutable signed UKI `.cmdline` + Pillar C GRUB/systemd-boot `BOOT_CMDLINE_SECURITY_DOWNGRADE` audit. | Phase 0 Follow-Up PR + Phase 2 HearthBoot |
| **`O-03` / `O-07` (`sudoers.d/*`)** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L51) & [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c#L179-L181) | `PROTECTED` matched only `etc/sudoers` and `etc/sudoers.d/README`, leaving real `0440` `/etc/sudoers.d/*` privilege-escalation drop-ins unverified as unreadable gaps. | Broaden `PROTECTED` in `offline.py` to `etc/(?:sudoers\|sudoers\.d/[A-Za-z0-9_][A-Za-z0-9._-]{0,127})` (rejecting `.`, `..`, `/`, `~`). Update `offline-reader.c` and `test_offline_reader.py` in lockstep to enumerate `/etc/sudoers.d/*`. | **`offline.py` fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)**; C helper + test in Phase 0 Follow-Up PR |
| **`V-08`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L30), [L424-L432](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L424-L432), [L461-L465](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L461-L465) | Flat FIFO `MAX_DETAILS = 256` allows noisy `.jar`/`.whl` `ARCHIVE_PARTIAL` or `/tmp` decoy floods to evict critical boot/system matches, reviews, and gaps; files `> 256 MiB` burn 2 gap slots each. | Implement 3-tier `_finding_priority()` eviction in `Walk.record()` (Critical Tier-A/boot/protected/submount = `3`, High standard match/review/IO error = `2`, Noisy archive/oversize = `1`) so critical findings always evict noisy floods; eliminate oversize double-count when `limit` is already emitted. | **Fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)** |
| **`I-03`** | [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py#L27-L36), [L661-L668](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py#L661-L668) | `recovery.py` passes `Path("root/etc/...")` while `STARTUP` contains absolute `/etc/...` paths—causing `path in STARTUP` to **never match** offline and silently skipping non-shebang persistence drop-ins. | Normalize `root/` prefix to `/` (and inspect `root/home/*/.config/...`) before `STARTUP` matching in `scanner.py`; superseded structurally by Pillar E unified persistence graph (`hearthboot_persistence`). | Phase 0 Follow-Up PR + Phase 1/2 |
| **`I-04`** | [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/inspection.py#L272-L382), [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py#L844-L850) | `archive_stores(..., require_complete=True)` fires on every `PK\x03\x04` (`.jar`, `.whl`, `.odt`, `.docx`), causing hundreds of `ARCHIVE_PARTIAL` gap storms while `_private_collection()` misses `.gnupg/`, `.kube/config`, `.docker/config.json`, `cookies.sqlite`, `Login Data`. | Mitigated against queue eviction by `V-08` patch; Phase 0 Follow-Up PR adds ZIP64/data-descriptor support, expands `_private_collection()` case-insensitively, and separates benign distro package archives from suspicious staging zips; superseded by HearthProbe Tier 1/3. | Mitigated by `V-08`; Phase 0 Follow-Up PR + Phase 1 |

### 5.2 P1 — High-Priority `offline.py` (`O-01`..`O-09`) & `offline-reader.c` (`R-01`..`R-07`) Defects

| Defect ID | Upstream Locus | Root Cause | Concrete Remediation | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`O-02`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L144) | Case-sensitive `key in ("root/boot/efi", "esp/loader/random-seed")` hashes `esp/LOADER/RANDOM-SEED` on FAT32 ESPs, causing false diffs every reboot. | Compare `key == "root/boot/efi" or key.lower() == "esp/loader/random-seed"`. | **Fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)** |
| **`O-09`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L27), [L166](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L166) | Non-UTF-8 POSIX filenames/symlink targets serialize as Python surrogate-escape `\udc80`–`\udcff`, violating RFC 8259 JSON and breaking `serde_json`/`jq`. | Lossless `safe_text()` (`nonutf8+b64:<base64>`) + `_sanitize_json()` + raw-key collision guard across `Survey.record()`/`visit()`/`select()`/`encode()`, preserving 100% byte-identical output for valid UTF-8 manifests. | **Fixed in [proposed_upstream_fixes.patch](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/docs/proposed_upstream_fixes.patch)** |
| **`O-01`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L16-L21) | Hardcodes `x86_64-linux-gnu` paths; omits `aarch64`/`lib64`, non-usrmerge `/bin`/`/sbin`, and key persistence roots (`etc/ssh/sshd_config*`, `etc/polkit-1/rules.d`, `etc/default/grub`, `etc/grub.d`, `etc/crypttab`, `etc/profile.d`, `usr/local/{bin,sbin}`). | Phase 0 Follow-Up PR expands `ROOTS`/`FILES` dynamically by detected arch/usrmerge layout; fully unified in Contract 1 `tier_a_inventory`. | Phase 0 Follow-Up PR + Phase 1 |
| **`O-03` (Mount Shadowing)** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L144), [L237-L243](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L237-L243) | Skipping `root/boot/efi` and underlying `system/boot` when `--boot` is given blinds files hidden underneath mountpoints on root ext4. | Phase 0 Follow-Up PR verifies underlying mountpoint directories are empty on `system` (`st_dev == root.st_dev`); permanently closed by Phase 2 zero-mount raw ext4 inspection. | Phase 0 Follow-Up PR + Phase 2 |
| **`O-04` / `O-05`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L34-L47), [L147](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L147), [L170-L179](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L170-L179) | `open_volume()` checks only `ST_RDONLY` (omitting `ST_NOSUID\|ST_NODEV\|ST_NOEXEC`, `PROC_SUPER_MAGIC`, FS-root check); `visit()` lacks `samestat` + `st_dev` check after `os.open(DIR)`. | Enforce full `REQUIRED` flags + `samestat(fstat(child), st)` + `fstat(child).st_dev == device` in Phase 0 Follow-Up PR; superseded by Pre-OS zero-mount `pread64()`. | Phase 0 Follow-Up PR + Phase 2 |
| **`O-06`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L184-L206) | Missing 1-byte EOF probe; post-read checks only `st_ctime_ns`; byte budget deducted before `open()`; `EOPNOTSUPP` on `getxattr` triggers 1,024-gap hard abort. | Add EOF `f.read(1) == b""`, full `(st_size, st_mtime_ns, st_ctime_ns, st_mode, st_uid, st_gid)` stability check, deduct `self.remaining` post-open, and handle `errno.EOPNOTSUPP` cleanly with single volume-level gap. | Phase 0 Follow-Up PR |
| **`O-07` (`selected` ENOENT) & `O-08`** | [offline.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L139), [L182](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L182), [L210-L212](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L210-L212), [L303](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline.py#L303) | Deleting a `selected=True` `ROOTS` directory (`etc/pam.d`, `etc/systemd`) is silently omitted from `gaps`; 90k entry budget DoS; unprioritized alphabetical `first_changes[:128]`; missing `st_rdev` on special files. | Record missing required `ROOTS` in `gaps`, raise/stream entry cap, prioritize critical-path diffs in `first_changes`, and include `st_rdev` on `S_ISBLK`/`S_ISCHR`. | Phase 0 Follow-Up PR |
| **`R-01`..`R-07`** | [offline-reader.c](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/offline-reader.c) | Single bad `/boot/vmlinuz-0` symlink aborts entire `--protected` mode (`R-01`); missing `EINTR` retry on EOF probe (`R-02`); ext4-only magic/ino=2 (`R-03`); `EOPNOTSUPP`/missing `sudoers.d` abort (`R-04`); missing post-drop seccomp+Landlock+capbset drop (`R-05`); omits `initrd`/`sudoers.d/*` (`R-06`); `..` in `argv` (`R-07`). | Isolate per-file anomalies as structured warning lines instead of `fail()`, retry `EINTR` on EOF probe, install post-drop Landlock+seccomp+bounding-cap drop, add `etc/sudoers.d/*` and `boot/initrd*`/`initramfs*`, reject `..` segments, enforce `_FILE_OFFSET_BITS=64`. | Phase 0 Follow-Up PR (superseded in Pre-OS by Phase 2) |

### 5.3 P1/P2 — `recovery.py` (`V-01`..`V-10`) & `scanner.py`/`inspection.py` (`I-01`..`I-09`) Defects

| Defect ID | Upstream Locus | Root Cause | Concrete Remediation | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`V-05`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L383-L388), [L402](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L402) | Single worker crash or 120 s timeout aborts the entire multi-hour offline scan and discards all prior findings. | Record a per-file timeout/crash gap (`INCOMPLETE_GAP`), kill & respawn a clean worker process, and continue scanning remaining files. | Phase 0 Follow-Up PR / Phase 1 |
| **`V-06`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L471-L505) | Recursive `Walk.walk()` keeps `pin` + `parent` + `scandir` open (~384 FDs at depth 128), risking `EMFILE` mass gaps. | Convert `Walk.walk()` to iterative stack traversal (or close `pin` before recursing on `directory`). | Phase 0 Follow-Up PR |
| **`V-07`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L436-L440), [L492-L503](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L492-L503) | Ignores symlink targets, special-file `st_rdev`, SUID/SGID anomalies, zero-byte config truncations, and all xattrs (`security.capability`, `trusted.*`, `user.*`). | Capture SUID/SGID/capability/xattr/symlink/special-file metadata in `Walk.walk()` and surface anomalies via HearthProbe Tier 0/1 & Pillar E. | Phase 1 (External) & Phase 2 (Zero-Mount) |
| **`V-09`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L35-L36), [L312](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L312), [L339](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L339) | Lone UTF-8 surrogate JSON bug (same as `O-09`) + `boot/vmlinuz-*` vs `root/boot/vmlinuz-*` key mismatch with `offline.py`. | Apply identical `safe_text()` / `_sanitize_json()` RFC 8259 sanitizer and unify canonical `vol` + `path` key schema across `offline.py`, `recovery.py`, and `hearthboot-report-v1`. | Phase 0 Follow-Up PR / Phase 1 |
| **`V-01`..`V-04`, `V-10`** | [recovery.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L89-L309), [L609](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/recovery.py#L609) | `O_EXCL` close-before-`dmsetup` race (`V-01`); global udev/udisks2 race on unlocked dm devices (`V-02`); `tool()` returns unresolved symlink (`V-03`); fragile `\|`-split LVM parser (`V-04`); `st_ino`-only namespace check & Btrfs `st_dev` assumption (`V-10`). | Return `str(real)` in `tool()`, switch LVM queries to `--reportformat json`, check `(st_dev, st_ino)` + private mountinfo propagation; `V-01`/`V-02`/`V-04` are eliminated structurally in Phase 2 by Guardian's air-gapped zero-udev pure-userspace LUKS2/LVM2 stack. | Phase 0 Follow-Up PR + Phase 2 |
| **`I-01`, `I-02`, `I-05`–`I-09`** | [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/inspection.py), [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/scanner.py) | 64 KiB prefix-padding entropy bypass & plaintext-string contradiction (`I-01`); 512 KiB `e_phoff` cap & zero PE32+/`ET_REL`/`PT_GNU_STACK` parsing (`I-02`); single-pass `normalized()` & `literals()` silent budget exhaustion (`I-05`/`I-06`); regex comment-stripper eating multiline strings (`I-07`); silent 512 KiB non-script cutoff (`I-08`); V7-only tar parser (`I-09`). | Superseded cleanly in Phase 1 by `libhearthprobe.so` (full sliding-window entropy + Markov + exact SOF/EOF polyglot carver + Tier 2 syscall/runtime extraction + Tier 3 bounded depth-6 DAG de-obfuscation + multi-lang AST IR + Pillar C UEFI PE32+/`.ko*`/`EM_BPF` parsers) with explicit `INCOMPLETE_GAP` accounting. | Phase 1 (`libhearthprobe.so` + Pillar C) |

---

## 6. Verification & Upstream Landing Checklist

Before merging any PR from this plan into `HearthAV/`:
1. **Patch Dry-Run Verification:** `git apply --check research_offline_boot/docs/proposed_upstream_fixes.patch` passes cleanly with exit `0` against upstream `HearthAV/`.
2. **Regression Test Suite:** All 19 tests in `HearthAV/test_recovery.py` pass unchanged; `HearthAV/test_offline_reader.py` passes after updating the single obsolete `"etc/sudoers.d/other"` rejection subtest alongside `offline-reader.c`; Rust `cargo test --locked --offline -p hearth-recovery` verifies `H-01` & `H-02`.
3. **CI Security Gates (Phase 1+):**
   - `libhearthprobe.so` passes 10M-exec ASan/UBSan LibFuzzer smoke suite (`0` crashes, `0` leaks, `0` UB).
   - Real-distro FPR gate: `<= 0.05%` on `/usr/bin` (Tier 0 enabled) and `0.00%` on `/lib/modules/` `.ko*`.
   - Phase 2 QEMU + OVMF Secure Boot (Profile A & B) + `swtpm` automated suite passes `BootNext` watchdog fallback, `NV_MIN_VER` anti-rollback, Phase-0 `PCR 11` latch, `sha256_before == sha256_after` RO immutability, and Cross-View Catch-22 scenarios.
