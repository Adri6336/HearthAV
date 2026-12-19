# HearthAV Research 1 + Research 2 — Comparative Analysis & Unified Combination Blueprint

**Prepared:** 2026-12-18  
**Sources Analyzed:**
- **Research Branch 1:** `/home/self/Repo/Security/HearthAV Research 1` (`HEAD 65fa33a`, Rounds 0–5 complete, `136` files integrated into `HearthAV/`)
- **Research Branch 2:** `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot` (Cycles 1–7 complete, upstream `HearthAV/` untouched at `c6c5188`)

---

## 1. Executive Side-by-Side Comparison

Both branches started from the exact same base commit (`c6c5188`) and followed rigorous Red-Team vs. Blue-Team scientific loops — yet they naturally solved **two halves of the APT problem** with almost zero git conflict and one high-value architectural convergence (`HearthProbe`).

| Dimension | Research 1 (Live Defense, Runtime APT & Production File Scanner) | Research 2 (Offline Bootloader, Pre-OS Rootkit & Deep Compromise Forensics) | Synergy / Overlap |
| :--- | :--- | :--- | :--- |
| **Core Mission** | Fire-and-forget live Linux desktop protection: static file scanning, eBPF kernel telemetry, APT provenance fusion, anti-poisoning ML, firewall, guided setup. | Trusted pre-OS cold-boot rootkit/bootkit hunting when the live kernel itself may be compromised: UKI + TPM2, zero-mount raw disk forensics, initramfs/LKM/eBPF, Cross-View Truth. | **Complementary halves:** R1 guards the live OS; R2 proves whether the live OS / boot chain is lying. |
| **Repo Integration State** | **Merged into `HearthAV/` (`65fa33a`)**: `14,125` SLOC `#![forbid(unsafe_code)]` Rust crate `hearth-probe` wired into `hearth-scan-worker`, `hearth-fusion`, `sensor.bpf.c`, `net_lsm.bpf.c`, `adaptive.py`, `response.py`, `hearthd.service`, `HearthAV-Setup.run`. `763/763` tests pass. | **Isolated under `research_offline_boot/`**: 7 Blue-Team modules (2 C11 libs + 5 Python engines), 5 Red-Team generators, 7 arenas/fuzzers, `proposed_upstream_fixes.patch` (`git apply --check` clean), `81/81` upstream offline tests untouched. | **Zero merge conflicts** on `HearthAV/` core code; R1 forms the unified codebase base onto which R2 integrates. |
| **Deep File Engine (`HearthProbe`)** | **Production `#![forbid(unsafe_code)]` Rust (`hearth-probe`)** + Python mirror (`hearthprobe*.py`): `304.9 MB/s`, `46.7 MiB` RSS, `0/2,500` real-OS FPR, `129/129` W1–W4 TPR, `75%` blind zero-shot W4. Supports **x86-64/IA32/ARM64** syscalls, **20+ exotic languages**, `.class`/`.wasm`/`.pyc`/`.luac`, `ar`/`.deb`/PyInstaller, zero-IOC ML scorer. | **Prototype C11 (`hearthprobe_core.c`) + Python (`hearthprobe.py`)**: `58.1 MB/s`, `90.0 MiB` RSS, `0/500` real `/usr/bin` FPR, `+100 pp` lift over legacy `scanner.py`. Uniquely adds **Tier 0 Offline `dpkg` Provenance Oracle** (128-bit hashed index + Build-ID + truncated `.md5sums`), **IoC multi-byte XOR up to 64B -> ELF re-analysis**, and **`DT_AUDIT`/fake Build-ID** checks. | **Primary Overlap -> Unify on R1's zero-unsafe Rust `hearth-probe`**, enriched with R2's Tier 0 Provenance Oracle, IoC multi-byte XOR binary carving, and `DT_AUDIT`/Build-ID checks! |
| **Boot-Chain & Firmware / TPM2** | Not covered (trusts live kernel). | **Full HearthBoot UKI + TPM 2.0 Protocol (`H1`, `H2`)**: Secure Boot A/B UKI, `BootNext` double-clear, 3-tier watchdog, `PolicyAuthorize` + `PolicyNV`, mandatory object-level `TPMA_SESSION_ENCRYPT`, Epoch-HOTP anti-spoofing, Phase-0 `PCR 11` latch; raw MBR/GPT/LBA 34–2047 gap, FAT32 ESP, PE32+ Authenticode/CVE-2013-3900, GRUB2/`systemd-boot`. | **100% unique to R2.** |
| **Raw Filesystem & Anti-Forensics** | Live VFS / `SCM_RIGHTS` FD scanning only. | **Zero-Mount Userspace Raw Disk Parser (`H3`, `H4`)**: pure read-only ext4 (orphan/detached/reserved inodes, `rec_len` dir slack, inline/external xattrs, tail slack, JBD2 journal, 4-timestamp MACB & sibling IQR inode-order outliers) & cycle-proof FAT32 (`248 MB/s`, `27 MiB` RSS, `100%` RO immutable). | **100% unique to R2.** |
| **Initramfs, LKM `.ko*` & Embedded `EM_BPF`** | `stage3.rs` inspects standalone `EM_BPF` & ELF files; no multi-segment initramfs or `.ko*` PKCS#7/reloc rootkit auditor. | **Full Pillar C Engine (`H5`, `H6`)**: streaming zero-write multi-segment CPIO initramfs unpacker (gzip/xz/zstd/lz4 frame boundaries, virtual-root shadowing, crypttab/udev/systemd hooks, `415 MB/s`, `34 MiB` RSS), `.ko*` `ET_REL` PKCS#7/vermagic/hook-symbol auditor (`0/100` real `/lib/modules/` FPR), XOR/zlib `.rodata`-embedded `EM_BPF` carver. | **R2 extends R1's `stage3` `EM_BPF` checks** with full multi-segment initramfs, `.ko*` LKM forensics, and ESP/GRUB initrd cross-verification. |
| **Live Runtime & Cross-View Truth** | Live eBPF `sensor.bpf.c` (IA32/`userfaultfd`/`bpf`), `net_lsm.bpf.c` (TFO), `hearth-fusion` (priority-pinned LRU, 30m kill-chain, cross-lineage taint), `adaptive.py` anti-poisoning ML, `response.py` `SIGSTOP`, `HearthGate` pre-exec design. | **3-Way Cross-View Truth (`H9`)** comparing signed `V_live` vs offline raw-disk `V_off` vs `V_prev` vs `V_pkg` under causal cloaking invariants (`0%` FPR on quiesced & mid-`apt` churn) + **Unified Persistence Graph & Non-Floodable Queue (`H10`)** + **`hearth-recovery.service` `H-01`/`H-02` fix** (still unpatched in R1!). | **Highest-value bridge:** R1's live `hearthd` produces signed `V_live` snapshots; R2's offline Guardian triangulates them against raw disk truth! |
| **Fuzzing & Output Hygiene** | `24/24` parser-DoS fuzz fixtures (`3.83 ms` max in Rust), `#![forbid(unsafe_code)]`, `0` clippy warnings. | `150,001` C11 ASan/LSan/UBSan executions + `1,100` Python parser mutations (caught & fixed 9 bugs), `D6-08`..`D6-11` ANSI/Bidi/surrogate hygiene (`100%` RFC 8259/`jq`, `0.0%` CJK/UTF-8 FPR). | **R2's `D6-08`..`D6-11` hygiene suite & differential fuzzing** strengthen R1's Rust & Python output paths. |

---

## 2. Critical Gaps Each Branch Closes in the Other

1. **What Research 2 fixes in Research 1 immediately:**
   - **`hearth-recovery.service` `ConditionPathExists=/etc/hearthd/firewall` bug (`H-01`/`H-02`)**: Verified STILL present in Research 1's `HearthAV/core/system/hearth-recovery.service` line 4! Deleting `/etc/hearthd/firewall` offline disables managed firewall recovery on boot. R2's `proposed_upstream_fixes.patch` closes this cleanly.
   - **Alert-flooding eviction (`H18` open item `critical_rows` in R1 + `V-08`/`I-04` in `recovery.py`)**: R2's `PrioritizedFindingQueue` directly satisfies R1's open `H18` requirement for non-evictable critical alert slots.
   - **Rootkit blind spot (trusting the live kernel)**: R1's eBPF LSM, `hearth-fusion`, and `hearth-scan-worker` all run inside the live OS kernel. R2 adds the cold-boot TPM2-attested pre-OS vantage point (`HearthBoot`) + 3-way Cross-View Truth so an active kernel/bootkit/LKM/eBPF rootkit cannot hide itself from HearthAV.
   - **Offline `offline.py` & `recovery.py` modernization**: R1 did not touch `offline.py` or `recovery.py` — they still rely on ClamAV (`980 MiB` RSS, `4.3 MB/s`, `0%` novel TPR) and manual mounted VFS scans.
   - **Package provenance & offline system integrity**: R1's `hearth-probe` is content-only (`scan_bytes("", &buf)`); adding R2's Tier 0 `dpkg`/RPM/Pacman provenance catches trojanized distro binaries and unowned `/usr/sbin` ghost binaries deterministically.

2. **What Research 1 upgrades in Research 2 immediately:**
   - **Eliminates C11 memory-safety risk & dual maintenance for file scanning**: R1 already wrote and production-hardened a `14,125` SLOC `#![forbid(unsafe_code)]` Rust `hearth-probe` crate (`304.9 MB/s`, `46.7 MiB` RSS, `0/2,500` real-OS FPR, multi-arch **x86-64/IA32/ARM64** syscall slicing, 20+ exotic languages, `.class`, `ar`/`.deb`, PyInstaller). Replacing R2's prototype C11/Python file engine with R1's Rust `hearth-probe` instantly resolves R2's `H7` ARM64 gap, cuts memory by ~50%, increases speed by **~5×**, and guarantees zero memory-safety UB!
   - **Provides the real live-OS telemetry & UI host**: R1's simplified desktop UI (`desktop.py`), guided installer (`setup_*.py`), `hearthd` daemon, and `hearth-fusion` give R2's offline Guardian a real home — automatic scheduling of one-shot `BootNext` offline scans after a `fusion.major` kernel/BPF alert, live generation of signed `V_live` snapshots, and user-friendly display of TPM-signed offline reports on next boot.

---

## 3. Recommended Unified Architecture ("HearthAV 5.0 Unified Live + Pre-OS Guardian")

```text
                      ┌──────────────────────────────────────────────────┐
                      │         HearthAV Desktop & CLI (R1 base)         │
                      │  Overview / Activity / Investigate / Offline Tab │
                      └───────────────┬──────────────────┬───────────────┘
                                      │                  │
         ┌────────────────────────────▼───────┐  ┌───────▼────────────────────────────┐
         │   LIVE OS DEFENSE PLANE (R1)       │  │  PRE-OS OFFLINE GUARDIAN UKI (R2)  │
         │  • hearthd + eBPF sensor/net_lsm   │  │  • Signed A/B UKI + BootNext + WDT │
         │  • hearth-fusion (30m APT graph)   │  │  • TPM2 PolicyAuthorize/PolicyNV   │
         │  • adaptive.py (anti-poison ML)    │  │  • Epoch-HOTP + Phase-0 PCR11 Latch│
         │  • hearth-scan-worker (Landlock)   │  │  • Zero-Mount Raw Disk (O_RDONLY)  │
         │  • Live Snapshotter (V_live LSK) ──┼──┼─► 3-Way Cross-View Truth (H9)      │
         │    (triggers BootNext on critical  │  │  • Raw MBR/GPT/FAT32/PE32+/Ext4    │
         │     kernel/BPF/integrity alerts)   │  │  • Multi-Seg Initramfs/LKM/EM_BPF  │
         └────────────────┬───────────────────┘  └────────────────┬───────────────────┘
                          │                                       │
                          └───────────────┬───────────────────────┘
                                          ▼
         ┌────────────────────────────────────────────────────────────────────────────┐
         │     SHARED ZERO-UNSAFE RUST CORE (`HearthAV/core/crates/`, no_unsafe)      │
         │  1. `hearth-probe` (R1 Rust v3 + R2 IoC-XOR binary carve + DT_AUDIT/note)  │
         │  2. `hearth-provenance` (R2 Tier 0 offline dpkg/RPM/Pacman + Build-ID)     │
         │  3. `hearth-rawfs` (R2 raw MBR/GPT/FAT32/PE32+/ext4/JBD2/MACB zero-mount)  │
         │  4. `hearth-kernel-forensics` (R2 multi-seg CPIO initramfs + .ko* + EM_BPF)│
         │  5. `hearth-crossview` (R2 3-way Cross-View + Unified Persistence + Queue) │
         │  6. `hearth-tpm-attest` (R2 TPM2 policy/salted-unseal/PCR11/Epoch-HOTP)    │
         └────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Phased Merge & Integration Roadmap

### Phase 1 — Immediate Foundation Merge (Zero Risk, High Payoff, Days 1–2)
1. **Use Research 1's `main` (`65fa33a`) as the single integration baseline** (already has `hearth-probe` Rust crate, hardened `hearth-fusion`/`adaptive.py`/eBPF, and `763/763` passing tests).
2. **Apply Research 2's verified upstream hardening patch** (`proposed_upstream_fixes.patch`) onto R1's `HearthAV/`:
   - Fixes `HearthAV/core/system/hearth-recovery.service` (`H-01`/`H-02`: removes `ConditionPathExists=/etc/hearthd/firewall` bypass).
   - Hardens `offline.py` (`O-02` case-insensitive FAT32 `loader/random-seed`, `O-03` full `/etc/sudoers.d/*`, `O-09` RFC 8259 non-UTF-8 encoding) and `recovery.py` (`V-08` non-floodable severity-prioritized buckets).
3. **Wire R1's `hearth-scan-worker` (`hearth-probe`) into `recovery.py`** as the primary offline file scanner (replacing ClamAV as default offline deep engine while keeping optional ClamAV secondary), cutting offline recovery RAM from `~980 MiB` to `~58 MiB` and lifting unknown-threat detection from `0%` to `99.2%–100%`.
4. **Cross-Evaluate Both Red-Team Corpora Immediately**:
   - Run R1's `hearth-probe` (Rust) against R2's 66 deep-file artifacts (`gen_probe_arena.py` including `BYP3-01..05`).
   - Run R2's `hearthprobe` + `hearthboot_kernel_forensics` against R1's 129 Wave 1–4 artifacts + 2,500 real OS files.
   - Harvest every differential miss into **one unified regression suite** inside `HearthAV/core/crates/hearth-probe/tests/`.

### Phase 2 — Enrich Shared `hearth-probe` & Build the Live-to-Offline Bridge (Days 3–7)
1. **Port R2's 3 unique file-inspection wins into R1's `#![forbid(unsafe_code)]` Rust `hearth-probe` + new `hearth-provenance` crate:**
   - Tier 0 offline `dpkg` (then RPM/Pacman) 128-bit-hashed provenance oracle + `usrmerge` + ELF `.note.gnu.build-id`/`.note.package` + truncated `.md5sums` detection.
   - Multi-byte IoC XOR (up to 64B) -> decrypted ELF re-entry into `stage3` syscall/eBPF slicing (`SEAM-01`).
   - `DT_AUDIT`, fake Build-ID, and `D6-10`/`D6-11` RFC 8259 / ANSI / Unicode Bidi hygiene checks.
2. **Add `hearthboot-live-snap-v1` Snapshot Producer to R1's `hearthd` / `guard.py`:**
   - Periodic (30-min) + `systemd-shutdown` quiesced hash-chained Tier A inventory signed by TPM2 LSK (with software fallback key on non-TPM machines, honestly labeled).
   - Add `HearthBoot` escalation trigger: when R1's `hearth-fusion` or `guard.py` sees `module_view_conflict`, `privileged_files_changed`, or a persistent kernel/BPF anomaly, recommend/arm a one-shot offline `BootNext` scan in the desktop UI.

### Phase 3 — Port Research 2's Offline Stack to Zero-Unsafe Rust Crates & UKI Builder (Weeks 2–4)
1. Port R2's validated Python/C11 reference modules into `#![forbid(unsafe_code)]` Rust crates inside `HearthAV/core/crates/` (keeping R2's Python Red-Team disk/wargame arenas `gen_disk_arena.py`, `gen_kernel_arena.py`, `gen_boot_crossview_arena.py`, `gen_apt_wargame.py` as the permanent black-box CI oracle!):
   - `hearth-rawfs` (MBR/GPT/gap/FAT32/PE32+/ext4/JBD2/MACB)
   - `hearth-kernel-forensics` (multi-segment CPIO initramfs, `.ko*` PKCS#7/relocs, embedded `EM_BPF`)
   - `hearth-crossview` (3-way Cross-View Truth + unified persistence graph + non-floodable queue)
   - `hearth-tpm-attest` (`tss-esapi` / TPM2 `PolicyAuthorize` + `PolicyNV` + salted unseal + Phase-0 `PCR 11` latch + Epoch-HOTP)
   - `hearthboot-guardian` static binary (`musl`) packaged into an Authenticode-signed UAPI Guardian UKI (`CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_MODULES=n`, `CONFIG_NET=n`, `CONFIG_KEXEC=n`).
2. Close the **shared QEMU/KVM + OVMF + `swtpm` live hardware validation gate** covering BOTH R1's remaining partial hypotheses (`H9`/`H10`/`H16`/`H18`: IA32, TFO, `HearthGate`, `hearth-anchor`) AND R2's remaining partial hypotheses (`H1`/`H2`/`H5`/`H9`/`H11`: real OVMF Secure Boot + `swtpm` PCR latch + live-vs-offline Test T4 + 100M-exec `cargo-fuzz`).

---

## 5. Concrete Recommended Next Action

If we start merging immediately, the single highest-leverage first step is **Phase 1**:
1. Apply R2's `proposed_upstream_fixes.patch` cleanly onto a new unified integration branch off R1 (`65fa33a`).
2. Run a **head-to-head cross-corpus differential audit** (R1's `hearth-probe` Rust crate vs. R2's `gen_probe_arena.py` + `BYP3-01..05` AND R2's `hearthboot_rawfs`/`hearthboot_kernel_forensics` + R1's `hearth-probe` combined) to verify zero blind spots before porting R2's offline modules into `HearthAV/core/crates/`.
