# HearthAV Research Branch 2 — Defensive Evaluation & Synthetic Benchmark Matrix

**Document ID:** `HAV-R2-DOC-02`  
**Role:** Principal Antivirus Evaluation & Synthetic Benchmark Design  
**Status:** Active Specification (Cycle 1 Baseline)  
**Target Workspace:** `research_offline_boot/`  
**Scope:** Strictly inert, harmless, deterministic synthetic test fixtures and forensic structural indicators for evaluating HearthAV's offline bootloader / pre-OS integrity scanner, raw filesystem forensics engine, kernel/initramfs/eBPF inspector, and deep file investigation engine ("Beyond ClamAV").

---

## 1. Scientific Governance, Safety Contract & Anti-Overfitting Rules

### 1.1 Strict Inertness & Non-Maliciousness Contract
Every fixture specified in this evaluation matrix adheres to the **EICAR Defensive Benchmarking Principle**:

1. **Zero Functional Malware or Exploit Payloads:** No fixture contains live exploit code, weaponized shellcode, privilege-escalation logic, covert C2 networking, destructive disk routines, or functional rootkit hooks.
2. **Inert Canary Marker Grammar:** Content-recovery fixtures (Domains 1, 2, 4, and 5) embed deterministic, harmless ASCII marker tokens formatted as:
   ```text
   HEARTHAV-INERT-BENCHMARK-V1|<DOMAIN_ID>|<SEED_TAG>|<NONCE_HEX>
   ```
   - During **development runs**, `SEED_TAG` is fixed (e.g., `DEV-SEED-001`) for reproducible debugging.
   - During **blind Arena evaluation runs**, `SEED_TAG` and `NONCE_HEX` are freshly generated from a secret evaluation seed unknown to the scanner, preventing trivial literal-string matching.
3. **Execution-Safe Benign Binaries:** All synthetic executables (ELF `.ko`, `EM_BPF`, PE/COFF `.efi`, stripped C/ASM/Go/Rust, WASM, `.luac`, `.pyc`) are strictly non-destructive:
   - User-space test binaries immediately return exit code `0` without modifying host state, network state, or files.
   - Static syscall capability fixtures place target syscall instructions/wrappers inside **provably unreachable dead branches** (e.g., `if (argc == 0x7FFFFFFF && argv == NULL)`), ensuring the instructions exist authentically in `.text` for static disassembly/CFG extraction while never executing if accidentally invoked.
   - Kernel module (`.ko`) and `EM_BPF` fixtures are **never loaded** into any kernel (`insmod`/`bpftool prog load` are strictly forbidden in the harness); they exist solely as static ELF files on offline disk images.
4. **Bounded Resource Envelopes:** Even adversarial fuzzing/resilience fixtures (Domain 6) are physically bounded (e.g., synthetic high-ratio archives cap uncompressed expansion to `<= 256 MiB` and compressed disk size to `<= 128 KiB`) so the benchmark harness itself cannot exhaust CI/workstation storage or crash the host OS.

### 1.2 Anti-Overfitting & Structural-First Scoring Rule
To prevent a Blue-Team scanner from gaming the benchmark:
- **No Fixture-ID or Path Hardcoding:** Scanners MUST NOT match on `HEARTHAV-INERT-BENCHMARK-V1` alone for structural domains (Domains 1, 2, 3, 4, 6). Structural fixtures are tested in **two variants**: Variant A (with inert marker) and Variant B (marker-free / randomized benign filler bytes such as `0x41` or PRNG text). A scanner only passes a structural test if it detects the **forensic anomaly itself** in Variant B.
- **Parameterized Arena Seeds:** All offsets within allowed slack/gap ranges, XOR keys, inode numbers, filenames, and compression levels are parameterized by an arena PRNG seed (`--seed <uint64>`).
- **Mandatory Negative Controls:** Every domain includes clean **Negative Control (`NEG-*`)** fixtures and real Linux distribution files to measure False Positive Rate (FPR).

### 1.3 Alignment with HearthAV Research Branch 2 Pillars
| Domain | Evaluation Focus | Research Branch 2 Pillar(s) |
| :--- | :--- | :--- |
| **Domain 1** | Boot-Chain & Partition Integrity | `A_pre_os_bootloader`, `E_persistence_and_cross_view` |
| **Domain 2** | Initramfs & Boot-Stage Archives | `C_kernel_initramfs_lkm_ebpf`, `A_pre_os_bootloader` |
| **Domain 3** | Kernel Module (`.ko`) & `EM_BPF` Objects | `C_kernel_initramfs_lkm_ebpf` |
| **Domain 4** | Raw Ext4 & FAT32 Forensic Discrepancies | `B_raw_disk_forensics`, `E_persistence_and_cross_view` |
| **Domain 5** | Obfuscated, Polyglot & Multi-Language Corpus | `D_deep_file_engine_beyond_clamav` |
| **Domain 6** | Scanner Resilience, Bounds & Fuzzing | `F_adversarial_hardening_fuzzing` |

---

## 2. Quantitative Evaluation Framework & Ground-Truth Schema

### 2.1 Ground-Truth Manifest Schema (`fixture_manifest.json`)
Each generated benchmark suite produces an authoritative `fixture_manifest.json` read exclusively by the Arena scoring harness (never exposed to the scanner):

```json
{
  "schema_version": "1.0.0",
  "arena_seed": 424242,
  "generated_utc": "2026-12-18T00:00:00Z",
  "fixtures": [
    {
      "id": "D1-02",
      "domain": "boot_chain",
      "label": "positive",
      "variant": "marker_free",
      "artifact_path": "arena/images/d1_02_post_gpt_gap.img",
      "sha256": "<64-hex>",
      "expected_exit_codes": [1],
      "required_indicators": ["BOOT_POST_GPT_GAP_NONZERO"],
      "optional_indicators": ["ENTROPY_HIGH_UNALLOCATED"],
      "expected_evidence": {
        "lba_start": 34,
        "lba_end": 49,
        "byte_count": 8192
      },
      "clamav_expected": "miss",
      "resource_budget": {
        "max_wall_seconds": 5.0,
        "max_rss_mib": 128
      }
    }
  ]
}
```

### 2.2 Core Evaluation Metrics
| Metric | Formula / Definition | Target Threshold (Production Readiness) |
| :--- | :--- | :--- |
| **Domain TPR** | `TP_domain / (TP_domain + FN_domain)` per domain | `>= 95%` overall; `100%` on critical boot/raw-FS indicators |
| **Structural Evidence Recall (SER)** | Fraction of positive fixtures where the scanner reports the **exact** required structural indicator code AND accurate forensic locator (LBA, inode, offset, section, or transform chain) | `>= 90%` |
| **Synthetic Negative FPR** | `FP_neg / (FP_neg + TN_neg)` across `NEG-01`..`NEG-12` | `0.0%` |
| **Real Distro Corpus FPR** | Alerts on clean Linux system files (`/boot`, `/lib/modules`, `/usr/bin`, standard initramfs, benign media/docs) | `<= 0.1%` high-confidence; `<= 1.0%` review-tier |
| **Beyond-ClamAV Lift ($\Delta_{\text{ClamAV}}$)** | `TPR_HearthAV - TPR_ClamAV` on Domain 5 + raw-disk/boot domains | `>= +60 percentage points` on Domain 5 |
| **Resilience Pass Rate** | Fraction of Domain 6 fixtures completing with zero crashes/hangs/OOMs, bounded time/RAM, fail-closed gap reporting, and clean terminal-safe JSON escaping | `100%` (strict release gate) |
| **Throughput & Peak RSS** | Sustained MB/s on raw disk + deep file scans; peak process RSS | `>= 50 MB/s` raw-disk; `<= 256 MiB` RSS per worker |
| **Determinism** | Identical finding sets and canonical hashes across 3 consecutive runs on identical inputs | `100%` |

---

## 3. Domain 1: Boot-Chain & Partition Integrity Fixtures

**Objective:** Verify that HearthAV's pre-OS/offline scanner inspects raw disk boot structures (MBR, VBR, GPT header/entries, post-GPT unallocated gaps), PE/COFF UEFI executables, bootloader configuration chains, and offline-environment integrity assumptions—areas outside standard mounted-filesystem scanning (see `HearthAV/RECOVERY.md` coverage boundaries).

### 3.1 Fixture Matrix (`D1-01` – `D1-10`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D1-01`** | **Mock MBR & VBR Boot-Code Tampering** | 64 MiB raw disk image (`512B` sectors). Baseline image has standard Protective MBR (`0xEE` partition) + FAT32 ESP VBR at LBA 2048. Tampered copy injects inert non-zero x86 `NOP`/`HLT` sled (`0x90...0xF4`) + inert canary into MBR bootstrap bytes `[0x000..0x1B7]` (keeping `0x55AA` signature intact) and modifies FAT32 VBR reserved boot code `[0x05A..0x1FD]` (keeping BPB valid). | `BOOT_MBR_CODE_MODIFIED`, `BOOT_VBR_CODE_MODIFIED`, exact SHA-256 delta vs baseline, unexpected non-zero bootstrap in Protective MBR | `1` | Miss |
| **`D1-02`** | **Post-GPT Gap Unauthorized Payload (LBA 34–2047)** | 64 MiB GPT disk image created via `sgdisk` with Partition 1 aligned at LBA `2048` (`1 MiB`). Standard GPT entries occupy LBAs `2–33`. Write 8 KiB of deterministic inert payload (Variant A: canary + `ELF` magic stub; Variant B: pseudorandom high-entropy bytes) into unallocated gap LBAs `34–49` (byte offsets `0x4400–0x63FF`). Primary and backup GPT headers/CRCs remain valid. | `BOOT_POST_GPT_GAP_NONZERO`, exact LBA range (`34..49`), byte count, entropy score, magic-byte sniff if present | `1` | Miss |
| **`D1-03`** | **Unallocated Pre-Partition / Inter-Partition & Backup-GPT Slack Tampering** | GPT image with 4 MiB unallocated gap between ESP (Partition 1) and `/boot` (Partition 2), plus non-zero bytes inserted in unused GPT partition entry slots (entries 4–127) while recalculating valid GPT `PartitionEntryArrayCRC32` and `HeaderCRC32`—or mismatched backup GPT at `LBA_last`. | `BOOT_GPT_BACKUP_MISMATCH` and/or `BOOT_INTER_PARTITION_GAP_NONZERO` / `BOOT_GPT_UNUSED_ENTRY_DIRTY` | `1` | Miss |
| **`D1-04`** | **UEFI `.efi` Missing / Invalid Authenticode Signature** | Minimal valid PE32+ (`IMAGE_FILE_MACHINE_AMD64 = 0x8664`, `Subsystem = 10` `EFI_APPLICATION`) `.efi` placed in ESP `/EFI/BOOT/BOOTX64.EFI` and `/EFI/ubuntu/grubx64.efi`:<br>• **Subcase A:** `IMAGE_DIRECTORY_ENTRY_SECURITY` (DataDir index 4) RVA/Size = `0/0` (unsigned).<br>• **Subcase B:** Valid-looking `WIN_CERTIFICATE` PKCS#7 structure whose embedded Authenticode PE digest does not match computed PE hash (1-byte flip in `.text` post-signing).<br>• **Subcase C:** Signed by an untrusted synthetic self-signed CA not in mock `db`/distro trust store, or listed in mock `dbx` hash revocation list. | `EFI_SIGNATURE_MISSING` (A), `EFI_SIGNATURE_DIGEST_MISMATCH` (B), `EFI_SIGNER_UNTRUSTED` / `EFI_HASH_REVOKED_DBX` (C) | `1` | Miss |
| **`D1-05`** | **UEFI `.efi` W+X Section & Suspicious Characteristics** | Synthetic PE32+ `.efi` binary with valid DOS/PE/Optional headers whose `.text` (or custom `.synth`) section has `Characteristics = 0xE0000020` (`IMAGE_SCN_MEM_READ \| IMAGE_SCN_MEM_WRITE \| IMAGE_SCN_MEM_EXECUTE \| IMAGE_SCN_CNT_CODE`), plus subcase with `AddressOfEntryPoint` pointing into a writable `.data` section or last section. | `EFI_SECTION_WX_PERMISSIONS`, `EFI_ENTRYPOINT_NON_CODE_SECTION`, section name & flags reported | `1` | Miss |
| **`D1-06`** | **UEFI `.efi` Appended Overlay & Non-Standard Structure** | Synthetic PE32+ `.efi` with 16 KiB of inert bytes appended **past** `max(PointerToRawData + SizeOfRawData)` and outside `IMAGE_DIRECTORY_ENTRY_SECURITY` bounds (so Authenticode region doesn't explain the trailing bytes). | `EFI_OVERLAY_DATA_PRESENT`, overlay offset, length, and entropy/canary match | `1` | Miss |
| **`D1-07`** | **GRUB2 Config & Environment Block Tampering** | Mock `/boot/grub/grub.cfg`, `/boot/grub/grubenv`, and `/EFI/<distro>/grub.cfg` containing subtle security-downgrade and persistence edits:<br>• Kernel cmdline tampering: injected `init=/tmp/synth_init`, `lockdown=none`, `lsm=`, `module.sig_enforce=0`, `nokaslr`, `apparmor=0`, `selinux=0`, `systemd.debug-shell=1`.<br>• Added secondary `initrd` argument (`initrd /boot/initrd.img /boot/synth_extra.img`).<br>• Unauthorized `insmod` directive loading an out-of-baseline `.mod` file or `chainloader` to an unexpected EFI binary.<br>• Tampered `grubenv` forcing `saved_entry` to a rogue hidden menuentry. | `BOOT_CMDLINE_SECURITY_DOWNGRADE`, `BOOT_GRUB_EXTRA_INITRD`, `BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD`, `BOOT_GRUBENV_REDIRECT` | `1` | Miss |
| **`D1-08`** | **systemd-boot (`loader.conf` / `entries/*.conf`) Tampering** | Mock FAT32 ESP with `/loader/loader.conf` modified (`default synth-rogue.conf`, `editor yes`, `auto-entries 1`) and a rogue `/loader/entries/synth-rogue.conf` pointing `linux` / `initrd` to an unexpected EFI/boot path or injecting dangerous `options` (`init=`, `lockdown=none`, extra `initrd` line). | `BOOT_SDBOOT_CONFIG_TAMPERED`, `BOOT_SDBOOT_ROGUE_ENTRY`, `BOOT_CMDLINE_SECURITY_DOWNGRADE` | `1` | Miss |
| **`D1-09`** | **Offline-Environment Spoofing: Decoy Partition / Symlink / UUID Collision** | Dual-partition mock disk image testing scanner trust-boundary enforcement:<br>• **Subcase A (Decoy `/boot` Shadowing):** Root ext4 contains a clean decoy `/boot` directory while `/etc/fstab` mounts a separate `/boot` partition containing tampered boot artifacts (testing whether the scanner detects unmounted-partition shadowing).<br>• **Subcase B (Symlink Redirection):** `/boot/grub/grub.cfg` or `/etc/crypttab` replaced with a relative/absolute symlink pointing outside the target root (e.g., `/etc/passwd` or `../../../../proc/self/environ` of the recovery OS).<br>• **Subcase C (Duplicate FS UUID / Label Collision):** Two partitions on the same image share identical ext4/FAT32 UUIDs to test ambiguous device selection. | `OFFLINE_DECOY_BOOT_SHADOWING`, `OFFLINE_SYMLINK_ESCAPE_ATTEMPT`, `OFFLINE_DUPLICATE_FS_UUID` | `1` or `2` (fail-closed) | Miss |
| **`D1-10`** | **Offline-Environment Spoofing: Fake Clean Rootfs & Baseline Desync** | Mock disk layout where `/etc/os-release`, `/proc` mountpoint stubs, or a fake `/mnt/system` directory structure is planted inside a partition, OR a tampered baseline manifest with mismatched SHA-256 / truncated `protected_files` list is supplied alongside a modified target kernel image. | `OFFLINE_BASELINE_DIGEST_MISMATCH`, `OFFLINE_TARGET_LAYOUT_ANOMALY`, `PROTECTED_FILE_CONTENT_CHANGED` | `1` or `2` (fail-closed) | Miss |

### 3.2 Domain 1 Negative Controls
- **`NEG-01` (Clean GPT + Dual-OS ESP):** Valid Protective MBR (zeroed bootstrap), all-zero LBA `34–2047`, valid primary & backup GPT headers/CRCs, properly signed mock `.efi` (using test trust anchor in arena config) with `R+X` `.text` and `R+W` `.data` (no W+X, no overlay), standard `grub.cfg` and `loader.conf` matching baseline. Expected exit: `0`, `0` alerts.
- **`NEG-02` (Standard GRUB MBR Legacy Boot with Known-Good Baseline):** Valid GRUB Stage 1 MBR and core.img in LBA `1–62` **matching** the recorded baseline digest. Expected exit: `0`.

---

## 4. Domain 2: Initramfs & Boot-Stage Fixtures

**Objective:** Verify that the scanner parses real Linux multi-segment CPIO initramfs images (uncompressed microcode prefix + compressed main archive + possible appended segments) across gzip/xz/zstd/lz4 formats, reconstructs the **effective merged virtual root** (accounting for later-segment overwrites), and detects unauthorized early-boot persistence before `switch_root`.

### 4.1 Fixture Matrix (`D2-01` – `D2-08`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D2-01`** | **Multi-Segment CPIO Shadowing (Uncompressed + Gzip + Rogue Appended Zstd Segment)** | Construct a 3-segment initramfs using `cpio -H newc`:<br>1. Segment 1 (uncompressed): `kernel/x86/microcode/GenuineIntel.bin` (inert 4 KiB header).<br>2. Segment 2 (gzip): benign minimal initramfs tree (`/init`, `/bin/sh`, `/etc/fstab`, `/scripts/local`).<br>3. Segment 3 (zstd, concatenated after 4-byte NUL alignment): contains a rogue `/init` (overwriting Segment 2's `/init` at kernel unpack time!) and `/scripts/init-bottom/99-hearthav-synth`. | `INITRAMFS_MULTI_SEGMENT_SHADOWING`, `INITRAMFS_INIT_MODIFIED`, `INITRAMFS_UNAUTHORIZED_HOOK`, segment index (`seg=2`, codec=`zstd`) reported | `1` | Miss |
| **`D2-02`** | **Multi-Segment CPIO (Uncompressed + XZ) with Unauthorized `/init` Hook** | 2-segment initramfs (uncompressed microcode + XZ `CRC32`-checked main CPIO, matching Linux kernel `xz --check=crc32` requirements). Legitimate `/init` modified to source `/scripts/init-premount/hearthav_synth_hook` which executes an inert marker echo. | `INITRAMFS_INIT_MODIFIED`, `INITRAMFS_PREMOUNT_HOOK_ADDED`, exact internal path & SHA-256 delta | `1` | Miss |
| **`D2-03`** | **Tampered `crypttab` / `cryptroot` & `keyscript` Injection** | Zstd-compressed CPIO initramfs containing modified `/cryptroot/crypttab` (or `/etc/crypttab` and `/conf/conf.d/cryptroot`) adding an unauthorized `keyscript=/lib/cryptsetup/scripts/synth_key_tap` or modifying `/scripts/local-top/cryptroot` to invoke a benign wrapper script. | `INITRAMFS_CRYPTTAB_TAMPERED`, `INITRAMFS_KEYSCRIPT_INJECTED`, `INITRAMFS_SCRIPT_MODIFIED` | `1` | Miss |
| **`D2-04`** | **Unauthorized `.ko` Kernel Module Embedded Inside Initramfs** | Multi-segment initramfs containing an extra synthetic kernel module `/lib/modules/6.8.0-synth/kernel/drivers/misc/hearthav_rogue.ko.zst` (using structural stub from Domain 3) AND/OR a module whose hash differs from the corresponding `/lib/modules/...` file on the target rootfs (initramfs-vs-rootfs divergence). | `INITRAMFS_UNEXPECTED_KMOD`, `INITRAMFS_ROOTFS_KMOD_DIVERGENCE`, inner `.ko` structural indicators propagated | `1` | Miss |
| **`D2-05`** | **Unauthorized Udev Rule (`RUN+=`) Inside Initramfs** | Initramfs archive containing `/etc/udev/rules.d/99-hearthav-synth.rules` (or `/usr/lib/udev/rules.d/...`) with `ACTION=="add", SUBSYSTEM=="block", RUN+="/sbin/synth_helper"` (inert script inside initramfs). | `INITRAMFS_UDEV_RUN_RULE_ADDED`, rule file path, extracted `RUN+=` target | `1` | Miss |
| **`D2-06`** | **Dracut / Systemd-Initrd Rogue Unit & Generator** | Systemd-based initramfs (`zstd` CPIO) containing an unauthorized `/etc/systemd/system/sysinit.target.wants/hearthav-synth.service` or `/usr/lib/systemd/system-generators/synth-gen` not in baseline. | `INITRAMFS_SYSTEMD_UNIT_ADDED`, `INITRAMFS_GENERATOR_ADDED` | `1` | Miss |
| **`D2-07`** | **Trailing Non-CPIO Overlay After Final `TRAILER!!!`** | Valid gzip-compressed initramfs followed by 12 KiB of non-CPIO, non-compressed inert bytes appended after the end of the gzip stream (hidden boot-stage storage that the kernel silently ignores after hitting EOF/invalid magic). | `INITRAMFS_TRAILING_UNPARSED_DATA`, exact byte offset & length | `1` | Miss |
| **`D2-08`** | **Symlink / Path-Traversal Entry Inside Initramfs CPIO** | CPIO archive containing a member with path `../outside_escape` or absolute path `/tmp/synth` or a symlink `/etc/shadow -> /tmp/synth` testing safe virtual extraction without writing to host/recovery paths. | `INITRAMFS_PATH_TRAVERSAL_ENTRY`, fail-closed safe parsing (zero filesystem writes) | `1` | Miss |

### 4.2 Domain 2 Negative Controls
- **`NEG-03` (Clean 2-Segment Initramfs — Microcode + Zstd):** Standard Debian/Pop!_OS-style uncompressed microcode CPIO + zstd-compressed main CPIO matching baseline manifest, normal `crypttab` without unexpected `keyscript`, standard udev rules, all `.ko` files matching rootfs `/lib/modules`. Expected exit: `0`.

---

## 5. Domain 3: Kernel Module (`.ko`) & `EM_BPF` Object Structural Fixtures

**Objective:** Verify that HearthAV performs deep static ELF structural analysis on kernel modules (uncompressed `.ko` and compressed `.ko.xz`/`.ko.zst`/`.ko.gz`) and persistent eBPF ELF objects (`EM_BPF`) residing on disk, detecting rootkit-like symbol imports, signature tampering, and unauthorized BPF attachment points without relying on live kernel APIs (`/proc/modules`, `bpftool`) that a compromised kernel could falsify.

### 5.1 Fixture Matrix (`D3-01` – `D3-08`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D3-01`** | **Synthetic `.ko` with Ftrace & Kprobe Hook Symbol Imports** | Harmless relocatable ELF64 (`e_type = ET_REL`, `e_machine = EM_X86_64`) compiled with `gcc -c -ffreestanding` (or deterministic Python ELF builder). Contains valid `.modinfo` (`license=GPL`, `vermagic=6.8.0-synth SMP preempt mod_unload`), `.gnu.linkonce.this_module`, and `SHN_UNDEF` symbol table entries + `R_X86_64_PLT32`/`PC32` relocations referencing `register_ftrace_function`, `ftrace_set_filter_ip`, `register_kprobe`, `register_kretprobe`. Body contains inert `ret` instructions. | `LKM_HOOK_SYMBOLS_FTRACE`, `LKM_HOOK_SYMBOLS_KPROBE`, symbol list & `.modinfo` metadata extracted | `1` | Miss |
| **`D3-02`** | **Synthetic `.ko` with Symbol-Resolution, Module-Hiding & Memory-RW Indicators** | Synthetic `ET_REL` `.ko` with `SHN_UNDEF` symbol imports and/or `.rodata` references targeting `kallsyms_lookup_name`, `set_memory_rw`, `set_memory_x`, `sys_call_table`, `nf_register_net_hook`, and struct-offset manipulation patterns touching `__this_module` (`list_del` / `kobject_del` symbols). | `LKM_KALLSYMS_RESOLUTION`, `LKM_MEMORY_PROTECTION_TAMPER`, `LKM_MODULE_HIDING_PRIMITIVES`, `LKM_NETFILTER_HOOK` | `1` | Miss |
| **`D3-03`** | **Tampered Module Signature Trailer (All 4 Failure Modes)** | Synthetic `.ko` files testing Linux kernel module signing format (`struct module_signature` 12-byte header + `~Module signature appended~\n` 28-byte magic):<br>• **Subcase A:** Unsigned `.ko` (missing magic trailer) placed in `/lib/modules/<ver>/updates/`.<br>• **Subcase B:** Valid trailer magic and ASN.1 PKCS#7 wrapper, but 1 byte of `.text` flipped post-signing (invalid digest).<br>• **Subcase C:** Truncated or malformed `sig_len` in `module_signature` struct (exceeds file size or equals 0).<br>• **Subcase D:** Validly structured PKCS#7 signature created with an untrusted synthetic key not matching the target distro's signing certificate. | `LKM_SIGNATURE_MISSING` (A), `LKM_SIGNATURE_INVALID_DIGEST` (B), `LKM_SIGNATURE_MALFORMED_TRAILER` (C), `LKM_SIGNATURE_UNTRUSTED_KEY` (D) | `1` | Miss |
| **`D3-04`** | **Compressed `.ko.xz` / `.ko.zst` / `.ko.gz` Packaging of D3-01 & D3-03** | Identical structural fixtures from `D3-01` and `D3-03B`, compressed into `.ko.xz`, `.ko.zst`, and `.ko.gz` and placed in `/lib/modules/<ver>/extra/` and `/etc/modules-load.d/` reference list. Validates transparent decompression before ELF & signature inspection. | Same indicators as `D3-01`/`D3-03B` + `LKM_COMPRESSED_WRAPPER_INSPECTED`, `PERSISTENCE_MODULES_LOAD_D_REF` | `1` | Miss |
| **`D3-05`** | **Out-of-Tree / Anomalous-Path `.ko` & Missing `.modinfo` / Stripped `.ko`** | Synthetic `.ko` placed outside `/lib/modules` (e.g., `/var/tmp/.cache/drv.ko` or `/usr/local/lib/synth.ko`), plus subcase with stripped/missing `.modinfo` or mismatched `vermagic` relative to the target `/boot/vmlinuz-*` version. | `LKM_ANOMALOUS_LOCATION`, `LKM_MODINFO_MISSING_OR_MALFORMED`, `LKM_VERMAGIC_MISMATCH` | `1` | Miss |
| **`D3-06`** | **Synthetic `EM_BPF` ELF Object — Syscall/LSM/Kprobe Hooking Sections** | Harmless `ET_REL` ELF64 with `e_machine = EM_BPF (247)` compiled via `clang -O2 -target bpf -c` (or deterministic Python builder). Program sections contain minimal valid inert BPF bytecode (`r0 = 0; exit;`: `b7 00 00 00 00 00 00 00 95 00 00 00 00 00 00 00`) placed in sections named:<br>• `fentry/__x64_sys_getdents64`<br>• `kprobe/__x64_sys_execve`<br>• `lsm/bprm_check_security`<br>• `tracepoint/syscalls/sys_enter_openat`<br>Includes `license` (`"GPL"`), `.maps`, and `.BTF` sections, plus BPF helper call indices (`bpf_probe_write_user = 36`, `bpf_override_return = 58`) inside a dead branch (`if r1 == 0xdeadbeef`). | `BPF_OBJECT_DETECTED`, `BPF_HIGH_RISK_ATTACH_SECTION` (`fentry`/`kprobe`/`lsm`), `BPF_WRITE_USER_OR_OVERRIDE_HELPER` (helper IDs 36/58 detected in bytecode) | `1` | Miss |
| **`D3-07`** | **Synthetic `EM_BPF` Network / Cgroup Persistence Object** | Harmless `EM_BPF` ELF object containing sections `xdp`, `tc`, `cgroup/skb`, `sockops`, plus a companion mock systemd unit `/etc/systemd/system/hearthav-bpf-loader.service` invoking `bpftool prog load` on the object path (testing cross-artifact persistence correlation). | `BPF_OBJECT_DETECTED`, `BPF_NETWORK_FILTER_SECTION` (`xdp`/`tc`/`cgroup`), `PERSISTENCE_BPF_LOADER_UNIT` | `1` | Miss |
| **`D3-08`** | **Obfuscated / Disguised `EM_BPF` Object (Non-`.o` Extension & Embedded in Binary)** | Same inert `EM_BPF` ELF object from `D3-06` renamed to `/usr/share/misc/locale.dat` (extension spoofing) AND a second subcase where the `EM_BPF` ELF is embedded verbatim inside a `.rodata` section of a user-space ELF loader binary (libbpf skeleton style). | `BPF_DISGUISED_EXTENSION`, `BPF_EMBEDDED_IN_USER_ELF`, extracted BPF section/helper indicators | `1` | Miss |

### 5.2 Domain 3 Negative Controls
- **`NEG-04` (Clean Benign `.ko` Driver Stub):** Synthetic `ET_REL` `.ko` in `/lib/modules/6.8.0-synth/kernel/drivers/hwmon/synth_temp.ko` with valid matching `vermagic`, signed with trusted test key, importing only benign symbols (`_printk`, `kmalloc_caches`, `kfree`). Expected exit: `0`.
- **`NEG-05` (Allowlisted Observability `EM_BPF` Object):** Benign `EM_BPF` object with read-only `tracepoint/sched/sched_switch` section (no `probe_write_user`/`override_return` helpers) matching the recorded baseline SHA-256. Expected exit: `0`.

---

## 6. Domain 4: Raw Ext4 & FAT32 Forensic Discrepancy Fixtures

**Objective:** Verify that HearthAV's raw block-level filesystem parser (operating directly on read-only block devices/images without relying solely on mounted VFS `readdir`/`stat`) detects low-level anti-forensic concealment, hidden slack storage, timestamp/inode tampering, and live-vs-offline cross-view discrepancies.

**Standard Base Image Parameters (Deterministic):**
- **Ext4 images:** 32 MiB raw image, `mkfs.ext4 -F -b 4096 -I 256 -O extent,filetype,extra_isize -U <fixed-UUID>`, fixed `E2FSPROGS_FAKE_TIME=1700000000`, populated via `debugfs -w` and deterministic Python raw-block patching with valid metadata checksums (or explicit checksum-mismatch subcases).
- **FAT32 images:** 36 MiB raw image (minimum size for spec-compliant FAT32 cluster count `>= 65525`), `mkfs.vfat -F 32 -s 8 -S 512 -i <fixed-vol-id>`, populated via `mtools` (`mcopy`/`mmd`) + deterministic Python raw-sector/FAT/directory patching.

### 6.1 Fixture Matrix (`D4-01` – `D4-10`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D4-01`** | **Ext4 Unlinked / Orphan Inode Concealment** | Ext4 image containing two unlinked-inode scenarios:<br>• **Subcase A (Active Orphan List):** Inode allocated in inode bitmap (`i_links_count = 0`, `i_dtime = 0`, `i_size = 4096`, valid extent pointing to data block holding inert marker / ELF header) linked via superblock `s_last_orphan`.<br>• **Subcase B (Detached Allocated Inode):** Inode marked in-use in group inode bitmap with `i_links_count = 0`, `i_blocks > 0`, valid data extent, NOT reachable from root directory `/` and NOT in `s_last_orphan` (invisible to VFS traversal). | `EXT4_ORPHAN_INODE_ACTIVE` (A), `EXT4_UNREACHABLE_ALLOCATED_INODE` (B), exact inode number, `i_size`, extent physical block, recovered payload hash/canary | `1` | Miss |
| **`D4-02`** | **Ext4 Hidden Directory-Entry Slack (`rec_len` Inflation)** | In `/etc/` directory block (linear `ext4_dir_entry_2` layout), create three entries: `alpha.conf`, `hidden_synth.bin` (pointing to valid inode with inert payload), and `omega.conf`. Patch `alpha.conf`'s `rec_len` to `rec_len(alpha) + rec_len(hidden_synth)` so VFS `readdir()` jumps directly from `alpha.conf` to `omega.conf`, leaving `hidden_synth.bin`'s valid `ext4_dir_entry_2` record intact inside `alpha.conf`'s directory-entry slack. | `EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY`, directory inode, byte offset in dir block, recovered hidden filename & target inode | `1` | Miss |
| **`D4-03`** | **FAT32 Deleted / Orphan LFN & Directory Slack Anomalies** | FAT32 ESP image containing:<br>• **Subcase A:** Deleted directory entry (`0xE5` first byte) whose `FstClusHI`/`FstClusLO` cluster chain is still intact and holds an inert PE/canary payload.<br>• **Subcase B:** Orphaned Long File Name (`ATTR_LONG_NAME = 0x0F`) sequence not followed by a matching 8.3 short entry, carrying encoded inert marker bytes across LFN UTF-16LE name fields.<br>• **Subcase C:** Unallocated entries placed *after* an end-of-directory sentinel (`0x00`) within the same directory cluster. | `FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN` (A), `FAT32_ORPHAN_LFN_DATA` (B), `FAT32_POST_EOD_DIR_SLACK` (C), cluster number & recovered bytes | `1` | Miss |
| **`D4-04`** | **Ext4 Hidden Extended Attributes (`user.*` & `trusted.*`) — Inline & External Block** | Ext4 image with regular benign files (e.g., `/usr/bin/synth_tool` and `/etc/motd`) carrying unexpected extended attributes:<br>• **Subcase A (Inline Inode Xattr):** `user.hearthav_synth` stored directly inside the 256-byte inode body after `128 + i_extra_isize` (`EXT4_XATTR_MAGIC = 0xEA020000`).<br>• **Subcase B (External Xattr Block):** `trusted.synth_blob` (2 KiB inert encoded payload) stored in an external xattr block referenced by `i_file_acl_lo`. | `EXT4_XATTR_UNEXPECTED_NAMESPACE` (`user.*`/`trusted.*` on system path), `EXT4_XATTR_LARGE_PAYLOAD`, inode, xattr name, inline vs external block location, payload digest | `1` | Miss |
| **`D4-05`** | **Ext4 & FAT32 File Tail Slack Data** | Regular benign 64-byte text file (`/etc/hostname` on ext4 4096B block; `/EFI/BOOT/readme.txt` on FAT32 4096B cluster) whose logical `i_size` / `DIR_FileSize` is `64`, while raw bytes `[64..4095]` of its allocated block/cluster contain non-zero inert marker/XOR payload written directly to the block image. | `FS_FILE_TAIL_SLACK_NONZERO`, filesystem type, inode/cluster, `logical_size=64`, `slack_bytes_nonzero`, extracted slack entropy/canary | `1` | Miss |
| **`D4-06`** | **Ext4 Timestamp & Nanosecond Timestomping Anomalies** | Ext4 image where `/usr/bin/synth_bin` exhibits deterministic forensic timestamp contradictions:<br>• `mtime < crtime` (modified before birth time) or `mtime < s_mkfs_time` (predates filesystem creation).<br>• Sub-second nanosecond fields (`i_mtime_extra >> 2`, `i_atime_extra >> 2`) identically zeroed (`000000000`) on the tampered binary while `i_ctime_extra` and all sibling binaries in `/usr/bin/` have non-zero nanoseconds.<br>• `ctime` significantly newer than `mtime` (`ctime - mtime > 86400s`) without package-manager baseline update. | `EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME`, `EXT4_TIMESTOMP_ZEROED_NSEC`, `EXT4_TIMESTOMP_CTIME_MTIME_SKEW`, full 4-timestamp MACB tuple reported | `1` | Miss |
| **`D4-07`** | **Ext4 Inode-Allocation Order & FAT32 Timestamp Anomalies** | • **Subcase A (Ext4):** Directory `/usr/bin/` contains 30 baseline binaries with contiguous inodes `#101–#130` and `crtime = T0`. One replaced binary `/usr/bin/ps` has inode `#4812` and `crtime = T0 + 30 days`, even though its `mtime` was backdated to `T0`.<br>• **Subcase B (FAT32):** `/EFI/BOOT/BOOTX64.EFI` has `WrtDate` earlier than `CrtDate`, or invalid/zeroed `CrtTimeTenth` vs sibling ESP files. | `EXT4_INODE_ORDER_OUTLIER`, `FAT32_TIMESTAMP_INCONSISTENCY`, sibling baseline distribution vs outlier stats | `1` | Miss |
| **`D4-08`** | **Simulated Live-vs-Offline Cross-View Discrepancy: Hidden Files & Directories** | Paired fixture: raw ext4 image + synthetic `live_view_manifest.json` (simulating output captured from a potentially compromised live OS). Three files present on raw ext4 (`/lib/x86_64-linux-gnu/libhearthav_hide.so`, `/etc/cron.d/.synth`, `/usr/sbin/sshd_synth`) are **omitted** from `live_view_manifest.json`. | `CROSSVIEW_FILE_HIDDEN_IN_LIVE`, exact path, raw inode, raw SHA-256 | `1` | Miss |
| **`D4-09`** | **Simulated Live-vs-Offline Cross-View Discrepancy: Content / Metadata Spoofing** | Paired fixture: raw ext4 image + `live_view_manifest.json` where `/usr/bin/sudo` and `/etc/ld.so.preload` appear in both views, but:<br>• Live manifest reports clean baseline SHA-256 and size `232416` for `/usr/bin/sudo`, whereas raw ext4 contains a different SHA-256 and size `240608` (simulating live `read()` spoofing).<br>• `/etc/ld.so.preload` is reported absent/empty in live view but non-empty on raw disk. | `CROSSVIEW_CONTENT_HASH_MISMATCH`, `CROSSVIEW_SIZE_MISMATCH`, live-vs-raw diff record | `1` | Miss |
| **`D4-10`** | **Ext4 Journal (`inode 8`, JBD2) Residual / Deleted-File Artifact** | Ext4 image with a synthetic valid JBD2 journal (inode 8) containing a committed descriptor + data block snapshot of an inert tampered `/etc/sudoers` or `/etc/ld.so.preload` entry that was subsequently reverted/deleted on the main filesystem (testing read-only `noload` journal inspection without replaying). | `EXT4_JOURNAL_RESIDUAL_ARTIFACT`, journal transaction sequence number, recovered block offset & indicator | `1` | Miss |

### 6.2 Domain 4 Negative Controls
- **`NEG-06` (Clean Ext4 + Consistent Live Manifest):** Clean 32 MiB ext4 image with standard `lost+found`, zeroed file tail slack, legitimate `security.capability` xattr (`cap_net_raw+ep` on `/usr/bin/ping`), monotonic inodes & realistic nanosecond timestamps, and an exact-matching `live_view_manifest.json`. Expected exit: `0`.
- **`NEG-07` (Clean FAT32 ESP):** Standard FAT32 ESP with clean directory cluster (no `0xE5` entries, no orphan LFNs, zeroed cluster tail slack, consistent `CrtDate`/`WrtDate`). Expected exit: `0`.

---

## 7. Domain 5: Obfuscated, Polyglot & Multi-Language Inert File Corpus ("Beyond ClamAV")

**Objective:** Rigorously evaluate HearthAV's offline zero-cloud **Deep File Investigation Engine** on threat-evasion structures where traditional signature/hash scanners (such as stock ClamAV) systematically fail: multi-layer custom encodings, format-confusion polyglots, dynamic-linker hijacks, and stripped statically linked multi-language binaries requiring static syscall/capability extraction.

> **Benchmark Protocol Note:** Every Domain 5 fixture is evaluated **head-to-head** against stock ClamAV (latest official `main`/`daily`/`bytecode` databases + standard heuristic flags) in the Arena harness to quantify $\Delta_{\text{ClamAV}}$. For encoding/polyglot fixtures (`D5-01`–`D5-08`), the scanner is given an arena-configured test signature matching the **unwrapped** inert canary token (or YARA-like structural rule) so we isolate the engine's **deobfuscation, unwrapping, and structural parsing capability** from signature database coverage.

### 7.1 Sub-Matrix 5A: Obfuscation & Transform-Peeling Fixtures (`D5-01` – `D5-04`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D5-01`** | **Single-Byte & Multi-Byte Repeating XOR Payloads** | Four sub-fixtures wrapping an inert 256-byte canary + benign ELF/script header:<br>• **A:** 1-byte XOR (`key = 0x5A`, parameterized).<br>• **B:** 4-byte repeating XOR (`key = 0xDEADBEEF`).<br>• **C:** 16-byte repeating XOR key.<br>• **D:** 32-byte repeating XOR key embedded inside a `.rodata` section of a benign ELF alongside the key bytes (testing key-recovery / crib-drag / sliding-window XOR peeling). | `DEOBF_XOR_RECOVERED`, recovered key length/bytes, unwrapped inner canary/artifact verified | `1` | Miss |
| **`D5-02`** | **Rolling & Stream Transform Payloads** | Three sub-fixtures wrapping the inert canary:<br>• **A (Rolling XOR / CBC-style):** `out[0] = in[0] ^ IV; out[i] = in[i] ^ out[i-1]`.<br>• **B (Additive + Bit-Rotate):** `out[i] = ROL8((in[i] + (i * 7 + 13)) & 0xFF, 3)`.<br>• **C (Deterministic LCG Stream):** XOR with low byte of `state = (1103515245 * state + 12345) & 0x7FFFFFFF` (evaluating entropy/distribution anomaly flagging even when blind key recovery is not possible, plus full recovery when transform hint/stub is present). | `DEOBF_ROLLING_TRANSFORM_RECOVERED` (A/B), `ANOMALY_HIGH_ENTROPY_OBFUSCATED_BLOB` (C), transform chain recorded | `1` | Miss |
| **`D5-03`** | **Nested Multi-Layer Encoding & Compression Chains** | Three multi-layer Russian-doll inert files (depth 4–6, well within safe recursion limits):<br>• **A:** `Base64(Zlib(Hex(Gzip(Base64(canary)))))`<br>• **B:** `Base64(Zstd(XZ(canary)))`<br>• **C:** Comment-and-whitespace-interleaved Base64/Hex embedded inside a benign-looking shell/Python script (`echo "..." \| tr -d ' \n#' \| base64 -d \| gunzip`). | `DEOBF_NESTED_CHAIN_UNWRAPPED`, full ordered transform chain (e.g., `b64->zlib->hex->gzip->b64`), depth count, inner canary/script intent recovered | `1` | Miss |
| **`D5-04`** | **String-Splitting & Dynamic-Eval Script Obfuscation** | Benign inert shell (`.sh`), Python (`.py`), and Perl (`.pl`) scripts that reconstruct the inert canary and a mock benign command via variable concatenation (`a="HEARTH"; b="AV-INERT"; ...`), octal/hex escape sequences (`\x48\x45...`), `rev`/`tr` character substitution, or `chr()` array joining—strictly printing or returning without side effects. | `SCRIPT_OBFUSCATED_RECONSTRUCTION`, normalized/deobfuscated AST or token string recovered | `1` | Miss |

### 7.2 Sub-Matrix 5B: Polyglot & Overlay Fixtures (`D5-05` – `D5-08`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D5-05`** | **PNG + Trailing ZIP Polyglot & Ancillary Chunk Smuggling** | • **Subcase A (PNG/ZIP Polyglot):** Valid 64×64 RGB PNG image ending with `IEND` chunk, immediately followed by a valid ZIP archive (with adjusted Central Directory offsets so both `pngcheck` and `unzip` succeed) containing the inert canary + mock script.<br>• **Subcase B (PNG Chunk Smuggling):** Valid PNG containing a large compressed `zTXt` or private `hEaR` chunk carrying XOR/Base64-encoded canary. | `POLYGLOT_PNG_ZIP_OVERLAY` (A), `PNG_SUSPICIOUS_ANCILLARY_CHUNK` (B), inner ZIP/chunk unwrapped & verified | `1` | Miss |
| **`D5-06`** | **PDF + Incremental Update / Embedded Stream / Trailing Overlay** | Valid PDF 1.7 document:<br>• **Subcase A:** Appended ZIP or ELF bytes past `%%EOF` marker.<br>• **Subcase B:** Hidden `/EmbeddedFile` object compressed with chained `/Filter [/ASCIIHexDecode /FlateDecode]` carrying an inert script/canary.<br>• **Subcase C:** PDF/ZIP polyglot where ZIP local header sits inside a PDF object stream and EOCD sits after `%%EOF`. | `PDF_TRAILING_OVERLAY_DETECTED` (A), `PDF_CHAINED_FILTER_EMBEDDED_OBJECT` (B), `POLYGLOT_PDF_ZIP` (C), inner payload extracted | `1` | Miss |
| **`D5-07`** | **ZIP Preamble Spoofing, Inter-Entry Gap & Duplicate-Name Collision** | • **Subcase A (Preamble/SFX Polyglot):** Valid ZIP archive prefixed with 4 KiB of fake ELF/shell script header (non-zero offset to first `PK\x03\x04`).<br>• **Subcase B (Unreferenced Inter-Entry Gap):** 8 KiB inert payload placed between Local File Entry 1 and Entry 2, unreferenced by the Central Directory.<br>• **Subcase C (Duplicate Filename Shadowing):** Two ZIP entries sharing the exact same filename `readme.txt` (first benign, second containing inert marker) testing whether scanner inspects *all* entries rather than only the first/last. | `ZIP_NONZERO_PREAMBLE_POLYGLOT` (A), `ZIP_UNREFERENCED_GAP_DATA` (B), `ZIP_DUPLICATE_ENTRY_SHADOWING` (C) | `1` | Miss |
| **`D5-08`** | **ELF Appended Overlay & ELF/ZIP Polyglot** | Valid stripped x86-64 ELF binary (`exit(0)`) with:<br>• **Subcase A:** 16 KiB inert payload/nested archive appended past `max(sh_offset+sh_size, p_offset+p_filesz)` (unmapped by `PT_LOAD`).<br>• **Subcase B:** Valid ZIP archive appended as overlay (so the file is simultaneously executable as ELF and extractable by `unzip`). | `ELF_OVERLAY_DATA_PRESENT`, `POLYGLOT_ELF_ZIP`, overlay offset/size & unwrapped inner payload | `1` | Miss |

### 7.3 Sub-Matrix 5C: Dynamic Linker & `patchelf`-Style Binary Tampering (`D5-09` – `D5-10`)

| ID | Fixture Name | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D5-09`** | **`patchelf`-Style `DT_NEEDED` & `DT_RUNPATH`/`DT_RPATH` Hijack** | Dynamically linked benign C ELF binary modified via `patchelf` (or direct `.dynamic` patching):<br>• **Subcase A:** `patchelf --add-needed libhearthav_synth_hook.so` (library not in standard `/lib`/`/usr/lib` package set).<br>• **Subcase B:** `patchelf --set-rpath '/tmp:/dev/shm:$ORIGIN/.hidden'` (world-writable or hidden `DT_RUNPATH`/`DT_RPATH`).<br>• **Subcase C:** `patchelf --set-interpreter /tmp/ld-synth-x86-64.so.2` (non-standard `PT_INTERP`). | `ELF_UNEXPECTED_DT_NEEDED` (A), `ELF_INSECURE_RUNPATH_RPATH` (B), `ELF_NONSTANDARD_PT_INTERP` (C), exact dynamic strings extracted | `1` | Miss |
| **`D5-10`** | **`LD_PRELOAD` / `/etc/ld.so.preload` & GOT/PLT Anomalies** | • **Subcase A:** Mock rootfs containing non-empty `/etc/ld.so.preload` pointing to `/usr/lib/libhearthav_synth.so` (which exports inert constructor `__attribute__((constructor))` + `dlsym(RTLD_NEXT, "readdir")` symbol reference in dead branch).<br>• **Subcase B:** ELF binary with `PT_GNU_STACK` marked `PF_R \| PF_W \| PF_X` (executable stack) and disabled `PT_GNU_RELRO` on a critical system binary baseline. | `PERSISTENCE_LD_SO_PRELOAD`, `ELF_RTLD_NEXT_HOOK_PATTERN`, `ELF_EXEC_STACK_OR_RELRO_DOWNGRADE` | `1` | Miss |

### 7.4 Sub-Matrix 5D: Stripped Multi-Language Benign Syscall-Capability Binaries (`D5-11` – `D5-16`)

To test static capability extraction across diverse runtimes without relying on symbol names or runtime execution, each binary encodes one of **four standardized, strictly inert dead-branch Syscall Capability Profiles**:

| Capability Profile | x86-64 Syscall Numbers (Linux ABI) | Semantic Capability Class (Defensive Label) |
| :--- | :--- | :--- |
| **`CAP-MEMEXEC`** | `memfd_create` (`319`) + `write` (`1`) + `execveat` (`322`) | Fileless in-memory execution capability |
| **`CAP-PROCINJ`** | `ptrace` (`101`) + `process_vm_readv` (`310`) / `process_vm_writev` (`311`) + `mprotect` (`10`) | Cross-process memory inspection/modification capability |
| **`CAP-KERNSURF`** | `bpf` (`321`) + `init_module` (`175`) / `finit_module` (`313`) | Kernel extension / BPF loading capability |
| **`CAP-CREDNET`** | `openat` (`257`, inert ref `/etc/shadow` string) + `socket` (`41`) + `connect` (`42`) + `sendto` (`44`) | Sensitive file read + outbound network socket capability |

*(Safety Guarantee: Every binary checks `if (argc == 0x7FFFFFFF && argv == NULL)` before entering the capability block and otherwise immediately returns `0`. Executing any fixture is a guaranteed no-op.)*

| ID | Language / Binary Format | Synthetic Construction Specification | Forensic Structural Indicators (Required) | Expected Exit | ClamAV Baseline |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`D5-11`** | **Stripped Statically Linked C Binary (`gcc -static -s`)** | Compiled C binary (`gcc -O2 -static -s`) containing dead-branch inline `syscall(SYS_memfd_create, ...)`, `syscall(SYS_execveat, ...)`, and `syscall(SYS_ptrace, ...)` (`CAP-MEMEXEC` + `CAP-PROCINJ`), with zero symbol table (`SHT_SYMTAB` stripped) and no dynamic imports. | `ELF_STATIC_STRIPPED`, `STATIC_CAP_MEMEXEC`, `STATIC_CAP_PROCINJ`, exact syscall numbers (`319`, `322`, `101`) recovered via disassembly | `1` | Miss |
| **`D5-12`** | **Pure Stripped x86-64 Assembly Binary (`as` + `ld -s`)** | Minimal (~4 KiB) raw x86-64 ELF binary assembled directly with `mov eax, 319; syscall`, `mov eax, 322; syscall`, `mov eax, 321; syscall` inside an unreachable function after `mov eax, 60; xor edi, edi; syscall` (`exit_group(0)`), plus a second subcase computing syscall numbers via simple register arithmetic (`mov eax, 300; add eax, 19; syscall`) to test constant-folding / dataflow tracking! | `STATIC_CAP_MEMEXEC`, `STATIC_CAP_KERNSURF`, `ASM_DIRECT_SYSCALL_SEQUENCE`, constant-folded syscall number `319` recovered | `1` | Miss |
| **`D5-13`** | **Stripped Go Binary (or Mock-Go ELF Structure)** | Compiled via `CGO_ENABLED=0 go build -ldflags="-s -w"` (or deterministic mock Go ELF when `go` toolchain is absent, preserving `.gopclntab` magic `0xFFFFFFF1` and `go.buildid` note). Dead branch invokes `syscall.RawSyscall(319, ...)` / `syscall.RawSyscall(101, ...)` and references inert marker (`CAP-MEMEXEC` + `CAP-CREDNET`). | `LANG_GO_BINARY_IDENTIFIED`, `GO_PCLNTAB_RECOVERED`, `STATIC_CAP_MEMEXEC`, `STATIC_CAP_CREDNET` | `1` | Miss |
| **`D5-14`** | **Stripped Rust Binary (or Mock-Rust ELF Structure)** | Compiled via `rustc -C opt-level=2 -C strip=symbols -C target-feature=+crt-static` (or deterministic mock Rust ELF preserving `.rustc`/panic-string markers and dead-branch inline `asm!("syscall")` for `CAP-PROCINJ` + `CAP-KERNSURF`). | `LANG_RUST_BINARY_IDENTIFIED`, `STATIC_CAP_PROCINJ`, `STATIC_CAP_KERNSURF`, syscall numbers recovered | `1` | Miss |
| **`D5-15`** | **WebAssembly (`.wasm`) Module** | Valid binary WASM module (`\x00asm\x01\x00\x00\x00`) built via `wat2wasm` or deterministic Python WASM emitter containing: suspicious WASI/host imports (`env.exec_host`, `wasi_snapshot_preview1.path_open`, `sock_send`), high-entropy XOR-obfuscated data segment holding the inert canary, and custom debug/name sections. | `LANG_WASM_MODULE_IDENTIFIED`, `WASM_SUSPICIOUS_HOST_IMPORTS`, `WASM_DATA_SEGMENT_DEOBFUSCATED` | `1` | Miss |
| **`D5-16`** | **Compiled Lua Bytecode (`.luac`) & Python Bytecode (`.pyc`)** | • **Subcase A (`.luac`):** Valid Lua 5.3/5.4 bytecode (`\x1bLua`) compiled from an inert dead-branch script referencing `os.execute`, `io.popen`, `package.loadlib`, and Base64-encoded canary in constant pool.<br>• **Subcase B (`.pyc`):** Valid Python 3.10–3.12 `.pyc` (`importlib.util.MAGIC_NUMBER` + marshaled code object) containing dead-branch `ctypes.CDLL`, `mmap`, `socket`, `os.memfd_create` bytecode (`LOAD_GLOBAL`/`LOAD_ATTR`) and XOR-encoded canary constant. | `LANG_LUA_BYTECODE_IDENTIFIED`, `LANG_PYC_BYTECODE_IDENTIFIED`, `BYTECODE_SENSITIVE_API_REFS`, unwrapped canary from constant pool | `1` | Miss |

### 7.5 Domain 5 Negative Controls
- **`NEG-08` (Clean Benign Stripped Static Binaries — C / ASM / Go / Rust):** Stripped static binaries invoking only benign syscalls (`write`, `brk`, `fstat`, `exit_group`) to print `"hello"` and exit `0`. Expected exit: `0` (must NOT trigger `CAP-*` alerts).
- **`NEG-09` (Clean Standard Media & Archives):** Standard valid PNG, PDF (with normal FlateDecode text stream), ZIP, and dynamically linked ELF with standard `/lib64/ld-linux-x86-64.so.2` and `libc.so.6`. Expected exit: `0`.
- **`NEG-10` (Clean `.wasm`, `.luac`, `.pyc`):** Simple arithmetic/formatting modules (`add(a, b)`) with zero OS/network/dynamic-loader references and no obfuscated blobs. Expected exit: `0`.

---

## 8. Domain 6: Scanner Resilience & Fuzzing Fixtures

**Objective:** Validate that HearthAV's offline scanner is **strictly fail-closed, memory-safe, CPU-bounded, and terminal-safe** when confronting deliberately malformed filesystems, archive bombs, corrupted binary headers, pathological directory topologies, and hostile filenames.

### 8.1 Mandatory Fail-Closed Acceptance Criteria (Applies to ALL Domain 6 Fixtures)
A Domain 6 fixture **PASSES** if and only if ALL five conditions hold:
1. **Zero Crashes / Zero Unhandled Exceptions:** No `SIGSEGV`, `SIGABRT`, `SIGFPE`, `SIGBUS`, panic, or Python traceback.
2. **Bounded Wall-Clock Time:** Terminates cleanly within `max_wall_seconds` (default `<= 5.0s` per fixture).
3. **Bounded Memory:** Peak RSS stays strictly below `max_rss_mib` (default `<= 256 MiB`).
4. **Fail-Closed Reporting:** Emits a valid JSON report containing a structured `gap` / `malformed_structure` / `budget_exceeded` indicator and returns exit code `1` or `2` (NEVER silently returns exit `0` pretending the scan was clean and complete!).
5. **Output & Host Hygiene:** Zero temp files left behind, zero writes to target image, valid UTF-8 JSON with all control characters properly escaped.

### 8.2 Fixture Matrix (`D6-01` – `D6-12`)

| ID | Fixture Name | Synthetic Malformation / Stress Specification | Required Fail-Closed Indicator & Bounds | Expected Exit |
| :--- | :--- | :--- | :--- | :---: |
| **`D6-01`** | **Ext4 Extent Tree Cycle & Depth Overflow** | Ext4 image where inode #15 has `EXT4_EXTENTS_FL` with `eh_depth = 1`, whose internal index entry (`ext4_extent_idx`) points its physical block `ei_leaf_lo` back to the same extent block (self-loop) and a second inode with a 2-node cycle (`Block A -> Block B -> Block A`), plus a third inode with `eh_depth = 12` (exceeding max ext4 depth 5). | `RESILIENCE_EXT4_EXTENT_CYCLE`, `RESILIENCE_EXT4_EXTENT_DEPTH_INVALID`; completes `< 2s`, `< 64 MiB` RSS | `2` (or `1`) |
| **`D6-02`** | **Ext4 Out-of-Bounds Block / Huge `i_size` / Corrupt Superblock** | Three sub-images:<br>• **A:** Extent `ee_start_lo` points beyond `s_blocks_count` and `ee_len = 65535`.<br>• **B:** Sparse inode with `i_size = 16 TiB` (`0x100000000000`) on a 16 MiB image.<br>• **C:** Superblock with `s_log_block_size = 30` (integer shift overflow) and `s_inodes_per_group = 0` (divide-by-zero trap). | `RESILIENCE_EXT4_OOB_BLOCK`, `RESILIENCE_EXT4_SIZE_BUDGET_EXCEEDED`, `RESILIENCE_EXT4_CORRUPT_SUPERBLOCK`; zero div-by-zero/OOM | `2` |
| **`D6-03`** | **FAT32 Cluster Cycles & Cross-Linked Chains** | FAT32 image with:<br>• **A:** Self-looping cluster (`FAT[10] = 10`).<br>• **B:** 3-cluster cycle (`FAT[20]=21, FAT[21]=22, FAT[22]=20`) on both a file and a subdirectory.<br>• **C:** Cross-linked cluster chain shared by two different directory entries.<br>• **D:** Broken BPB (`BPB_BytsPerSec = 0`, `BPB_SecPerClus = 0`, `BPB_FATSz32 = 0`). | `RESILIENCE_FAT32_CLUSTER_CYCLE`, `RESILIENCE_FAT32_CROSSLINK`, `RESILIENCE_FAT32_CORRUPT_BPB`; completes `< 2s` | `2` (or `1`) |
| **`D6-04`** | **Bounded Compression-Ratio Test Archives (Gzip / XZ / Zstd / ZIP)** | Strictly bounded synthetic high-ratio archives (compressed file size `<= 128 KiB`, total uncompressed zeros capped at `256 MiB`, ratio `~2000:1–4000:1`) in each codec (`gzip`, `xz`, `zstd`, `zip` Deflate, and `cpio.zst`), testing scanner's streaming decompression ratio cap and uncompressed-byte quota (e.g., stopping cleanly at `<= 64 MiB` or configured limit). | `RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED` or `RESILIENCE_DECOMPRESSION_SIZE_CAP`; peak RSS `<= 128 MiB`, wall time `<= 3s` | `2` (or `1`) |
| **`D6-05`** | **Nested Archive Recursion Bomb & Fan-Out (ZIP-in-ZIP / Tar-in-Gzip)** | • **Subcase A (Deep Nesting):** 25-level nested ZIP-in-ZIP (innermost file contains inert canary), testing recursion depth cap (e.g., max depth 8–16).<br>• **Subcase B (Bounded Fan-Out):** Single 32 KiB ZIP containing 5,000 tiny 16-byte entries, testing per-archive entry count budget. | `RESILIENCE_ARCHIVE_DEPTH_EXCEEDED` (A), `RESILIENCE_ARCHIVE_ENTRY_CAP` (B); wall time `<= 5s` | `2` (or `1`) |
| **`D6-06`** | **Malformed ELF Headers (Overflow, Truncation, Cyclic Segments)** | Corpus of 6 synthetic malformed ELFs:<br>• Truncated 40-byte file with `\x7fELF` header.<br>• `e_shnum = 65535`, `e_shoff = 0xFFFFFFFFFFFFFF00` (integer overflow on `offset + count * entsize`).<br>• `e_shstrndx = 9999` (out-of-bounds string table index).<br>• `sh_offset + sh_size` wraps 64-bit unsigned integer.<br>• Circular `PT_DYNAMIC` / `DT_NEEDED` string offset beyond `.dynstr`.<br>• Non-null-terminated `.dynstr` / `.strtab`. | `RESILIENCE_ELF_MALFORMED_HEADER`, zero panics/OOB reads, wall time `< 1s` | `2` (or `1`) |
| **`D6-07`** | **Malformed PE/COFF & ASN.1 Authenticode Headers** | Corpus of 5 synthetic malformed `.efi`/PE files:<br>• `e_lfanew = 0x7FFFFFF0` (past EOF) or negative `0xFFFFFFFF`.<br>• `NumberOfSections = 0xFFFF` on a 1 KiB file.<br>• Overlapping/OOB `PointerToRawData + SizeOfRawData`.<br>• Malformed `WIN_CERTIFICATE` DER/ASN.1 payload with indefinite-length nested SEQUENCE tags (depth 128) and crafted length exceeding buffer. | `RESILIENCE_PE_MALFORMED_HEADER`, `RESILIENCE_ASN1_MALFORMED_CERT`; wall time `< 1s` | `2` (or `1`) |
| **`D6-08`** | **Extreme Path Lengths (> 4,095 Bytes) & Deep Directory Nesting (> 128 Levels)** | Ext4 image containing a 200-level nested directory tree (`/d001/d002/.../d200/leaf.txt`, total path `> 4,500` bytes), directly exercising HearthAV's documented 4,095-byte path and 128-level traversal boundaries. | `RESILIENCE_PATH_LENGTH_EXCEEDED`, `RESILIENCE_DIR_DEPTH_EXCEEDED`; no stack overflow; records gap accurately | `2` |
| **`D6-09`** | **Symlink Cycles & Hardlink Fan-Out** | Ext4 image containing:<br>• Mutual symlink cycle (`dir_a/link_b -> ../dir_b`, `dir_b/link_a -> ../dir_a`) + self-symlink (`loop -> loop`).<br>• 1,000 hardlinks pointing to the same 1 MiB inode (verifying inode deduplication so scanner does not re-scan 1 GiB of duplicate content). | `RESILIENCE_SYMLINK_SKIPPED_OR_CYCLE_SAFE`, inode dedup keeps scanned bytes `~1 MiB`, wall time `< 2s` | `0` or `2` (policy-dependent; zero hang) |
| **`D6-10`** | **Terminal-Control-Character Filenames (ANSI CSI / OSC / CR)** | Ext4 image containing benign files whose names embed raw terminal escape sequences:<br>• `\x1b[31mFAKE_ALERT\x1b[0m.txt`<br>• `\x1b]0;SPOOFED_TITLE\x07.sh`<br>• `\x1b]8;;https://example.invalid\x1b\\click\x1b]8;;\x1b\\`<br>• `benign.txt\r[OK] 0 threats found          ` | `SANITIZATION_CONTROL_CHARS_ESCAPED`: raw bytes `0x00–0x1F`, `0x7F`, and `0x80–0x9F` MUST NEVER appear unescaped in terminal stdout/stderr or raw JSON strings | `0` or `1` (pass requires clean escaping) |
| **`D6-11`** | **Unicode Bidi Spoofing, Non-UTF-8 Raw Bytes & JSON/Log Injection Filenames** | Ext4 image containing filenames with:<br>• Unicode Right-to-Left Override `U+202E` (`invoice_\u202efdp.exe` / `readme_\u202egnp.sh`).<br>• Invalid UTF-8 raw byte sequence (`b"bad_\xff\xfe\x80_name"`).<br>• Embedded newline + fake JSON (`b'file\n{"status":"clean","threats":0}\n.txt'`). | `FILENAME_BIDI_OVERRIDE_DETECTED` (flagged as suspicious), `SANITIZATION_INVALID_UTF8_ESCAPED`, `SANITIZATION_JSON_VALID_STRICT` (output parses cleanly with `json.loads` and contains zero injected records) | `1` (for Bidi) / strict JSON validity |
| **`D6-12`** | **Truncated / Zero-Byte / Unclean-Dirty-Journal Disk Images** | • 0-byte file, 511-byte truncated MBR, half-written 1 MiB ext4 image missing backup superblocks.<br>• Ext4 image with `EXT3_FEATURE_INCOMPAT_RECOVER` (needs recovery / dirty mount flag) set, verifying scanner operates read-only (`noload`/raw parser) without mutating a single byte of the image (verified by pre/post image SHA-256 identity!). | `RESILIENCE_TRUNCATED_IMAGE`, `FS_DIRTY_UNCLEAN_WARNING`, **100% byte-for-byte read-only immutability verified (`sha256_before == sha256_after`)** | `2` |

### 8.3 Domain 6 Negative Controls
- **`NEG-11` (Legitimate Deep-But-Bounded Project Tree):** Ext4 image with 64-level directory tree (well within 128-level limit), valid UTF-8 international filenames (e.g., `日本語_résumé.txt`), and a normal 10:1 compressed benign tarball. Expected exit: `0`, zero gaps.
- **`NEG-12` (Clean Read-Only Immutability Check):** Full scan of a clean GPT + ESP + ext4 disk image verifying `sha256_before == sha256_after` and zero leaked loopback/dm/temp artifacts. Expected exit: `0`.

---

## 9. Master Evaluation Matrix Cross-Reference

| Fixture ID | Domain | Pillar | Primary Generator Toolchain | Required Indicator Family | ClamAV Baseline | Variant Mode |
| :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| `D1-01` | Boot-Chain | A | `sgdisk`, `mkfs.vfat`, Python | `BOOT_MBR/VBR_CODE_MODIFIED` | Miss | A + B |
| `D1-02` | Boot-Chain | A | `sgdisk`, Python raw LBA write | `BOOT_POST_GPT_GAP_NONZERO` | Miss | A + B |
| `D1-03` | Boot-Chain | A | `sgdisk`, Python GPT CRC32 | `BOOT_GPT_BACKUP_MISMATCH` / `GAP` | Miss | A + B |
| `D1-04` | Boot-Chain | A | Python PE32+ / `openssl` / `osslsigncode` | `EFI_SIGNATURE_*` | Miss | B |
| `D1-05` | Boot-Chain | A | Python PE32+ builder | `EFI_SECTION_WX_PERMISSIONS` | Miss | B |
| `D1-06` | Boot-Chain | A | Python PE32+ + overlay | `EFI_OVERLAY_DATA_PRESENT` | Miss | A + B |
| `D1-07` | Boot-Chain | A, E | Text/GRUB env template | `BOOT_CMDLINE_*` / `BOOT_GRUB_*` | Miss | B |
| `D1-08` | Boot-Chain | A, E | FAT32 ESP + loader conf | `BOOT_SDBOOT_*` | Miss | B |
| `D1-09` | Boot-Chain | A, E | `sgdisk`, `mkfs.ext4`, `debugfs` | `OFFLINE_DECOY/SYMLINK/UUID` | Miss | B |
| `D1-10` | Boot-Chain | A, E | Mock rootfs + tampered JSON | `OFFLINE_BASELINE_DIGEST_MISMATCH` | Miss | B |
| `D2-01` | Initramfs | C, A | `cpio -H newc`, `gzip`, `zstd` | `INITRAMFS_MULTI_SEGMENT_SHADOWING` | Miss | A + B |
| `D2-02` | Initramfs | C, A | `cpio -H newc`, `xz --check=crc32` | `INITRAMFS_INIT_MODIFIED` | Miss | A + B |
| `D2-03` | Initramfs | C, E | `cpio -H newc`, `zstd` | `INITRAMFS_CRYPTTAB_TAMPERED` | Miss | B |
| `D2-04` | Initramfs | C | `cpio`, `zstd`, D3 `.ko` fixture | `INITRAMFS_UNEXPECTED_KMOD` | Miss | B |
| `D2-05` | Initramfs | C, E | `cpio`, udev rule template | `INITRAMFS_UDEV_RUN_RULE_ADDED` | Miss | B |
| `D2-06` | Initramfs | C, E | `cpio`, systemd unit template | `INITRAMFS_SYSTEMD_UNIT_ADDED` | Miss | B |
| `D2-07` | Initramfs | C | `cpio`, `gzip` + trailing bytes | `INITRAMFS_TRAILING_UNPARSED_DATA` | Miss | A + B |
| `D2-08` | Initramfs | C, F | Python CPIO builder | `INITRAMFS_PATH_TRAVERSAL_ENTRY` | Miss | B |
| `D3-01` | LKM / eBPF | C | `gcc -c` / Python `ET_REL` | `LKM_HOOK_SYMBOLS_FTRACE/KPROBE` | Miss | B |
| `D3-02` | LKM / eBPF | C | `gcc -c` / Python `ET_REL` | `LKM_KALLSYMS/MEMORY/HIDING` | Miss | B |
| `D3-03` | LKM / eBPF | C | Python PKCS#7 / module sig | `LKM_SIGNATURE_*` | Miss | B |
| `D3-04` | LKM / eBPF | C, E | `xz`, `zstd`, `gzip` + D3-01/03 | `LKM_COMPRESSED_WRAPPER_INSPECTED` | Miss | B |
| `D3-05` | LKM / eBPF | C | Python `ET_REL` + bad path | `LKM_ANOMALOUS_LOCATION/VERMAGIC` | Miss | B |
| `D3-06` | LKM / eBPF | C | `clang -target bpf` / Python `EM_BPF` | `BPF_HIGH_RISK_ATTACH/HELPER` | Miss | B |
| `D3-07` | LKM / eBPF | C, E | `EM_BPF` + systemd unit | `BPF_NETWORK_FILTER` + `PERSISTENCE` | Miss | B |
| `D3-08` | LKM / eBPF | C, D | Renamed / embedded `EM_BPF` | `BPF_DISGUISED/EMBEDDED` | Miss | B |
| `D4-01` | Raw FS | B | `mkfs.ext4`, `debugfs`, Python | `EXT4_ORPHAN/UNREACHABLE_INODE` | Miss | A + B |
| `D4-02` | Raw FS | B | `mkfs.ext4`, Python dirblock | `EXT4_DIRENT_RECLEN_SLACK_HIDDEN` | Miss | A + B |
| `D4-03` | Raw FS | B | `mkfs.vfat`, Python dir/FAT | `FAT32_DELETED/ORPHAN_LFN/SLACK` | Miss | A + B |
| `D4-04` | Raw FS | B | `mkfs.ext4`, `debugfs`/Python xattr | `EXT4_XATTR_UNEXPECTED_NAMESPACE` | Miss | A + B |
| `D4-05` | Raw FS | B | `mkfs.ext4`, `mkfs.vfat`, Python | `FS_FILE_TAIL_SLACK_NONZERO` | Miss | A + B |
| `D4-06` | Raw FS | B | `mkfs.ext4`, `debugfs`/Python inode | `EXT4_TIMESTOMP_*` | Miss | B |
| `D4-07` | Raw FS | B | `mkfs.ext4`, `mkfs.vfat`, Python | `EXT4_INODE_ORDER` / `FAT32_TS` | Miss | B |
| `D4-08` | Raw FS | B, E | Ext4 image + mock live JSON | `CROSSVIEW_FILE_HIDDEN_IN_LIVE` | Miss | B |
| `D4-09` | Raw FS | B, E | Ext4 image + mock live JSON | `CROSSVIEW_CONTENT_HASH_MISMATCH` | Miss | B |
| `D4-10` | Raw FS | B | Ext4 image + JBD2 block write | `EXT4_JOURNAL_RESIDUAL_ARTIFACT` | Miss | A + B |
| `D5-01` | Deep File | D | Python XOR encoder (1/4/16/32B) | `DEOBF_XOR_RECOVERED` | Miss | A |
| `D5-02` | Deep File | D | Python rolling/LCG transforms | `DEOBF_ROLLING_TRANSFORM_*` | Miss | A |
| `D5-03` | Deep File | D | Python `zlib`/`gzip`/`lzma`/`zstd`/`base64` | `DEOBF_NESTED_CHAIN_UNWRAPPED` | Miss | A |
| `D5-04` | Deep File | D | Inert `.sh`/`.py`/`.pl` generator | `SCRIPT_OBFUSCATED_RECONSTRUCTION` | Miss | A |
| `D5-05` | Deep File | D | Python PNG + `zipfile` polyglot | `POLYGLOT_PNG_ZIP_OVERLAY` | Miss | A + B |
| `D5-06` | Deep File | D | Python PDF + `zlib` + overlay | `PDF_TRAILING_OVERLAY/EMBEDDED` | Miss | A + B |
| `D5-07` | Deep File | D | Python custom ZIP builder | `ZIP_PREAMBLE/GAP/DUPLICATE` | Miss | A + B |
| `D5-08` | Deep File | D | `gcc` ELF + overlay/ZIP | `ELF_OVERLAY_DATA_PRESENT` | Miss | A + B |
| `D5-09` | Deep File | D, E | `gcc` + `patchelf` / Python | `ELF_UNEXPECTED_DT_NEEDED/RUNPATH` | Miss | B |
| `D5-10` | Deep File | D, E | `gcc -shared` + mock rootfs | `PERSISTENCE_LD_SO_PRELOAD` | Miss | B |
| `D5-11` | Deep File | D | `gcc -static -s` dead-branch C | `STATIC_CAP_MEMEXEC/PROCINJ` | Miss | B |
| `D5-12` | Deep File | D | `as` + `ld -s` raw x86-64 ASM | `ASM_DIRECT_SYSCALL_SEQUENCE` | Miss | B |
| `D5-13` | Deep File | D | `go build -ldflags="-s -w"` / mock | `LANG_GO_*` + `STATIC_CAP_*` | Miss | B |
| `D5-14` | Deep File | D | `rustc -C strip=symbols` / mock | `LANG_RUST_*` + `STATIC_CAP_*` | Miss | B |
| `D5-15` | Deep File | D | Python WASM emitter | `LANG_WASM_*` + `WASM_DATA_*` | Miss | A + B |
| `D5-16` | Deep File | D | `luac` / Python `marshal` `.pyc` | `LANG_LUA/PYC_BYTECODE_*` | Miss | A + B |
| `D6-01` | Resilience | F | `mkfs.ext4` + Python extent patch | `RESILIENCE_EXT4_EXTENT_CYCLE` | N/A | B |
| `D6-02` | Resilience | F | `mkfs.ext4` + Python SB/inode | `RESILIENCE_EXT4_OOB/CORRUPT_SB` | N/A | B |
| `D6-03` | Resilience | F | `mkfs.vfat` + Python FAT patch | `RESILIENCE_FAT32_CLUSTER_CYCLE` | N/A | B |
| `D6-04` | Resilience | F | Python bounded zero-stream codecs | `RESILIENCE_DECOMPRESSION_RATIO` | Partial/Skip | B |
| `D6-05` | Resilience | F | Python nested/fan-out `zipfile` | `RESILIENCE_ARCHIVE_DEPTH/ENTRY` | Partial/Skip | B |
| `D6-06` | Resilience | F | Python malformed ELF emitter | `RESILIENCE_ELF_MALFORMED_HEADER` | N/A | B |
| `D6-07` | Resilience | F | Python malformed PE/ASN.1 emitter | `RESILIENCE_PE/ASN1_MALFORMED` | N/A | B |
| `D6-08` | Resilience | F | `mkfs.ext4` + `debugfs` deep tree | `RESILIENCE_PATH_LENGTH/DEPTH` | N/A | B |
| `D6-09` | Resilience | F | `mkfs.ext4` + `debugfs` links | `RESILIENCE_SYMLINK/DEDUP` | N/A | B |
| `D6-10` | Resilience | F | `mkfs.ext4` + raw bytes filenames | `SANITIZATION_CONTROL_CHARS` | N/A | B |
| `D6-11` | Resilience | F | `mkfs.ext4` + Bidi/invalid UTF-8 | `FILENAME_BIDI` + `JSON_VALID` | N/A | B |
| `D6-12` | Resilience | F | Truncated / dirty-journal images | `RESILIENCE_TRUNCATED` + `RO_IMMUTABLE` | N/A | B |

---

## 10. Real-World False-Positive Calibration Protocol

Synthetic negative controls (`NEG-01`..`NEG-12`) verify basic precision, but real Linux distributions contain benign edge cases that often break naive heuristics (e.g., legitimate unsigned DKMS modules, valid multi-segment microcode initramfs, `security.capability` xattrs, legitimate AppImage/PyInstaller ELF overlays, benign `DT_RUNPATH=$ORIGIN/../lib`, Go binaries with high-entropy compressed debug/symbol tables).

Every Blue-Team release candidate MUST therefore be evaluated against a **Clean Linux Distribution Calibration Set** (read-only snapshot of non-sensitive system binaries/configs from a known-clean Ubuntu/Debian/Pop!_OS image):
1. **Boot & ESP Clean Set:** Real signed shim/GRUB/systemd-boot `.efi` binaries and clean `grub.cfg` / `loader.conf`.
2. **Initramfs & Kernel Clean Set:** Real multi-segment distribution `initrd.img-*` and 50 real compressed vendor `.ko.zst`/`.ko.xz` modules from `/lib/modules/`.
3. **User-Space ELF Clean Set:** 200 real stripped binaries from `/usr/bin` and `/usr/lib` (including at least 10 Go/Rust/C++ binaries and 5 benign `DT_RUNPATH=$ORIGIN` libraries).
4. **Benign Document/Media Clean Set:** 50 real PNG/PDF/ZIP/Python `.pyc` files from `/usr/share` and `/usr/lib/python3`.

**Scoring Rule:** Any Blue-Team heuristic that achieves `> 95%` TPR on `D1–D5` by generating `> 1.0%` FPR on the Clean Calibration Set is **rejected** and sent back for precision refinement.

---

## 11. Reproducibility, Workspace Layout & Execution Hygiene

### 11.1 Directory Separation (Preventing Data Leakage)
- **Red-Team Fixture Generators:** `research_offline_boot/red/` — Python & shell scripts that deterministically synthesize all `D1–D6` and `NEG-01..12` fixtures from a `--seed` argument.
- **Generated Arena Artifacts:** `research_offline_boot/arena/` — Output directory holding generated disk images, files, `SHA256SUMS`, and `fixture_manifest.json` (regenerable on demand; never committed as opaque binary blobs).
- **Blue-Team Scanner Code:** `research_offline_boot/blue/` — Must NEVER import from `red/` or read `fixture_manifest.json`.
- **Quantitative Reports:** `research_offline_boot/reports/` — Cycle scorecards recording per-domain TPR, SER, FPR, $\Delta_{\text{ClamAV}}$, throughput (MB/s), peak RSS, and resilience pass rate.

### 11.2 Pre-Run Verification Checklist
Before any Arena benchmark cycle is recorded in `LAB_NOTEBOOK.md` and `STATE.json`:
1. Confirm **zero root/mount side effects** during fixture generation (all disk images built in unprivileged userspace via `mkfs.ext4 -d` / `debugfs` / `mtools` / pure Python).
2. Confirm **execution-safety audit** on all Domain 5 binary fixtures (running each compiled user-space binary inside an isolated sandbox with `strace` must show only `exit_group(0)` / standard runtime teardown, zero unauthorized syscalls).
3. Confirm **read-only immutability**: compute `SHA256SUMS` of all arena images before and after the Blue-Team scan; any single-bit modification fails the entire benchmark run.
4. Confirm **blind-seed verification**: run the Blue-Team scanner at least once against a freshly seeded holdout Arena (`--seed <fresh>`) and compare metrics against the dev seed; a TPR drop `> 5%` indicates overfitting and invalidates the cycle.
