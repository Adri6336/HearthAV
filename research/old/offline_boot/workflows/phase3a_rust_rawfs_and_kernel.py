import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 3A: Parallel Build of Zero-Unsafe Rust Crates hearth-rawfs & hearth-kernel-forensics")

rawfs_prompt = r"""You are the Principal Rust Storage & Raw-Disk Forensics Architect building the production `#![forbid(unsafe_code)]` crate `HearthAV/core/crates/hearth-rawfs`.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works inside sandbox):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read the reference implementation and test expectations carefully:
- `research_offline_boot/blue/hearthboot_rawfs.py` and `research_offline_boot/blue/rawscan_fast.c`
- `research_offline_boot/red/gen_disk_arena.py` and `research_offline_boot/reports/cycle2_audit_report.md`
- `HearthAV/core/Cargo.lock` (use ONLY dependencies ALREADY locked in `Cargo.lock`, e.g., `crc32fast`, `sha2`, `serde`, `serde_json`, `thiserror`, `memchr`!)

Strict invariants:
- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across the ENTIRE crate (including examples and tests, or tests may only use safe `get()` / `ok_or`!).
- Do NOT touch any file outside `HearthAV/core/crates/hearth-rawfs/` (sibling agent is building `hearth-kernel-forensics` in parallel!).
- Strictly read-only (`std::fs::File::open` + `std::os::unix::fs::FileExt::read_at`), zero mounts, zero writes to target images, overflow-checked arithmetic (`checked_add`/`checked_mul`/`checked_sub`), visited-block/cluster bitsets preventing any cycle/infinite loop!

Design & implement `HearthAV/core/crates/hearth-rawfs` cleanly across modules (`lib.rs`, `reader.rs`, `gpt.rs`, `fat32.rs`, `pe32.rs`, `bootcfg.rs`, `ext4.rs`, `macb.rs`, `types.rs`, `examples/rawfs_cli.rs`):
1. **Partition & Boot-Chain Forensics (`gpt.rs`, `pe32.rs`, `bootcfg.rs`):**
   - Auto-detects whole GPT/MBR disk image, standalone FAT32 partition image, or standalone ext4 partition image; cleanly handles truncated 511-byte images (`INCOMPLETE_GAP`).
   - LBA 0 MBR bootstrap code inspection (clean zeroed protective MBR vs unexpected bootcode/NOP-sled/high-entropy payload -> `BOOT_MBR_CODE_MODIFIED`).
   - Primary & Backup GPT header CRC32 (`crc32fast`), cross-consistency (`my_lba`, `alternate_lba`, `entries_crc32`), **header reserved bytes `[92..220)`** (`BOOT_GPT_HEADER_RESERVED_NONZERO`), unused partition entry slots (`BOOT_GPT_UNUSED_ENTRY_NONZERO`), AND **unpartitioned post-GPT gap (`LBA 34..first_part_start`) + inter-partition gap scanning** (even when a decoy `BIOS Boot` partition exists at LBA 2040..2047! -> `BOOT_POST_GPT_GAP_PAYLOAD`).
   - PE32+ `.efi` deep verifier (`pe32.rs`): bounds-checked DOS/PE32+ header & sections (malformed/OOB headers -> `RESILIENCE_PE_MALFORMED_HEADER` + `INCOMPLETE_GAP`, continuing into ASN.1 cert check -> `RESILIENCE_ASN1_MALFORMED_CERT`), missing Authenticode (`EFI_MISSING_AUTHENTICODE`), **CVE-2013-3900 cert-table stuffing** (`EFI_CERT_TABLE_STUFFING`), `W+X` sections (`EFI_SECTION_WX`), R+X non-`CNT_CODE` sections (`EFI_EXEC_NON_CODE_SECTION`), entrypoint outside valid `.text`/code section (`EFI_BAD_ENTRYPOINT`), and trailing overlay (`EFI_TRAILING_OVERLAY`).
   - GRUB2 (`grub.cfg` with multiline `\`, `set` variable expansion, quote/escape normalization; `grubenv`) & `systemd-boot` (`loader/entries/*.conf`) security-downgrade auditor (`BOOT_GRUB_SECURITY_DOWNGRADE`, `BOOT_SYSTEMD_BOOT_ROGUE_ENTRY`).
2. **Cycle-Proof Pure-Rust FAT32 Parser (`fat32.rs`):**
   - Zero-div & overflow safe BPB validation (`RESILIENCE_FAT32_MALFORMED_BPB` + `INCOMPLETE_GAP`).
   - FAT1 vs FAT2 consistency diff (`FAT32_FAT_TABLE_MISMATCH`).
   - Visited-cluster bitset (`RESILIENCE_FAT32_CLUSTER_CYCLE` + `INCOMPLETE_GAP`).
   - Full directory walk extracting `.efi`, `grub.cfg`, `grubenv`, `loader/entries/*.conf`, and any ESP-hosted initrd files (for `SEAM-02` support!), plus deleted `0xE5` entries with intact data clusters (`FAT32_DELETED_ENTRY_RECOVERABLE`), orphan LFNs (`FAT32_ORPHAN_LFN`), timestamp anomalies (`FAT32_TIMESTAMP_ANOMALY`), and case-insensitive `loader/random-seed` exclusion (0 FPR!).
   - Export public helper APIs on `Fat32Volume` so `hearthboot-guardian` can read arbitrary ESP files (like `/EFI/ubuntu/initrd.img`) in memory!
3. **Cycle-Proof Pure-Rust Ext4 Parser (`ext4.rs`, `macb.rs`):**
   - Overflow/div-by-zero safe 32/64-bit superblock & BGDT parsing (`RESILIENCE_EXT4_MALFORMED_SUPERBLOCK` + `INCOMPLETE_GAP`).
   - Extent tree (with multi-hop cycle chasing -> `RESILIENCE_EXT4_EXTENT_CYCLE`) and indirect block reader.
   - Directory block parser with visited-dir cycle detection (`RESILIENCE_EXT4_DIR_CYCLE`) AND **`rec_len` slack hidden-dirent recovery** (including `e_ino==0` & 2nd-level dir blocks -> `EXT4_DIRENT_SLACK_HIDDEN`).
   - Inode bitmap vs reachable directory tree reconciliation + `s_last_orphan` + reserved inode audit (exempting valid root/journal/resize_inode, catching detached/orphan/reserved `#5` inodes -> `EXT4_ORPHAN_OR_DETACHED_INODE`).
   - Inline & external (`i_file_acl`) extended attribute parser (allowing standard `security.capability`/`security.selinux`/`system.posix_acl_*` with 0% FPR, flagging non-allowlisted `security.*`/`user.*`/`trusted.*` hidden payloads -> `EXT4_SUSPICIOUS_XATTR`).
   - File tail slack scanner (`[i_size, block_end)` -> `EXT4_FILE_TAIL_SLACK`).
   - JBD2 journal dirty/residual detector (`EXT4_DIRTY_JOURNAL` + `INCOMPLETE_GAP`).
   - 4-timestamp MACB (`i_crtime`, `i_mtime`, `i_ctime`, `i_atime` + nanosecond extras) & per-directory sibling IQR inode-order outlier detector (`EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME`, `EXT4_TIMESTOMP_MTIME_BEFORE_MKFS`, `EXT4_TIMESTOMP_NSEC_ZEROED`, `EXT4_INODE_ORDER_OUTLIER`, handling both normal dirs and 2-file `UTIME_OMIT` dirs with 0% FPR on `NEG-06`!).
   - **Public Zero-Mount Extraction APIs for Phase 3B `hearthboot-guardian`:**
     - `scan_image(path: &Path) -> RawFsReport` (with exact JSON findings, gaps, `incomplete`, `carved_payloads: Vec<CarvedPayload>` carrying raw bytes from post-GPT gaps, orphan inodes, dir-slack targets, suspicious xattrs, and file tail slack!)
     - `extract_ext4_snapshot(path: &Path)` returning in-memory file entries (`path`, `inode`, `size`, `mode`, `uid`, `gid`, `ctime_ns`, `sha256`, `xattrs`) + bounded file-byte reader for `/var/lib/dpkg/*`, `/boot/*`, `/lib/modules/*`, `/etc/*`, `/usr/*`, `/opt/*`, and ESP initrds!
4. **CLI Example (`examples/rawfs_cli.rs`) & Black-Box Verification Against R2's Cycle 2 Disk Arena:**
   - Build `cargo build --release --offline -p hearth-rawfs --example rawfs_cli`.
   - Run a verification test invoking `rawfs_cli` on **ALL 22 Cycle 2 fixtures (`D1-01..05`, `D4-01..07`, `BYP-01..04`, `NEG-01`, `NEG-06`, `D6-01`, `D6-02`, `D6-07`, `D6-12`) generated by `research_offline_boot/red/gen_disk_arena.py --seed 42 --variant B` AND `--seed 7772026 --variant B`**!
   - Assert: **`100%` TPR (`16/16` positive + bypass fixtures), `0.0%` FPR (`0/2` negative controls), `100%` torture resilience (`4/4` fail-closed, 0 crashes/hangs), `100%` RO immutability**, clean up `/tmp` test images, and verify `cargo test --offline -p hearth-rawfs` + `cargo clippy --offline -p hearth-rawfs --all-targets -- -D warnings` = 0 warnings!

Return exact quantitative benchmark metrics (TPR, FPR, torture, throughput MB/s, clippy/test counts) via finish."""

kernel_prompt = r"""You are the Principal Rust Kernel, Initramfs & eBPF Forensics Architect building the production `#![forbid(unsafe_code)]` crate `HearthAV/core/crates/hearth-kernel-forensics`.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works inside sandbox):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read the reference implementation and test expectations carefully:
- `research_offline_boot/blue/hearthboot_kernel_forensics.py`
- `research_offline_boot/red/gen_kernel_arena.py` and `research_offline_boot/reports/cycle4_audit_report.md`
- `HearthAV/core/crates/hearth-probe/src/codecs.rs` (note: `hearth-probe` already has zero-unsafe pure-Rust `deflate`/GZIP, BZip2, LZMA/XZ, AND RFC 8878 Zstd bounded decoders! You can depend on `hearth-probe` or mirror/adapt the bounded decoders cleanly, plus write a compact pure-Rust bounded LZ4 frame (`0x184D2204`) & legacy LZ4 (`0x184C2102`) decoder in ~120 lines of zero-unsafe Rust!)
- `HearthAV/core/Cargo.lock` (use ONLY crates ALREADY locked in `Cargo.lock`, e.g., `flate2`, `sha2`, `serde`, `serde_json`, `thiserror`, `memchr`, `regex`, `base64`, `hex`!).

Strict invariants:
- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across the ENTIRE crate!
- Do NOT touch any file outside `HearthAV/core/crates/hearth-kernel-forensics/` (sibling agent is building `hearth-rawfs` in parallel!).
- Zero host disk writes during initramfs unpacking (100% in-memory virtual root!), strict decompression ratio (`<= 32:1` once `> 2 MiB`) and total byte (`<= 128 MiB`) bomb caps!

Design & implement `HearthAV/core/crates/hearth-kernel-forensics` cleanly across modules (`lib.rs`, `codecs.rs`, `initramfs.rs`, `lkm.rs`, `ebpf.rs`, `types.rs`, `examples/kernel_forensics_cli.rs`):
1. **Multi-Segment Streaming Virtual-Root Initramfs Analyzer (`initramfs.rs`):**
   - Consumes concatenated multi-segment CPIO `newc` (`070701`) / `crc` (`070702`) archives: uncompressed microcode + `gzip` + `xz` + `zstd` + `lz4` (frame & legacy), tracking EXACT end-of-frame offsets + 4-byte NUL padding resync!
   - Handles `usrmerge` canonicalization (`bin` -> `usr/bin`, `sbin` -> `usr/sbin`, `lib` -> `usr/lib`) and `./` leading normalization to catch **later-segment shadowing** (`INITRAMFS_SEGMENT_SHADOWING`, including `D2-01` and `BYP4-01` 4-segment `./bin/init`!).
   - Flags CPIO path traversal (`..`, absolute `/`, NUL bytes, symlink escape `sbin -> /etc` + `sbin/ld.so.preload` -> `INITRAMFS_CPIO_PATH_TRAVERSAL`, `INITRAMFS_SYMLINK_ESCAPE`) with ZERO host writes!
   - Flags **trailing non-CPIO overlays** after the final `TRAILER!!!` (`INITRAMFS_TRAILING_OVERLAY`).
   - Audits early-boot scripts (`/init`, `scripts/*`, including `scripts/init-bottom/*` hex/base64 overrides -> `BYP4-04`), `cryptroot/crypttab` `keyscript=` (`INITRAMFS_CRYPTTAB_KEYSCRIPT`), `etc/udev/rules.d/*` & `usr/lib/udev/rules.d/*` (`RUN+=`, `PROGRAM=`, path-traversed `RUN+=` -> `INITRAMFS_UDEV_RUN_HOOK`), and systemd-initrd units/generators (`INITRAMFS_SYSTEMD_HOOK`).
   - Inspects EVERY embedded `.ko*` (AND disguised `.ko.xz`/`.ko.zst` in unexpected paths like `lib/firmware/early.bin` -> `BYP4-04`!) via `analyze_lkm()` AND cross-verifies against an optional `rootfs_modules: &HashMap<String, String>` (path/basename -> SHA-256) map (`INITRAMFS_MODULE_ROOTFS_DIVERGENCE`, `INITRAMFS_ROGUE_MODULE`)!
   - Enforces bomb limits (`RESILIENCE_DECOMPRESSION_BOMB` / `RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED` + `INCOMPLETE_GAP` on `D6-04-CPIO`).
2. **LKM (`ET_REL` `.ko*`) Static Rootkit & PKCS#7 Analyzer (`lkm.rs`):**
   - Transparently decompresses `.ko.zst`, `.ko.xz`, `.ko.gz` with bomb protection.
   - Bounds-checked ELF64/32 `ET_REL` parser extracting `.modinfo` (`vermagic`, `license`, `intree`, `depends`, `name`), `.symtab`/`.strtab`, `.rela.*` relocations, and `.rodata` strings.
   - Validates `~Module signature appended~\n` 28-byte magic + preceding 12-byte `struct module_signature`:
     - Unsigned (`LKM_UNSIGNED_MODULE`), integer-overflow/OOB `sig_len` (`LKM_SIGNATURE_SIGLEN_OVERFLOW` + `INCOMPLETE_GAP`), corrupted ASN.1 DER (`LKM_SIGNATURE_MALFORMED_PKCS7`), AND verifies PKCS#7 SignedData OID `1.2.840.113549.1.7.2` (catching fake-OID legacy `id_type=1` bypass `BYP4-02B`!).
   - Flags missing `.modinfo` (`LKM_MISSING_MODINFO`) and `vermagic` mismatch (`LKM_VERMAGIC_MISMATCH`).
   - Rootkit symbol/reloc behavioral graph covering `register_ftrace_function`, `ftrace_set_filter_ip`, `register_kprobe`, `kallsyms_lookup_name`, `kallsyms_on_each_symbol`, `module_kallsyms_on_each_symbol`, `ftrace_modify_all_code`, `security_add_hooks`, `set_memory_rw`, `native_write_cr0`, `text_poke_bp`, `commit_creds`, `prepare_kernel_cred`, `nf_register_net_hook`, `list_del_init` + `__this_module`, and target syscall names (`__x64_sys_getdents64`, `__x64_sys_kill`, `tcp4_seq_show`), while maintaining **0.00% FPR on authentic signed Linux distro `/lib/modules/` `.ko*` drivers!**
3. **Persistent & Embedded `EM_BPF` Rootkit Analyzer (`ebpf.rs`):**
   - Detects standalone and extension-spoofed `EM_BPF` (`e_machine == 247` -> `EBPF_EXTENSION_SPOOFED`).
   - Scans user-space ELF `.rodata`/`.data` sections for embedded `EM_BPF` objects: **raw `\x7fELF`**, **single-byte XOR-obfuscated `\x7fELF` (`BYP4-03A`)**, AND **zlib-compressed (`0x7801`/`0x785e`/`0x789c`/`0x78da`) `EM_BPF` (`BYP4-03C`)** (`EBPF_EMBEDDED_SKELETON_DETECTED`)!
   - Decodes 8-byte eBPF instructions across ALL `SHF_EXECINSTR` sections AND custom `.text.*` sections (even without `SHF_EXECINSTR`, closing `BYP4-03B`!), catching `BPF_JMP|BPF_CALL` (`opcode == 0x85`, `src_reg == 0`) high-risk helper IDs (`36` `bpf_probe_write_user`, `58` `bpf_override_return`, `109` `bpf_send_signal`, `117`, `148`, `17`) even in dead branches, while keeping clean observability `EM_BPF` (`NEG-05`: `tracepoint/sched/*` with read-only helpers `5`, `14`, `130`) at **0.0% FPR!**
4. **CLI Example (`examples/kernel_forensics_cli.rs`) & Black-Box Verification Against R2's Cycle 4 Arena + Real Host `/lib/modules/`:**
   - Build `cargo build --release --offline -p hearth-kernel-forensics --example kernel_forensics_cli`.
   - Run verification against **ALL 22 Cycle 4 fixtures (`D2-01..07`, `D3-01..07`, `BYP4-01..04`, `NEG-03..05`, `D6-04-CPIO`) generated by `research_offline_boot/red/gen_kernel_arena.py --seed 42 --variant B` AND `--seed 9992026 --variant B`** PLUS **100 real host `.ko*` modules under `/lib/modules/`**!
   - Assert: **`100%` TPR, `0.0%` synthetic FPR, `0.00%` real-host `/lib/modules/` FPR (`0/100`), `100%` bomb fail-closed resilience, `0` host writes on `D2-07`**, clean up `/tmp` test files, and verify `cargo test --offline -p hearth-kernel-forensics` + `cargo clippy --offline -p hearth-kernel-forensics --all-targets -- -D warnings` = 0 warnings!

Return exact quantitative benchmark metrics (TPR, FPR, real `/lib/modules/` FPR, throughput MB/s, clippy/test counts) via finish."""

res_p3a = await parallel(
    [
        ("Rust HearthRawFS Architect", rawfs_prompt),
        ("Rust HearthKernelForensics Architect", kernel_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p3a:
    log("[Phase 3A]", r[:450])
print("\n---\n".join(res_p3a))
