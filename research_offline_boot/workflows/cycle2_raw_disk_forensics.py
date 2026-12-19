import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Red-Team Disk Arena Generator & Blue-Team Zero-Mount Raw Forensic Engine")

red_prompt = """You are the Red-Team Raw-Disk Evaluation Fixture Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/02_validation_threat_matrix.md` (focusing on Domain 1, Domain 4, Domain 6.1-6.3, and Negative Controls).

Build a clean, deterministic, self-contained Python 3.10 fixture generator at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/gen_disk_arena.py`

Requirements:
- Must run completely unprivileged (no root, no loop mounts!) using `mkfs.ext4 -d ...`, `mkfs.vfat`, `sfdisk` (or pure-Python GPT/MBR image assembly with valid CRC32), `debugfs -w` where helpful, and direct binary byte surgery on ext4/FAT32/GPT/MBR images! Verify every generated image is structurally valid with `dumpe2fs`/`e2fsck` or exact byte verification during construction.
- Supports `--out DIR --seed INT --variant {A,B}`:
  - Variant A includes inert test marker tokens (`HEARTHAV_INERT_TEST_MARKER_<id>`).
  - Variant B is **completely marker-free** (pure structural/cryptographic/metadata/entropy anomalies with zero canary strings!) so Blue Team cannot cheat with string signatures!
- Generates real raw disk/partition images for ALL of these labeled test cases (each accompanied by a ground-truth manifest `manifest.json` with expected findings and structural locators):
  1. `D1-01`: Raw GPT+MBR disk image with modified MBR bootstrap code (unexpected x86 NOP-sled + code bytes in LBA 0 bytes 0..439).
  2. `D1-02`: Raw GPT disk image with an 8 KiB hidden payload written directly into the unallocated post-GPT gap (`LBA 34..49`, completely invisible to mounted VFS).
  3. `D1-03`: Raw GPT disk image with primary/backup GPT header mismatch & corrupted/hidden data in unused GPT partition entry slots.
  4. `D1-04`: Raw GPT + FAT32 ESP disk image containing UEFI PE32+ `.efi` binaries with: (a) missing Authenticode cert table, (b) `W+X` PE section (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`) + entrypoint outside `.text`, and (c) a 16 KiB trailing overlay appended after the last PE section.
  5. `D1-05`: Raw GPT + FAT32 ESP disk image containing tampered `EFI/ubuntu/grub.cfg` (`apparmor=0 nokaslr module.sig_enforce=0 init=/tmp/inert_helper`), tampered `grubenv`, and a rogue `loader/entries/99-debug.conf` systemd-boot entry.
  6. `D4-01`: Raw ext4 image containing an **active unlinked/orphan allocated inode** (allocated in inode bitmap, zero directory entries pointing to it, linked in `s_last_orphan` or detached, containing a non-zero hidden ELF/script payload in its extent block).
  7. `D4-02`: Raw ext4 image containing **ext4 directory-entry `rec_len` slack concealment** (an active directory entry whose `rec_len` was expanded to hide a real sibling dirent in the remaining slack bytes of the directory block).
  8. `D4-03`: Raw FAT32 ESP image containing a **deleted `0xE5` file entry with intact data cluster + orphan LFN entry + FAT1/FAT2 mismatch**.
  9. `D4-04`: Raw ext4 image containing a **hidden non-capability extended attribute** (`user.hearth_hidden` or `trusted.blob` with >= 128 bytes of hidden data in inline/external xattr) alongside a normal benign file.
  10. `D4-05`: Raw ext4 image containing **file tail slack stashing** (non-zero structured payload bytes written between `i_size` and the end of the file's allocated 4096-byte data block).
  11. `D4-06`: Raw ext4 image containing **4-timestamp MACB timestomping** (one file in `/usr/bin` with `mtime < crtime`, `mtime < s_mkfs_time`, zeroed `i_mtime_extra` nanoseconds vs non-zero sibling nanoseconds, and `ctime - mtime > 86400s`).
  12. `D4-07`: Raw ext4 image containing **inode-allocation order outlier** (30 normal sibling binaries in `/usr/bin` with contiguous low inode numbers + one replaced binary at a much higher outlier inode number with backdated `mtime`).
  13. `NEG-01`: Clean GPT + FAT32 ESP (with validly structured signed-stub PE32+ `.efi` having non-WX sections, valid Authenticode directory bounds, zero overlay, clean GRUB & systemd-boot configs, and uppercase `EFI/LOADER/RANDOM-SEED`) + clean ext4 root.
  14. `NEG-06`: Clean ext4 root with realistic `/usr/bin` files, normal sibling timestamps/inodes, and a legitimate `security.capability` xattr on `/usr/bin/ping` (must produce ZERO alerts!).
  15. `D6-01`: Torture ext4 image with a circular extent tree / circular directory `..` / self-referencing dir inode + zeroed `s_log_block_size` / out-of-bounds block pointer.
  16. `D6-02`: Torture FAT32 image with a circular FAT cluster chain (`cluster A -> B -> A`) and another with `BPB_SecPerClus = 0` (div-by-zero trap).
  17. `D6-07`: Torture FAT32 ESP containing malformed PE32+ `.efi` headers (64-bit `e_lfanew` overflow, `NumberOfSections=0xFFFF`, overlapping/OOB `PointerToRawData`).
  18. `D6-12`: Truncated 511-byte MBR image & dirty-journal ext4 image (non-empty JBD2 journal / `EXT4_FEATURE_INCOMPAT_RECOVER` flag set).

Test your generator by running it for `--seed 42 --variant B` into `/tmp/test_c2_red` and verifying all 18 fixtures generate cleanly, quickly (< 15s), and without errors. Clean up `/tmp/test_c2_red` or leave a small sanity check. Return a concise summary of all generated fixtures and their structural ground truth via finish."""

blue_prompt = """You are the Lead Blue-Team Zero-Mount Raw Disk Forensics Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/ARCHITECTURE.md` and `docs/03_hearthboot_architecture.md` (Zero-Mount Raw Disk Forensics sections).

Design and implement HearthBoot's **pure-userspace, zero-mount, strictly read-only raw disk & boot-chain forensic scanner**:
1. Native C11 fast raw-block entropy/CRC32/slack/pattern accelerator at:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/rawscan_fast.c`
   Compiled via `gcc -O2 -Wall -Wextra -Werror -shared -fPIC` to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/librawscan.so`
   (Provide IEEE CRC32, sliding-window Shannon entropy, non-zero run / slack block scanner, and fast byte-histogram functions so Python can call it via `ctypes` for high throughput!)
2. Main pure-userspace raw disk & filesystem forensic engine at:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/hearthboot_rawfs.py`

Strict engineering & security requirements:
- **Zero mounts, zero root privileges, 100% read-only (`os.open(..., os.O_RDONLY)`)**. Never writes a single byte to any target image.
- **Auto-detects input image type**: whole GPT/MBR raw disk image (iterating all partitions + raw gaps), standalone FAT32 partition image, or standalone ext4 partition image.
- **Boot-Chain & Partition Layer (H2)**:
  - LBA 0 MBR bootstrap code inspection (detect unexpected x86 code/NOP-sleds/high-entropy bootcode in GPT protective MBR where bytes 0..439 should normally be zero or standard clean bootloader signature; distinguish clean zeroed protective MBR from tampered bootcode!).
  - Primary & Backup GPT header CRC32 validation, header cross-consistency (`my_lba`/`alternate_lba`, `partition_entry_lba`, `entries_crc32`), and **unused GPT partition entry slot non-zero dirt scanning**.
  - **Post-GPT gap (`LBA 34 .. first_partition_start - 1`) & inter-partition gap scanning** for hidden non-zero payloads/code/entropy blocks with exact LBA range reporting.
  - **UEFI PE32+ (`.efi`) deep analyzer**: bounds-checked DOS/PE32+ header & section parser (safe against OOB `e_lfanew`, `NumberOfSections` overflow, truncated headers -> `INCOMPLETE_GAP` / `MALFORMED_PE_HEADER`); detects missing/malformed Authenticode `IMAGE_DIRECTORY_ENTRY_SECURITY`, `W+X` sections, entrypoint outside executable code section, and **trailing overlays past max(PointerToRawData + SizeOfRawData)** (accounting cleanly for valid Authenticode cert table placement at EOF so legitimate signed PE32+ binaries have 0% FPR!).
  - **GRUB2 & systemd-boot semantic config auditor**: detects kernel cmdline security downgrades (`apparmor=0`, `selinux=0`, `nokaslr`, `module.sig_enforce=0`, `init=`, `single`, `rw init=`, `enforcing=0`, `lsm=`, `lockdown=none`), suspicious `grubenv` overrides, and unauthorized/suspicious `loader/entries/*.conf` options; ignores case-insensitive `loader/random-seed` cleanly.
- **Pure-Userspace Cycle-Proof FAT32 Parser (H3)**:
  - Overflow & zero-division safe BPB validation (`BPB_BytsPerSec`, `BPB_SecPerClus`, `BPB_FATSz32` checks; invalid BPB emits `INCOMPLETE_GAP` cleanly without crashing).
  - **FAT1 vs FAT2 consistency check** (detects FAT table tampering/discrepancies!).
  - Visited-cluster set/bitset preventing infinite loops on circular FAT cluster chains (emits `RESILIENCE_FAT32_CLUSTER_CYCLE` + `INCOMPLETE_GAP`).
  - Full directory walk extracting files (passing `.efi`, `grub.cfg`, `grubenv`, `loader/entries/*.conf` to the boot-chain auditor), **deleted `0xE5` entries with non-zero first cluster / recoverable payload**, **orphan LFN entries**, and FAT32 timestamp anomalies (`WrtDate < CrtDate`, invalid month/day fields).
- **Pure-Userspace Cycle-Proof Ext4 Parser (H3 & H4)**:
  - Overflow & zero-division safe superblock & block group descriptor parsing (handles 32-bit & 64-bit desc sizes, 128-byte & 256-byte inodes, extent trees & direct/indirect blocks with visited-block & depth caps!).
  - **Directory-entry `rec_len` slack recovery**: inside every directory data block, after parsing each active `ext4_dir_entry_2`, inspects the slack region `[actual_min_len, rec_len)` for swallowed/hidden valid-looking directory entries (hidden inode + name) and emits `EXT4_DIRENT_SLACK_HIDDEN`!
  - **Inode Bitmap vs Reachable Directory Tree reconciliation + `s_last_orphan` inspection**: reads each block group's inode allocation bitmap, compares against all inodes reachable from root inode #2 (excluding reserved system inodes `< s_first_ino` like `#2` root, `#7` resize, `#8` journal, `#11` lost+found), and flags **allocated detached/orphan inodes** (especially those with non-zero `i_size` or allocated extents!) with exact inode number and content preview/hash.
  - **Inline & External Extended Attributes (`xattr`) parser**: parses both inline xattrs (in 256-byte inodes after `128 + i_extra_isize`) and external `i_file_acl` xattr blocks; allows standard `security.capability` / `security.selinux` / `system.posix_acl_*` with 0 FPR, while flagging suspicious hidden `user.*` / `trusted.*` xattrs containing large/binary/script/high-entropy payloads!
  - **File Tail Slack Scanner**: for regular files, inspects bytes `[i_size, ceil(i_size/block_size)*block_size)` inside the last allocated data block for non-zero stashed data (`EXT4_FILE_TAIL_SLACK`).
  - **JBD2 Journal Check**: inspects `EXT4_FEATURE_INCOMPAT_RECOVER` (`s_feature_incompat & 0x4`) and inode `#8` journal header to detect dirty/unclean journals (`EXT4_DIRTY_JOURNAL` + `INCOMPLETE_GAP` warning).
  - **4-Timestamp MACB Timestomping & Inode-Order Outlier Detector (H4)**: extracts `i_atime`, `i_ctime`, `i_mtime`, `i_crtime` (from 256-byte inode extra fields) plus nanosecond subfields (`i_*_extra >> 2`); flags `mtime < crtime`, `mtime < s_mkfs_time`, `ctime - mtime > 86400s` combined with suspicious nanosecond zeroing relative to directory siblings, AND per-directory sibling inode-number outlier analysis (IQR/median outlier combined with timestamp anomaly, tuned to 0% FPR on clean directories!).
- **Strict Output Hygiene & Exit Codes**:
  - Sanitizes all untrusted paths/names (escapes C0/C1/ANSI/non-UTF-8 cleanly to strict RFC 8259 JSON, flags Unicode Bidi overrides).
  - CLI: `python3 hearthboot_rawfs.py <image_path> [--json-out FILE]`
  - Exit codes: `0` (clean, no gaps), `1` (findings detected), `2` (incomplete/gaps/malformed structure encountered).
  - Also export clean Python API `scan_image(path) -> dict` for direct use by the Arena runner.

Compile `librawscan.so`, write unit sanity tests verifying both the C library and `hearthboot_rawfs.py`, and return a concise technical summary via finish."""

res_p1 = await parallel(
    [
        ("Red-Team Disk Fixture Engineer", red_prompt),
        ("Blue-Team Raw-FS Engine Engineer", blue_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: Red-vs-Blue Quantitative Arena Execution (Dev Seed + Blind Holdout Seed)")

arena_prompt = """You are the Quantitative Verification & Arena Lab Engineer for HearthAV Research Branch 2.
Write and run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_cycle2_arena.py`.

Your arena harness must:
1. Generate TWO independent fixture sets using `red/gen_disk_arena.py`:
   - Dev Arena: `--seed 42 --variant A` AND `--seed 42 --variant B` (marker-free!)
   - Blind Holdout Arena: `--seed 7772026 --variant B` (unseen random offsets/payloads/marker-free!)
   (Generate them in `/tmp/hearth_c2_arena/` so we don't bloat the git repo with tens of MiB of binary disk images, and clean up `/tmp/hearth_c2_arena/` when done or keep only lightweight JSON reports!)
2. For EVERY fixture across Dev-A, Dev-B, and Blind-B:
   - Record SHA-256 of the image BEFORE scanning.
   - Run `blue/hearthboot_rawfs.py` in a bounded subprocess with timeout (10s per image) measuring wall time, throughput (MB/s), peak RSS (`resource.getrusage`), exit code, RFC 8259 JSON validity, and detected finding codes + structural locators.
   - Record SHA-256 of the image AFTER scanning and assert `sha256_before == sha256_after` (100% RO immutability!).
3. Compute exact quantitative metrics against Hypotheses H2, H3, H4 (and partial H11/H12):
   - Domain 1 (H2) TPR (Variant A, Variant B, Blind-B) & SER & FPR
   - Domain 4 (H3: raw FS hiding) TPR (Variant A, Variant B, Blind-B) & SER & FPR
   - Domain 4 (H4: timestomp + inode outlier) TPR & FPR
   - Torture Resilience Pass Rate (`D6-01`, `D6-02`, `D6-07`, `D6-12`: 0 crashes, 0 hangs, exit 2 / `INCOMPLETE_GAP` or malformation finding)
   - Throughput (MB/s) and Peak RSS (MiB)
4. Save the complete machine-readable scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle2_arena_scorecard_initial.json`
   and print a crisp markdown summary table. Return the summary & any misses/false positives via finish."""

arena_initial = await agent(arena_prompt, schema={"type": "string"}, role="Arena Benchmark Engineer")
log("[Phase 2 Initial Arena]", arena_initial[:500])

phase("Phase 3: Adversarial Bypass Hunt, Blue-Team Hardening Loop & Re-Verification")

audit_prompt = f"""You are the Principal Red-Team Auditor & Blue-Team Hardening Lead for Cycle 2.
Read the initial arena scorecard at `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle2_arena_scorecard_initial.json`, plus `red/gen_disk_arena.py` and `blue/hearthboot_rawfs.py`.

Execute a rigorous Red-vs-Blue escalation loop:
1. First, diagnose and fix ANY misses, false positives, crashes, or RFC 8259 / locator weaknesses reported in the initial scorecard.
2. Next, design **at least 4 novel adversarial Red-Team bypass attempts** specifically engineered to fool the current `hearthboot_rawfs.py` implementation — for example:
   - Bypass 1: A **split/multi-sector post-GPT gap payload** placed at LBA 1000..1015 (not right at LBA 34!) or in an inter-partition gap between Partition 1 and Partition 2.
   - Bypass 2: A **stealthy UEFI PE32+ tamper** using a crafted fake Authenticode cert table whose `dwLength` hides an appended payload, or an executable `.data`/custom-named section without `IMAGE_SCN_CNT_CODE`, or a GRUB config using quoted/escaped/multiline `set linux_args=...` downgrade!
   - Bypass 3: A **deeper ext4 concealment trick** such as a **2nd-level ext4 directory block** `rec_len` slack hide, an **external xattr block** (`i_file_acl`) payload vs inline xattr, or a **detached allocated inode NOT linked in `s_last_orphan`** (only set in the inode bitmap with `i_links_count == 0` or `1` and unreferenced by any directory!).
   - Bypass 4: A **subtle timestomp** that only zeroes nanoseconds on one modified binary while keeping `mtime >= crtime` (or backdates `mtime` to match a neighbor while leaving `ctime` newer and inode number far outside the directory's IQR!).
3. Add these 4 new adversarial Red-Team fixtures (`BYP-01`..`BYP-04`) to `red/gen_disk_arena.py`, test them against the BEFORE-hardening Blue Team (recording which ones bypassed!), then harden `blue/hearthboot_rawfs.py` / `rawscan_fast.c` to defeat them WITHOUT causing any false positives on `NEG-01` or `NEG-06`.
4. Re-run `arena/run_cycle2_arena.py` (including Dev-A, Dev-B, Blind-Holdout-B, AND the 4 bypass fixtures) and save the verified final scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle2_arena_scorecard_final.json`.
5. Write a crisp scientific audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle2_audit_report.md`
   documenting initial results, Red-Team bypasses discovered, Blue-Team hardening applied, final verified metrics for H2/H3/H4, and any remaining edge cases/limitations honestly.

Return a concise executive summary of the Cycle 2 Red-vs-Blue results via finish."""

audit_summary = await agent(audit_prompt, schema={"type": "string"}, role="Principal Auditor & Hardening Lead")
log("[Phase 3 Audit & Hardening]", audit_summary[:600])
print(audit_summary)
