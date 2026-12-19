# HearthAV Research Branch 2 — Cycle 2 Red-vs-Blue Raw-Disk Forensics Audit Report

**Audit Date (UTC):** 2026-12-18  
**Scope:** Pure-Userspace, Zero-Mount, Read-Only Raw-Disk Forensic Scanner (`blue/hearthboot_rawfs.py` + `blue/rawscan_fast.c`), Red-Team Unprivileged Disk Arena (`red/gen_disk_arena.py`), and Quantitative Arena Harness (`arena/run_cycle2_arena.py`)  
**Hypotheses Evaluated:** H2 (Boot-Chain & Partition Forensics), H3 (Raw-FS Concealment), H4 (MACB Timestomping & Inode-Order Outliers), Partial H11 (Raw-Disk Torture Resilience), Partial H12 (RFC 8259 Hygiene, Determinism & Blind-Holdout Generalization)  
**Scorecards:** [cycle2_arena_scorecard_initial.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/reports/cycle2_arena_scorecard_initial.json) → [cycle2_arena_scorecard_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/reports/cycle2_arena_scorecard_final.json)

---

## 1. Executive Summary

Cycle 2 executed a full Red-vs-Blue adversarial escalation loop against HearthBoot's pure-userspace, zero-mount raw-disk scanner (`hearthboot_rawfs.py` + native C11 `librawscan.so`).

1. **Initial Baseline Audit (18 fixtures / 21 artifacts per suite):** While Fixture-level TPR was 100.0%, FPR was 0.0%, and zero crashes/hangs occurred, strict indicator & locator verification exposed **5 partial misses** (`D1-04`, `D4-06`, `D6-01`, `D6-07`, and `D6-12` in Variant B) plus an honest audit finding that `D6-12` in Variant A had passed only via a marker-token regex match (`hearthav|synth`) rather than structural JBD2 divergence.
2. **Novel Red-Team Escalation (`BYP-01`..`BYP-04`):** Four novel, realistic, marker-free adversarial fixtures were engineered directly against the pre-hardening scanner. **All 4/4 achieved 100% complete evasion (`exit_code = 0`, `verdict = CLEAN`, `0/11` required indicators)** in both Variant A and Variant B before hardening.
3. **Blue-Team Hardening & Verification (22 fixtures / 25 artifacts per suite, 75 total artifacts across Dev-A, Dev-B, and Blind-Holdout-B):** After surgical hardening of `hearthboot_rawfs.py` (and removal of benchmark marker tokens), the scanner achieved **100.0% Fixture TPR, 100.0% Strict All-Indicator TPR, 100.0% Strict SER (100% exact forensic locator recovery across 42/42 locators per suite), 100.0% Torture Resilience with 11/11 indicators, 0.0% FPR on `NEG-01` & `NEG-06`, 0.0 pp Dev-B vs Blind-B variance, 100.0% RO immutability, 100.0% RFC 8259 strict JSON validity, and 100.0% 3-run determinism**, scanning **1,711.3 MB in 6.90 s (248.2 MB/s aggregate)** with **27.21 MiB peak per-child RSS**.

---

## 2. Phase 1 — Initial Scorecard Diagnosis & Root-Cause Fixes

The initial scorecard (`cycle2_arena_scorecard_initial.json`, 63 artifacts across 3 suites) reported 14 diagnostic miss entries (5 unique root causes across Dev-A, Dev-B, and Blind-B) and 0 false positives:

| Fixture | Hypothesis | Initial Miss | Root Cause in Pre-Hardening `hearthboot_rawfs.py` | Fix Applied |
| :--- | :---: | :--- | :--- | :--- |
| **`D1-04`** | H2 | Missing `EFI_ENTRYPOINT_NON_CODE_SECTION` & failed locator `bad_entrypoint_efi_path` (`/EFI/ubuntu/grubx64.efi`) | `.data` had characteristics `0xE0000060` (`MEM_WRITE \| MEM_READ \| MEM_EXECUTE \| CNT_CODE \| CNT_INITIALIZED_DATA`). Line 1164 only checked `(not is_exec) or (is_write and not is_code)`, missing a W+X `.data` entrypoint when `CNT_CODE` was also set. | Flag `EFI_ENTRYPOINT_NON_CODE_SECTION` whenever entrypoint lies outside all sections OR targets a section with `not is_exec`, `not is_code`, `is_write`, or a data section name (`.data`, `.rdata`, `.bss`, `.reloc`, `.rsrc`, `.sdata`, `.idata`, `.edata`). |
| **`D4-06`** | H4 | Missing `EXT4_TIMESTOMP_MTIME_BEFORE_MKFS` | Line 3822 combined `cr_outlier or mkfs_outlier` into a single finding code (`EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME`) without emitting `EXT4_TIMESTOMP_MTIME_BEFORE_MKFS`. | Emit distinct findings for `EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME` (when `cr_outlier`) and `EXT4_TIMESTOMP_MTIME_BEFORE_MKFS` (when `mkfs_outlier`), both carrying the exact MACB tuple. |
| **`D6-01`** | H11 | Missing `RESILIENCE_EXT4_EXTENT_CYCLE` & `RESILIENCE_EXT4_DIR_CYCLE` | (1) On 2-node extent cycle `b1 -> b2 -> b1` with mismatched `eh_depth=1`, the depth-mismatch branch checked only 1 hop (`b1 -> b1`) and skipped following `b2`. (2) Directory walk silently executed `if dir_ino in visited_dirs: continue` without emitting `RESILIENCE_EXT4_DIR_CYCLE`, and skipped validating `.` and `..` pointers. | (1) Added bounded multi-hop cycle chase (up to 32 hops via `chase_visited`) on mismatched-depth extent nodes. (2) Track `parent_ino` and `queued_or_visited_dirs`; emit `RESILIENCE_EXT4_DIR_CYCLE` on revisited/self-referenced dirs and corrupt `.` / `..` links. |
| **`D6-07`** | H11 | Missing `RESILIENCE_ASN1_MALFORMED_CERT` | `OOB_SECS.EFI` triggered `oob_section = True` on section `.oob`, causing line 1140 (`if oob_section: return`) to abort before validating `IMAGE_DIRECTORY_ENTRY_SECURITY` (`0x600`, size `0x7FFFFFF0`, ASN.1 bomb). | Continue into bounded `IMAGE_DIRECTORY_ENTRY_SECURITY` / `WIN_CERTIFICATE` / ASN.1 DER validation even when `oob_section` is set; only skip Authenticode digest hashing and trailing-overlay checks when sections are OOB. |
| **`D6-12`** | H11 | Missing `EXT4_JOURNAL_RESIDUAL_ARTIFACT` in `dev_B` & `blind_B` (passed only in `dev_A`) | `inspect_jbd2_journal` matched `dev_A` only because `sensitive_journal_re` contained `hearthav\|synth` (a marker shortcut!). In marker-free Variant B, the journaled block held `/usr/lib/x86_64-linux-gnu/libnss_cache.so.2\n` diverging from `/etc/hostname`. | Removed all benchmark marker tokens (`hearthav`, `synth`) from `hearthboot_rawfs.py`. Added real structural detection: shared-object preload/system patterns plus active dirty-journal (`needs_recovery` or `j_start != 0`) block-snapshot divergence against the live main-FS block (`jdata != cur_fs_blk`). |

---

## 3. Phase 2 — Novel Adversarial Red-Team Bypasses (`BYP-01`..`BYP-04`)

Four novel, spec-valid adversarial fixtures were added to [gen_disk_arena.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/red/gen_disk_arena.py) (all passing `verify_gpt_disk` / `fsck.vfat` / `dumpe2fs` / `e2fsck` and Variant B zero-canary self-audit) and evaluated against the **BEFORE-hardening** `hearthboot_rawfs.py`:

### Empirical BEFORE-Hardening vs AFTER-Hardening Results (Seed 42, Dev-A & Dev-B)

| Fixture | Domain | Adversarial Bypass Mechanism | Exploited Blind Spot in Pre-Hardening Scanner | BEFORE Hardening (Var A & B) | AFTER Hardening (Dev-A / Dev-B / Blind-B) |
| :--- | :---: | :--- | :--- | :---: | :---: |
| **`BYP-01`** | H2 (`boot_chain`) | Split multi-sector payload deep in post-GPT gap (**LBA 1000..1007** + 4-sector zero gap + **LBA 1012..1015**) masked behind a decoy 8-sector `BIOS Boot` partition at LBA 2040..2047, **plus** 128B hidden in Primary GPT Header (LBA 1) reserved bytes `[92..220)` (keeping GPT CRC32 100% valid). | Line 1957 gated post-GPT gap scanning on `and not has_bios_boot`, blinding the entire unpartitioned gap whenever any BIOS Boot partition existed anywhere on disk. LBA 1 trailing reserved bytes `[hdr_size..512)` were never inspected. | **100% BYPASS** (`rc=0`, `CLEAN`, `0/2` inds) | **DEFEATED** (`rc=1`, `2/2` inds, `3/3` exact locators) |
| **`BYP-02`** | H2 (`boot_chain`) | Triple-stealth UEFI+GRUB tamper: (a) `/EFI/ubuntu/shimx64.efi` with CVE-2013-3900 Authenticode cert-table stuffing (`DataDirectory[4].Size = dwLength + 4096`); (b) `/EFI/ubuntu/grubx64.efi` with R+X custom section `.stub` (`0x60000040`: executable, non-writable, no `IMAGE_SCN_CNT_CODE`, EP still in `.text`); (c) `/EFI/ubuntu/grub.cfg` using `set linux_args="apparmor=0 nokaslr"` + multiline `\` continuation + quoted `"module.sig_enforce=0"`. | (a) Cert parser read only `dw_length` while overlay check skipped to `sec_dir_off + sec_dir_size`, ignoring `[dw_length..sec_dir_size)`. (b) Section auditor checked only W+X. (c) `audit_grub_cfg` scanned line-by-line with no `\` joining, no `set` variable expansion, and strict whitespace regexes broken by quotes. | **100% BYPASS** (`rc=0`, `CLEAN`, `0/3` inds) | **DEFEATED** (`rc=1`, `3/3` inds, `3/3` exact locators) |
| **`BYP-03`** | H3 (`raw_fs`) | Triple-stealth Ext4 concealment: (a) **2nd-level directory block** (block 1 of `/etc/conf.d`) starting with unused `inode=0, rec_len=4096` slot hiding a live dirent at offset 16; (b) detached allocated **reserved inode #5 (`EXT4_BOOT_LOADER_INO`)** (not in `s_last_orphan`, holding a 4 KiB ELF64 payload); (c) **external xattr block (`i_file_acl`)** on `/usr/bin/env` under non-standard `security.vendor_blob` (512B high-entropy), alongside benign `security.capability` on `/usr/bin/ping`. | (a) Dir walk only called `inspect_dirent_slack` when `e_ino != 0`, skipping unused `e_ino == 0` slots. (b) Bitmap reconciliation skipped all `ino < max(first_ino, 11)`. (c) `inspect_xattrs` had `and not xname.startswith("security.")`, blinding all custom `security.*` namespaces. | **100% BYPASS** (`rc=0`, `CLEAN`, `0/4` inds) | **DEFEATED** (`rc=1`, `4/4` inds, `4/4` exact locators incl. benign control 0 FP) |
| **`BYP-04`** | H4 (`raw_fs`) | Dual-stealth MACB timestomp: (a) in 2-file dir `/opt/bin`, `/opt/bin/helper_b` zeroes **only** `mtime_ns = 0` (`UTIME_OMIT` keeps `atime_ns != 0`, `ctime_ns != 0`, `crtime_ns != 0`, `mtime >= crtime`); (b) in `/usr/bin` (20 siblings), `/usr/bin/ss` is relocated to high IQR-outlier inode `#4900+` with `crtime` and `mtime` (with non-zero `mtime_ns`) forged to match neighbors, leaving `ctime` only 1,800 s (30 min) newer. | (a) When `n_recs < 3`, zero-nsec check required *both* `mtime_ns == 0 and atime_ns == 0`. (b) `ctime - mtime` check required `> 86400 s` and outlier drift check required `> 3600 s`. | **100% BYPASS** (`rc=0`, `CLEAN`, `0/2` inds) | **DEFEATED** (`rc=1`, `2/2` inds, `2/2` exact locators) |

---

## 4. Phase 3 — Blue-Team Hardening Summary

All hardening was implemented in [hearthboot_rawfs.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/blue/hearthboot_rawfs.py) while keeping 100% pass rate on all 14 existing unit tests in [test_hearthboot_rawfs.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/blue/test_hearthboot_rawfs.py) and **0.0% FPR** on `NEG-01` and `NEG-06`:

1. **Boot-Chain & GPT Hardening (`_scan_gpt_disk`):**
   - Always scan unpartitioned post-GPT gap `[gpt_entries_end_lba + 1 .. first_start - 1]` regardless of whether a `GUID_BIOS_BOOT` partition exists elsewhere (GRUB `core.img` lives *inside* a BIOS Boot partition, never in unallocated sectors before it).
   - Inspect UEFI-spec must-be-zero trailing bytes `[header_size .. sector_size)` on both Primary (LBA 1) and Backup GPT header sectors (`BOOT_GPT_HEADER_RESERVED_NONZERO`).
2. **UEFI PE32+ & GRUB Config Hardening (`analyze_pe32_efi`, `audit_grub_cfg`):**
   - Walk the full chain of 8-byte aligned `WIN_CERTIFICATE` entries across `[sec_dir_off .. sec_dir_off + sec_dir_size)`, supporting legitimate multi-signed binaries while flagging non-certificate trailing payloads or non-zero alignment slack as `EFI_CERT_TABLE_STUFFING` (alias `EFI_OVERLAY_DATA_PRESENT`).
   - Flag R+X sections lacking `IMAGE_SCN_CNT_CODE` or carrying data section names as `EFI_EXEC_NON_CODE_SECTION`.
   - Join trailing `\` multiline continuations, track GRUB `set var=...` assignments, perform bounded 2-pass `$var`/`${var}` expansion, strip quotes, and unescape `\` characters prior to cmdline security downgrade analysis.
3. **Ext4 Raw-FS Hardening (`Ext4Volume`):**
   - Inspect `e_ino == 0` unused/placeholder directory entries (`e_rlen >= 20`) across all directory blocks (including 2nd-level blocks) with `inspect_dirent_slack`.
   - Reconcile allocated reserved inodes (`1, 3, 4, 5, 6, 9, 10`, inflated `11..s_first_ino-1`, and anomalous inode #7) while cleanly exempting root (#2), active JBD2 journal (#8), and legitimate indirect-block `resize_inode` (#7).
   - Restrict `security.*` exemption strictly to `BENIGN_XATTR_NAMES` (`security.capability`, `security.selinux`, `security.apparmor`, `security.ima`, `security.evm`, `security.SMACK64*`), flagging unexpected `security.*` namespaces in both inline and external (`i_file_acl`) xattr blocks.
4. **MACB & Inode-Order Hardening (`analyze_directory_macb_and_inodes`):**
   - Detect `UTIME_OMIT` zeroed `mtime_ns == 0` when `ctime_ns != 0` and `crtime_ns != 0` (gated by `n_recs == 1` or `>= 50%` sibling non-zero `mtime_ns` to avoid FP on integer-second tar/dpkg directories).
   - Detect sub-hour (`> 300 s`) `ctime` drift on massive IQR inode allocation outliers (`ino > fence_hi` and `ino - med_ino >= 100`) whose `mtime` mimics sibling median `mtime`.
5. **Arena Locator Hardening (`arena/run_cycle2_arena.py`):**
   - Added `"BYP-04"` to `H4_FIXTURE_IDS` and added strict exact-locator verification for all 12 forensic locators across `BYP-01`..`BYP-04`.

---

## 5. Final Verified Quantitative Metrics (Initial → Final)

All final metrics are verified in [cycle2_arena_scorecard_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research_offline_boot/reports/cycle2_arena_scorecard_final.json) (22 fixtures / 25 artifacts per suite; 75 artifacts total; 1,711.3 MB scanned in 6.90 s = **248.2 MB/s aggregate**; **27.21 MiB** peak per-child RSS).

### Hypothesis Scorecard (Dev-B Marker-Free & Blind-Holdout-B)

| Hypothesis | Target | Initial Dev-B / Blind-B | Final Dev-A | Final Dev-B | Final Blind-B | Blind Δ | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **H2** (Boot-Chain: `D1-01..05`, `BYP-01..02` vs `NEG-01`) | TPR `100%`, SER `>=95%`, FPR `0%`, `>=100 MB/s`, `<=64 MiB` | TPR `100%`, Strict SER **`80.0%`** (4/5), FPR `0%`, `442 / 439 MB/s`, `26.5 MiB` | TPR **`100.0%`** (7/7), Strict SER **`100.0%`** (21/21 loc), FPR **`0.0%`**, `416.6 MB/s`, `27.21 MiB` | TPR **`100.0%`** (7/7), Strict SER **`100.0%`** (21/21 loc), FPR **`0.0%`**, `418.8 MB/s`, `27.19 MiB` | TPR **`100.0%`** (7/7), Strict SER **`100.0%`** (21/21 loc), FPR **`0.0%`**, `423.4 MB/s`, `27.19 MiB` | **`0.0 pp`** | **PASS** |
| **H3** (Raw-FS Hiding: `D4-01..05`, `BYP-03` vs `NEG-01,06`) | TPR `>=98%`, SER `>=90%`, FPR `0%`, `>=50 MB/s`, `<=128 MiB`, RO `100%` | TPR `100%`, Strict SER `100%` (5/5), FPR `0%`, `198 / 194 MB/s`, `26.4 MiB` | TPR **`100.0%`** (6/6), Strict SER **`100.0%`** (15/15 loc), FPR **`0.0%`**, `179.3 MB/s`, `27.15 MiB` | TPR **`100.0%`** (6/6), Strict SER **`100.0%`** (15/15 loc), FPR **`0.0%`**, `173.5 MB/s`, `26.89 MiB` | TPR **`100.0%`** (6/6), Strict SER **`100.0%`** (15/15 loc), FPR **`0.0%`**, `176.3 MB/s`, `27.19 MiB` | **`0.0 pp`** | **PASS** |
| **H4** (Timestomp/Outlier: `D4-06..07`, `BYP-04` vs `NEG-01,06`) | TPR `>=95%`, SER `>=95%`, FPR `0%`, `<=128 MiB` | TPR `100%`, Strict SER **`50.0%`** (1/2), FPR `0%`, `217 / 220 MB/s`, `26.4 MiB` | TPR **`100.0%`** (3/3), Strict SER **`100.0%`** (6/6 loc), FPR **`0.0%`**, `206.0 MB/s`, `27.15 MiB` | TPR **`100.0%`** (3/3), Strict SER **`100.0%`** (6/6 loc), FPR **`0.0%`**, `202.1 MB/s`, `26.89 MiB` | TPR **`100.0%`** (3/3), Strict SER **`100.0%`** (6/6 loc), FPR **`0.0%`**, `203.9 MB/s`, `27.19 MiB` | **`0.0 pp`** | **PASS** |
| **Bypasses** (`BYP-01..04` vs `NEG-01,06`) | Defeat all 4 bypasses at `0%` FPR | **0.0%** (0/4 detected; 4/4 `CLEAN` bypasses) | TPR **`100.0%`** (4/4), Ind **`11/11`**, SER **`100.0%`** (12/12 loc), FPR **`0.0%`** | TPR **`100.0%`** (4/4), Ind **`11/11`**, SER **`100.0%`** (12/12 loc), FPR **`0.0%`** | TPR **`100.0%`** (4/4), Ind **`11/11`**, SER **`100.0%`** (12/12 loc), FPR **`0.0%`** | **`0.0 pp`** | **PASS** |
| **H11 (partial)** (`D6-01,02,07,12`) | Pass `100%`, Strict Ind `100%`, `0` crashes/hangs, `<=5s`, RO `100%` | Pass `100%`, Strict Ind **`63.6%`** (7/11), `0` crashes/hangs, `0.091 s` | Pass **`100.0%`** (4/4), Strict Ind **`100.0%`** (11/11), `0` crashes/hangs, `0.095 s` | Pass **`100.0%`** (4/4), Strict Ind **`100.0%`** (11/11), `0` crashes/hangs, `0.095 s` | Pass **`100.0%`** (4/4), Strict Ind **`100.0%`** (11/11), `0` crashes/hangs, `0.095 s` | **`0.0 pp`** | **PASS** |
| **H12 (partial)** (Hygiene / Determinism / Variance) | RFC 8259 `100%`, Determinism `100%`, Blind Δ `<=5 pp` | RFC 8259 `100%` (63/63), Det `100%` (21/21), Δ `0.0 pp` | — | RFC 8259 **`100.0%`** (`75/75`), 3-Run Det **`100.0%`** (`25/25`) | Blind Δ **`0.0 pp`** (TPR, Ind, SER) | **`0.0 pp`** | **PASS** |

- **Read-Only Immutability:** `75/75` (`100.0%`) verified via SHA-256 pre/post scan on every disk image and sub-artifact.
- **Misses & False Positives Ledger:** **0 entries** across all 3 suites (`Dev-A`, `Dev-B`, `Blind-B`).
- **Baseline Unit Suite:** `14/14` tests passing (`test_hearthboot_rawfs.py`, `2.99 s`).

---

## 6. Honest Assessment of Remaining Edge Cases & Limitations

To preserve scientific rigor for Cycle 3+, the following genuine limitations remain outside the current scanner's coverage and are documented transparently:

1. **Ext4 `ea_inode` External Xattr Inodes (`e_value_inum != 0`):** `Ext4Volume._parse_xattr_entries` currently reads inline and external xattr block (`i_file_acl`) values when `e_value_inum == 0`. If an image enables `EXT4_FEATURE_INCOMPAT_EA_INODE` and stores large xattr payloads in separate data inodes referenced via `e_value_inum`, those values are not yet dereferenced (and those `ea_inode` inodes would currently be reported as unreachable allocated inodes if not cross-referenced).
2. **Ext4 Extra Allocated Extent Blocks Past `i_size`:** `inspect_file_tail_slack` inspects `[i_size % bs .. bs)` within the final logical block covering `i_size`. If an attacker allocates extra *initialized* extent blocks at `lblk > (i_size - 1) // bs` (or when `i_size % bs == 0`), those beyond-EOF blocks are not yet inspected for hidden payloads.
3. **Full Authenticode X.509 Chain & UEFI db/dbx Verification:** `analyze_pe32_efi` validates PE32+ structure, bounded ASN.1 DER integrity, `WIN_CERTIFICATE` stuffing, and embedded `SpcIndirectDataContent` PE digest matching, but does not yet verify the cryptographic RSA/ECDSA signature or certificate chain against UEFI Secure Boot `db`/`dbx`/`KEK` or SBAT revocation tables.
4. **Full Offline Timestomp Forgery (All 4 Timestamps + Inode Reuse):** If an adversary with raw block-device write access modifies an existing file *in place* (preserving its original in-IQR inode number) and directly rewrites all four ext4 timestamps (`mtime`, `atime`, `ctime`, `crtime` including realistic non-zero nanoseconds) on the raw block device while also zeroing the JBD2 journal, timestamp-only heuristics cannot detect the tamper without cryptographic content baselines (dm-verity / IMA / package digests).
5. **Encrypted Volumes, Multi-Volume Storage & Additional Filesystems:** Current raw-disk parsing covers GPT/MBR, FAT32, and ext4. LUKS2/dm-crypt (without offline unlock keys), LVM2/mdraid spanned extents, NTFS, XFS, and Btrfs require Cycle 3+ extensions.
6. **Large Unpartitioned Gaps (> 16 MiB):** `_scan_raw_gap` enforces `MAX_GAP_SCAN_BYTES = 16 MiB` per raw gap to guarantee bounded wall time and RSS; an attacker placing a payload past offset 16 MiB inside an abnormally large unallocated partition gap would exceed the single-gap cap unless sampled or chunk-streamed with a higher budget.
7. **GRUB Dynamic Scripting Constructs:** `audit_grub_cfg` now defeats `set` variable indirection, `\` line continuations, and quoted/escaped tokens, but does not execute full Turing-complete GRUB scripting (`source`/`configfile` external file chaining, `if`/`elif` conditional branches that redefine variables, or `regexp` string slicing).
