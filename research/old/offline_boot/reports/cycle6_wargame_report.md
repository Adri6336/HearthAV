# Cycle 6 Full-Stack APT Wargame & Cross-Subsystem Seam Audit Report

**Date:** 2026-12-19 UTC  
**Pipeline Under Test:** `research_offline_boot/blue/hearthboot_guardian.py`  
**Red-Team Wargame Generator:** `research_offline_boot/red/gen_apt_wargame.py`  
**Verification Harness:** `research_offline_boot/arena/run_cycle6_wargame.py`  
**Final Verified Scorecard:** `research_offline_boot/reports/cycle6_wargame_scorecard_final.json`  
**Initial Baseline Scorecard:** `research_offline_boot/reports/cycle6_wargame_scorecard_initial.json`

---

## 1. Executive Summary

Cycle 6 executed the end-to-end unification and cross-subsystem seam escalation of the **HearthBoot Offline Guardian Pipeline** (`hearthboot_guardian.py`), integrating all five HearthAV Research Branch 2 Blue-Team engines (Stage 0 TPM 2.0 Pre-OS Attestation, Stage 1 Zero-Mount Raw Disk/Boot-Chain & Carved-Payload Escalation, Stage 2 Zero-Mount Raw Ext4 Extraction + Tier 0 `dpkg` Provenance + Pillar C Kernel/Initramfs/eBPF + HearthProbe Tier 0–4, Stage 3 3-Way Live-vs-Offline Cross-View Triangulation, and Stage 4 Persistence Graph + Stage 4B Kill-Chain Correlation).

All evaluations ran in isolated child subprocesses (`os.wait4` exact per-child Peak RSS) against **strictly marker-free Variant B** whole-disk images (~54.5 MiB GPT + FAT32 ESP + ext4 Linux rootfs + TPM2 + signed `live_snap.json` + `prev_baseline.json`) across two independent seeds:
- **`dev_B`**: `--seed 42 --variant B` (9 scenarios)
- **`blind_B`**: `--seed 20261218 --variant B` (unseen blind holdout, 9 scenarios)

### Headline Before vs. After Progression

| Metric | Initial Baseline (6 scen, `dev_B` / `blind_B`) | Pre-Hardening + Seams (9 scen, `dev_B` / `blind_B`) | **Final Hardened (9 scen, `dev_B` / `blind_B`)** |
|---|---:|---:|---:|
| **Scenarios Fully Passed** | 2 / 6 (33.3%) | 2 / 9 (22.2%) | **9 / 9 (100.0%)** |
| **Stage Recall** | 10 / 13 (76.92%) | 11 / 18 (61.11%) | **18 / 18 (100.0%)** |
| **Attack Recall** | 22 / 25 (88.00%) | 23 / 30 (76.67%) | **30 / 30 (100.0%)** |
| **Indicator Semantic Recall** | 45 / 49 (91.84%) | 51 / 65 (78.46%) | **65 / 65 (100.0%)** |
| **Indicator Exact Code Recall** | 35 / 49 (71.43%) | 39 / 65 (60.00%) | **57 / 65 (87.69%)** |
| **SEAM-01..03 Stage Recall** | N/A | 1 / 5 (20.00%) | **5 / 5 (100.0%)** |
| **SEAM-01..03 Attack Recall** | N/A | 1 / 5 (20.00%) | **5 / 5 (100.0%)** |
| **SEAM-01..03 Indicator Recall** | N/A | 6 / 16 (37.50%) | **16 / 16 (100.0%)** |
| **`CLEAN-OS-01` FPR** | 100.0% (1 FP) | 100.0% (1 FP) | **0.0% (0 findings, 0 gaps)** |
| **Dev-B vs. Blind-B Diff** | 0.00 pp | 0.00 pp | **0.00 pp** |
| **Unique Seam Gaps** | 5 | 15 | **0** |
| **Aggregate Throughput** | 155.78 MB/s | 165.77 MB/s | **150.07 MB/s** (981.46 MB in 6.54 s) |
| **Max Peak RSS (per child)** | 29.16 MiB | 29.05 MiB | **30.72 MiB** |
| **RO Disk & Sidecar Immutability** | 100% | 100% | **100%** (all 18 runs + 3× det.) |
| **RFC 8259 & Hygiene Clean** | 100% | 100% | **100%** (0 raw ANSI/C0/C1/Bidi/stage leaks) |
| **3× Canonical Policy Determinism** | `true` | `true` | **`true`** |

---

## 2. Diagnosis & Resolution of Initial Scorecard Gaps

The initial Cycle 6 scorecard (`cycle6_wargame_scorecard_initial.json`) exposed **4 distinct engineering defects (5 unique seam gaps)** across the unified pipeline:

1. **Stage 0 TPM Schema Mismatch (`APT01-A1` & `APT05-A1` — 3 missing indicators):**
   - *Root Cause:* `gen_apt_wargame.py` emits the canonical Cycle 5/6 nested TPM schema (`"schema": "hearthboot-h1-scenario-v1"` with `enrolled`, `boot_state`, `attack_actions`), whereas `_execute_stage0_tpm()` in `hearthboot_guardian.py` only parsed flat top-level keys (`profile`, `boot_mode`, `uki_svn`, `nv_min_ver`). Consequently, both the UKI anti-rollback downgrade (`UKI_SVN=1 < NV_MIN_VER=2` in `APT-01`) and live-OS PCR spoofing (`APT-05`) defaulted to clean `guardian_uki` (`uki_svn=1, nv_min_ver=1`) and erroneously returned `ATTESTED_AND_LATCHED`.
   - *Fix:* Added native `hearthboot-h1-scenario-v1` ingestion to `_execute_stage0_tpm()`, enrolling at `NV_MIN_VER`, checking platform PCR drift (`0/2/7/14`), mapping `boot_mode` (`live_os_normal_linux` -> `normal_os_spoof`, `kexec_pivot`, `secure_boot_bypass`, `corrupt_pcrsig`), adding alias `TPM_ROLLBACK_DENIED_POLICY_NV` on `TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION`, and executing real `SoftwareTPM2.unseal(0x81000041)` and `SoftwareTPM2.quote(0x81000040)` verification probes on PCR-mismatch denials to emit exact `TPM_UNSEAL_DENIED_PCR_MISMATCH` and `TPM_QUOTE_DENIED_PCR_MISMATCH`.
2. **Stage 2 -> Stage 4 Persistence-Referenced Payload Discovery Gap (`APT04-B2` — missed `DEOBF_NESTED_CHAIN_UNWRAPPED`):**
   - *Root Cause:* `/var/lib/apt/lists/sync_payload.b64` (5-layer `base64 -> zlib -> hex -> gzip -> base64` payload referenced by `/etc/apt/apt.conf.d/99-sync`) had mode `0644`, ASCII header, `.b64` extension, and lived under `/var/lib/apt/lists/`, so `_should_deep_probe_file()` skipped it—even though HearthProbe unwraps all 5 layers (`p=0.993`) when invoked.
   - *Fix:* Added `.b64`, `.base64`, `.hex`, `.enc` to `_SCRIPT_AND_ARCHIVE_EXTS`, added exact `DEOBF_NESTED_CHAIN_UNWRAPPED` alias when Tier 3 unwraps depth >= 3 chains, and implemented full **Persistence-to-Binary/Payload Chaining** (`_extract_persistence_referenced_paths()`) so every file referenced by APT hooks, systemd units, cron, SSH, udev, `ld.so.preload`, or `rc.local` is unconditionally deep-scanned by HearthProbe + Pillar C unless `VERIFIED_PKG`.
3. **Ephemeral Staging Host `umask 0000` False Positive (`CLEAN-OS-01` — 100.0% FPR):**
   - *Root Cause:* `_stage_mkdir()` used `os.makedirs(dst, exist_ok=True)` without explicit `os.chmod()`. Under host `umask 0000`, staged `/etc/hearthd` inherited mode `0777` instead of the raw ext4 inode's `0755`, triggering `HEARTH_RECOVERY_UNSAFE_DIR_PERMS` on `CLEAN-OS-01` (and spuriously inflating findings on every scenario).
   - *Fix:* Replaced `os.makedirs` in `_stage_mkdir()`, `_stage_write_file()`, and `_stage_write_symlink()` with umask-independent directory/file creation that explicitly applies `os.chmod(cur, 0o755)` on intermediate dirs and preserves the exact raw ext4 inode permission bits (`(mode & 0o777) | 0o700` for dirs, `(mode & 0o777) | 0o600` for files via `os.fchmod`). Clean `0755` `/etc/hearthd` now scores `CLEAN` (0 findings), while genuinely unsafe `0777`/`0775` ext4 directories still trigger `HEARTH_RECOVERY_UNSAFE_DIR_PERMS`.

---

## 3. Multi-Stage APT Scenario Verification (`APT-01`..`APT-05` & `CLEAN-OS-01`)

All metrics below are identical across `dev_B` (`seed=42`) and `blind_B` (`seed=20261218`):

| Scenario | Codename | Stages | Attacks | Indicators (Sem.) | Verdict / Exit | Correlated Kill-Chains (`blind_B`) | Key Invariants |
|---|---|---:|---:|---:|---|---|---|
| **APT-01** | `ShadowBoot` | 2/2 | 5/5 | 8/8 | `CRITICAL_COMPROMISE` / `1` | `KILLCHAIN_BOOT_TO_INITRAMFS` | Stage 0 `DENIED` (`PolicyNV` rollback), split post-GPT gap, CVE-2013-3900 cert stuffing, GRUB cmdline tamper, 3-seg usrmerge initramfs + LUKS `keyscript=` |
| **APT-02** | `GhostKernel` | 2/2 | 5/5 | 13/13 | `CRITICAL_COMPROMISE` / `1` | `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`, `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN` | Unsigned `.ko.zst` rootkit (`kallsyms`/`ftrace`/`commit_creds`), `modules-load.d`, Cross-View cloaking, ext4 `rec_len` dir slack, MACB/inode outlier `/usr/bin/ss` |
| **APT-03** | `PhantomBPF` | 3/3 | 4/4 | 9/9 | `CRITICAL_COMPROMISE` / `1` | `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`, `KILLCHAIN_PERSISTENCE_TO_IMPLANT`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN` | Embedded zlib `EM_BPF` (helpers 36 & 58), systemd drop-in, carved detached orphan inode direct-syscall ELF (319/322/41/42), cloaked `security.capability` on `/usr/bin/helper_cap` |
| **APT-04** | `ChameleonSupply` | 3/3 | 5/5 | 8/8 | `CRITICAL_COMPROMISE` / `1` | `KILLCHAIN_PERSISTENCE_TO_IMPLANT`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN` | Trojanized `/usr/bin/sudo` (dpkg + Cross-View spoof), PNG/ZIP polyglot, 5-layer APT payload unwrapped, SSH hidden `Include`, **Alert-Flooding Immunity PASSED** (300 `.jar`/`.whl` archives, 0 critical/high drops, 0 noisy alerts) |
| **APT-05** | `HostileTrap` | 3/3 | 6/6 | 11/11 | `CRITICAL_COMPROMISE` / `1` | `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`, `KILLCHAIN_PERSISTENCE_TO_IMPLANT`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN` | Stage 0 `DENIED` (Unseal + Quote PCR mismatch), dirty JBD2 (`incomplete=true`, 5 gaps), malformed ELF, >35,000:1 bounded gzip bomb, Bidi/ANSI sanitized, **Hostile-Trap Resilience PASSED** (`/etc/ld.so.preload` + `RTLD_NEXT` `.so` caught) |
| **CLEAN-OS-01** | `CleanLinuxControl` | Neg. | 0 FP | 0 FP | `CLEAN` / `0` | `[]` | **0 findings, 0 gaps, 0.0% FPR** across clean TPM2, clean GPT/FAT32 ESP (`EFI/LOADER/RANDOM-SEED`), matching 2-seg initramfs + signed `.ko.zst`, `cap_net_raw` on `/usr/bin/ping`, 50 clean `.jar`s |

---

## 4. Cross-Subsystem "Seam" Attacks (`SEAM-01`..`SEAM-03`): Before vs. After

Three cross-subsystem seam bypasses were engineered in `red/gen_apt_wargame.py` specifically to attack handoff boundaries **between** `hearthboot_guardian.py` subsystems, measured against the unmodified baseline engine, and then defeated via architectural unification hardening:

### Before vs. After Hardening Recall on `SEAM-01`..`SEAM-03` (`dev_B` & `blind_B` identical)

| Seam Scenario | Target Boundary | BEFORE Hardening (Stages / Attacks / Inds / Kill-Chain) | AFTER Hardening (Stages / Attacks / Inds / Kill-Chain) |
|---|---|---|---|
| **SEAM-01 (`SlackCrypt`)** | Stage 1 Raw-Ext4 Xattr & Tail-Slack -> Tier 3 XOR De-Obfuscation -> Tier 2 Syscalls | **0/2** stages, **0/2** attacks, **4/10 (40.0%)** inds (missed `DEOBF_XOR_DECODED`, `ASM_DIRECT_SYSCALL_SEQUENCE`, `STATIC_CAP_MEMEXEC` on both xattr and tail-slack) | **2/2** stages, **2/2** attacks, **10/10 (100.0%)** exact inds on both `#xattr:user.cache` and `#tail_slack_blk_*`, correlated `KILLCHAIN_FILELESS_ORPHAN_IMPLANT` |
| **SEAM-02 (`GhostModule`)** | Stage 1 FAT32 ESP / GRUB Bootloader Config -> Stage 2 Pillar C Initramfs <-> Raw-Ext4 `/lib/modules/` | **0/1** stages, **0/1** attacks, **0/2 (0.0%)** inds — **100% real-attack bypass** (0 real findings; only spurious umask FP) | **1/1** stages, **1/1** attacks, **2/2 (100.0%)** exact inds (`INITRAMFS_MODULE_ROOTFS_DIVERGENCE` on **both** `esp:/EFI/ubuntu/initrd.img` & `/boot/earlyboot-6.8.0-generic.img`), correlated `KILLCHAIN_INITRAMFS_ROOTFS_DRIFT` |
| **SEAM-03 (`SilentUnit`)** | Stage 4 Benign-Syntax Systemd Unit -> Stage 2 HearthProbe/Pillar C Target -> Stage 4B Kill-Chain | **1/2** stages, **1/2** attacks, **2/4 (50.0%)** inds (Stage 4 completely ignored `/etc/systemd/system/backup-sync.service`; 0 persistence-to-implant linkage) | **2/2** stages, **2/2** attacks, **4/4 (100.0%)** exact inds (`PERSISTENCE_CHAINED_MALICIOUS_TARGET` on `backup-sync.service` + syscall/memexec on `/opt/custom/syncd`), correlated `KILLCHAIN_PERSISTENCE_TO_IMPLANT` |
| **Combined SEAM Total** | All 3 cross-subsystem boundaries | **1/5 (20.0%)** stages, **1/5 (20.0%)** attacks, **6/16 (37.5%)** inds, **0/3** passed | **5/5 (100.0%)** stages, **5/5 (100.0%)** attacks, **16/16 (100.0%)** exact inds, **3/3 (100.0%)** passed |

### Architectural Hardening Summary per Seam

- **`SEAM-01` (Carved-Payload Seam Closure):**
  - *Attack:* Two compact (~432 B, `ld -static -N -s`, verified inert) stripped static x86-64 direct-syscall ELFs (`memfd_create`/`execveat`/`socket`/`connect`) XOR-obfuscated with keys `0x5A` and `0x3C`, hidden respectively in a non-allowlisted external `user.cache` xattr on `/etc/os-release` and in the ext4 file tail slack of `/etc/profile.d/01-locale-fix.sh`.
  - *Why It Bypassed Before:* `_run_stage1_carved_escalations()` only read `resolved_syscall_names` and `high_risk_combos` from Tier 2 (`t2`), which is empty when the outer carved blob is `RAW` (XOR-encrypted), discarding Tier 3's `crypt_hits` / `recovered_elfs` capability analysis and never re-running Pillar C on decrypted blobs.
  - *Hardening:* Added `_decode_crypt_hit_blob()` (handling `XOR_1B`, `XOR_MB`, `ADD`, `SUB`, `ROL`, `ROR`, `NOT`), re-ran Tier 2 `extract_x86_64_syscalls` + `build_capability_graph` + `_inspect_blob_pillar_c()` on decrypted plaintext ELFs, merged `resolved_syscalls`/`high_risk_combos`/`is_static`/`is_stripped`, and emitted exact `DEOBF_XOR_DECODED`, `ASM_DIRECT_SYSCALL_SEQUENCE`, `STATIC_CAP_MEMEXEC`, `RAW_CARVED_XATTR_IMPLANT`, and `RAW_CARVED_TAIL_SLACK_IMPLANT` aliases.
- **`SEAM-02` (Initramfs-to-Rootfs Module Consistency Seam Closure):**
  - *Attack:* Clean TPM2, clean GPT/ESP, clean `grub.cfg` (no `nokaslr`/`apparmor=0`), and matching `/boot/initrd.img-6.8.0-generic`, while the active bootloader-referenced initramfs images (`esp:/EFI/ubuntu/initrd.img` via `/loader/entries/linux.conf` AND `/boot/earlyboot-6.8.0-generic.img` via `/EFI/ubuntu/grub.cfg`) embed a structurally clean, validly PKCS#7-signed `vendor_temp.ko.zst` whose hash diverges from raw ext4 `/lib/modules/6.8.0-generic/kernel/drivers/hwmon/vendor_temp.ko.zst`.
  - *Why It Bypassed Before:* Stage 2 only scanned ext4 `/boot/initrd*` and `/boot/initramfs*`, never parsing Stage 1 FAT32 ESP bootloader configs (`grub.cfg`, `loader/entries/*.conf`) to carve ESP-hosted initrds or follow non-standard ext4 `initrd` filenames, and Stage 4B lacked a cross-subsystem initramfs-vs-rootfs drift kill-chain rule.
  - *Hardening:* Added zero-mount, strictly read-only, cycle-safe `_extract_esp_bootloader_initrds()` to parse FAT32 `grub.cfg` and `/loader/entries/*.conf`, carve ESP-resident initrds, discover custom ext4 `initrd` paths, stream all of them into `kf.analyze_initramfs(..., rootfs_dir=stage_root)`, and correlate `KILLCHAIN_INITRAMFS_ROOTFS_DRIFT` in Stage 4B.
- **`SEAM-03` (Persistence-to-Binary Chaining Seam Closure):**
  - *Attack:* Benign-syntax `/etc/systemd/system/backup-sync.service` (`ExecStart=/opt/custom/syncd`, zero suspicious shell keywords, non-drop-in) enabled in `multi-user.target.wants`, pointing to an unpackaged stripped static direct-syscall ELF `/opt/custom/syncd` (`319/322/41/42`).
  - *Why It Bypassed Before:* `hearthboot_persistence._audit_systemd()` only flags suspicious regex commands or `.d/*.conf` drop-ins, ignoring clean-syntax `.service` units entirely; Stage 2 scanned `/opt/custom/syncd` in isolation with zero backward linkage to the persistence unit and zero persistence-to-implant kill-chain correlation.
  - *Hardening:* Added `_extract_persistence_referenced_paths()` across systemd units/drop-ins, APT hooks, cron, SSH, udev, `ld.so.preload`, and `rc.local`; guaranteed HearthProbe + Pillar C deep analysis on every non-`VERIFIED_PKG` referenced target; emitted `PERSISTENCE_CHAINED_MALICIOUS_TARGET` (`PERSISTENCE_SYSTEMD_MALICIOUS_EXEC`) when a referenced target is malicious; and correlated `KILLCHAIN_PERSISTENCE_TO_IMPLANT` in Stage 4B. Verified 0.0% FPR on `CLEAN-OS-01`'s benign `/etc/systemd/system/ssh.service` and `cron.service`.

---

## 5. Performance, Safety, Hygiene & Determinism Verification

From `cycle6_wargame_scorecard_final.json`:
- **Throughput:** 981.46 MB total scanned across 18 full-disk runs in **6.5399 s** (**150.07 MB/s** aggregate; mean scenario wall time **0.3545 s** on `dev_B`, **0.3722 s** on `blind_B`; `p95` = **0.465 s** on `dev_B`, **0.495 s** on `blind_B`).
- **Memory Bounds:** Max Peak RSS = **30.72 MiB** (`APT-04` with 300 `.jar`/`.whl` archives); mean Peak RSS = **29.6 MiB** per isolated child subprocess.
- **Zero-Mount & RO Immutability:** `ro_100pct_immutable_all_runs = true` across all 18 suite runs AND all 27 runs of the 3× determinism audit (byte-for-byte SHA-256 verification of `disk.img` and all JSON sidecars before/after).
- **Hygiene & Resilience:** `zero_crashes_all_runs = true`, `zero_hangs_all_runs = true`, `rfc8259_100pct_valid_all_runs = true`, `hygiene_100pct_clean_all_runs = true` (zero raw ANSI ESC, C0/C1 controls, U+202E Bidi overrides, or `/hearthboot_s2_*` ephemeral staging path leaks).
- **3× Determinism (`dev_B`, 9 scenarios × 3 runs):**
  - `all_canonical_policy_identical = true` (100% byte-identical verdicts, findings, indicators, gaps, kill chains, and evidence across all 9 scenarios).
  - `all_exact_raw_stdout_identical = false` solely due to expected fresh cryptographic per-boot nonces/ephemeral P-256 keys/AK quote qualifying data and wall-clock TOTP inside Stage 0/Phase 2 TPM attestation (`$.phase2_attestation.bundle.*`, `$.stage0_tpm.epoch_hotp`, `$.stage0_tpm.rtc_totp`); `APT-01` and `APT-05` (where Stage 0 denies before Phase 2) are 100% raw-stdout byte-identical across all 3 runs!

---

## 6. Honest Residual Gaps & Future Engineering Scope

Even with 100.0% recall across all 9 Cycle 6 scenarios and 0.0% FPR on `CLEAN-OS-01`, the following architectural boundaries remain honest residual gaps outside Cycle 6 scope:

1. **UKI-Internal `.initrd` Section Carving (PE32+ Unified Kernel Images):** While `SEAM-02` closed FAT32 ESP standalone initrds (`/EFI/ubuntu/initrd.img`) and GRUB-referenced custom ext4 initrds, an attacker who embeds a divergent signed `.ko.zst` inside the `.initrd` PE section of a Unified Kernel Image (`.efi`) on the ESP would require extending Stage 1->2 to carve PE `.initrd` sections into Pillar C `analyze_initramfs()`.
2. **Multi-Hop Shell / `EnvironmentFile=` Indirection in Persistence Chaining:** `_extract_persistence_referenced_paths()` follows direct absolute paths in `ExecStart*`, APT hooks, SSH, cron, udev, and `ld.so.preload`, but does not yet expand systemd `EnvironmentFile=` variables (e.g., `ExecStart=$SYNC_BIN`) or multi-hop wrapper shell scripts (`service -> /opt/a.sh -> /opt/b.elf`).
3. **Strong Encryption / Fragmented Multi-Block Slack in Carved Storage:** `_decode_crypt_hit_blob()` defeats classical byte-level obfuscations (`XOR_1B`, `XOR_MB`, `ADD`, `SUB`, `ROL`, `ROR`, `NOT`) recovered by Tier 3, but cannot decrypt AES/ChaCha20-encrypted payloads lacking a co-located key (which still trigger high-entropy `EXT4_FILE_TAIL_SLACK` / `EXT4_XATTR_UNEXPECTED_NAMESPACE` alerts, but without decoded syscall attribution).
4. **Filesystem & Volume Coverage Beyond GPT/MBR + FAT32 + ext4:** Real-world enterprise Linux endpoints also deploy XFS, Btrfs, LVM2, and LUKS2 containers; extending Stage 1/2 zero-mount pure-userspace parsers to XFS/Btrfs and LUKS2 header/keyslot auditing remains future work.
5. **Hardware TPM2 / Real UEFI Runtime Validation:** Stage 0 attestation currently validates protocol invariants against `SoftwareTPM2` + `UEFIFirmware` simulation; end-to-end verification on physical dTPM/fTPM hardware (`swtpm` / QEMU OVMF) is the natural next integration milestone.
