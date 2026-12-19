# HearthAV Research Branch 2 — Scientific Lab Notebook

**Focus:** Offline Bootloader / Pre-OS Rootkit Detection, Deep OS Compromise Forensics, and Novel Offline Deep File Investigation (Beyond ClamAV)  
**Scope Note:** Research Branch 1 covers generalized live detection and live file scanning. Research Branch 2 is dedicated to the **offline bootloader / pre-OS trusted vantage point** for rootkit detection, deep OS compromise forensics, and offline zero-cloud deep file investigation capable of pushing through obfuscation, unique languages, and completely unknown APT-grade threats.

## Methodology
Every R&D cycle follows a strict, falsifiable, multi-agent scientific protocol:
1. **Hypothesis Formulation** (Threat Modeling & Architecture)
2. **Red-Team Adversarial Construction** (Benign synthetic APT PoCs, disk images, bootkits, rootkits, obfuscated/polyglot/multi-language payloads, anti-forensic traps)
3. **Blue-Team Engineering** (Deterministic, bounded, zero-cloud, native-speed forensic & detection engines)
4. **Quantitative Arena Benchmarking** (TPR across attack classes, FPR on real Linux distribution files, MB/s throughput, RAM ceiling, fuzzing resilience)
5. **Independent Principal Security Audit** (Ruthless bypass hunting, honest trust-boundary documentation, atomic checkpointing)

---

## Cycle Log

*(Cycles will be appended chronologically below with quantitative scorecards and verified evidence.)*

### Cycle 1 — Threat Model, Existing Stack Audit, Unified Architecture & Formal Hypothesis Matrix
- **Status:** COMPLETED (5-agent multi-phase workflow, 11m59s)
- **Deliverables:**
  - `docs/01_existing_stack_audit.md` (293 lines) — Preserved security invariants `INV-01`–`INV-06`, identified coverage gaps `GAP-01`–`GAP-08`, and concrete code/service audit findings (`H-01/H-02` `hearth-recovery.service` `ConditionPathExists`, `O-01..O-09`, `V-05..V-09`, `I-03/I-04`).
  - `docs/02_validation_threat_matrix.md` (389 lines) — 6-domain strictly inert synthetic evaluation matrix with Variant A (canary) & Variant B (marker-free structural) testing, blind holdout seeds, and negative calibration controls.
  - `docs/03_hearthboot_architecture.md` (628 lines) — **HearthBoot** pre-OS UKI + `BootNext` zero-brick orchestration + TPM2 `PolicyAuthorize`/`PolicyNV` + Phase-0 `PCR 11` latch + Epoch-HOTP anti-spoofing + zero-mount userspace raw disk isolation + 3-way Cross-View Truth.
  - `docs/04_hearthprobe_deep_engine.md` (734 lines) — **HearthProbe** 5-tier ClamAV-transcending offline file engine (Tier 0 Package Provenance, Tier 1 Fast Info-Theory/Polyglot/ELF, Tier 2 x86-64/AArch64 Direct Syscall Graph + 1-hop Wrapper Resolution + Multi-Language Fingerprinting, Tier 3 Bounded Cryptanalysis/Deobfuscation/AST Script IR, Tier 4 Correlation-Grouped Bayesian Fusion).
  - `docs/ARCHITECTURE.md` (268 lines) & `docs/HYPOTHESES_AND_TEST_MATRIX.json` (12 falsifiable hypotheses `H1`–`H12`).
- **Next:** Cycle 2 — Build & benchmark Zero-Mount Raw Disk & Boot-Chain Forensics (`H2`, `H3`, `H4`) in a Red-vs-Blue synthetic disk image arena with blind-seed holdouts and adversarial bypass hunting.

### Cycle 2 — Zero-Mount Raw Disk & Boot-Chain Forensics (`H2`, `H3`, `H4`, partial `H11`/`H12`)
- **Status:** COMPLETED & VERIFIED (4-agent Red-vs-Blue workflow + adversarial bypass loop, 32m02s)
- **Built:**
  - `red/gen_disk_arena.py` — Unprivileged GPT/MBR/FAT32/PE32+/ext4 raw disk fixture generator (Dev-A, Dev-B marker-free, Blind-Holdout-B, plus 4 novel bypasses `BYP-01`..`BYP-04`).
  - `blue/rawscan_fast.c` (`librawscan.so`) + `blue/hearthboot_rawfs.py` — Pure-userspace, zero-mount, strictly read-only raw disk & boot-chain forensic scanner.
  - `arena/run_cycle2_arena.py` — Automated verification harness checking TPR, Strict SER, FPR, RO immutability, RFC 8259 validity, 3-run determinism, throughput, and peak RSS.
- **Red-vs-Blue Escalation Results:**
  - Initial arena caught 5 real weaknesses (`D1-04`, `D4-06`, `D6-01`, `D6-07`, `D6-12`), all diagnosed and fixed.
  - Red-Team Auditor crafted 4 novel bypasses (`BYP-01` decoy BIOS-Boot gap + GPT reserved bytes; `BYP-02` CVE-2013-3900 Authenticode cert-table stuffing + R+X non-code section + GRUB variable/multiline downgrade; `BYP-03` 2nd-level dir `e_ino==0` slack + detached reserved inode `#5` + non-allowlisted `security.vendor_blob` external xattr; `BYP-04` 2-file `UTIME_OMIT` nanosecond timestomp + forged-neighbor IQR outlier with 30-min ctime drift).
  - **Before hardening:** `4/4` bypassed (`exit_code=0`, `0/11` indicators). **After hardening:** `4/4` defeated (`100%` TPR, `100%` Strict SER, `0.0%` FPR).
- **Final Quantitative Scorecard (`reports/cycle2_arena_scorecard_final.json`, `reports/cycle2_audit_report.md`):**
  - `H2` (Boot-Chain): `100.0%` TPR, `100.0%` Strict SER (`21/21`), `0.0%` FPR, `~420 MB/s`.
  - `H3` (Raw-FS Hiding): `100.0%` TPR, `100.0%` Strict SER (`15/15`), `0.0%` FPR, `~176 MB/s`.
  - `H4` (Timestomp/Outlier): `100.0%` TPR, `100.0%` Strict SER (`6/6`), `0.0%` FPR, `~204 MB/s`.
  - `H11_partial` (Torture): `100.0%` pass (`0` crashes, `0` hangs, `<= 0.095s`).
  - `H12_partial` & Safety: `75/75` RO immutability, `75/75` RFC 8259 JSON, `25/25` 3-run determinism, `0.0 pp` Dev-B vs Blind-B variance, `248.2 MB/s` aggregate throughput, `27.21 MiB` peak RSS.
- **Next:** Cycle 3 — Build & benchmark **HearthProbe** (Novel Deep Offline File Investigation Engine Beyond ClamAV: `H7` & `H8`), including head-to-head comparison against existing static rules and a real-world 500+ `/usr/bin` Linux distribution FPR/throughput benchmark!

### Cycle 3 — HearthProbe Deep Offline File Investigation Engine Beyond ClamAV (`H7`, `H8`, partial `H11`/`H12`)
- **Status:** COMPLETED & VERIFIED (4-agent Red-vs-Blue workflow + 5-bypass evasion escalation + real `/usr/bin` 500-file benchmark, 46m04s)
- **Built:**
  - `red/gen_probe_arena.py` — 27-fixture / 66-artifact generator covering XOR/rolling/nested encodings, multi-lang obfuscation, PNG/PDF/ZIP/ELF polyglots, `patchelf`/`LD_PRELOAD`/dpkg tamper, real compiled stripped static C/ASM/Go/Rust/Nim/Zig direct-syscall ELFs, WASM, `.pyc`, `.luac`, torture bombs/malformed ELFs, plus 5 adversarial bypasses `BYP3-01`..`BYP3-05`.
  - `blue/hearthprobe_core.c` (`libhearthprobe.so`) + `blue/hearthprobe.py` — 5-tier offline file investigation engine (compact C11 128-bit-hashed Tier 0 dpkg index, Tier 1 info-theory + exact SOF/EOF polyglot carver, Tier 2 zero-dependency x86-64 decoder + backward constant-folding dataflow + 1-hop callsite wrapper resolver + multi-lang/bytecode fingerprinter, Tier 3 C11 IoC multi-byte XOR/rolling cryptanalysis + bounded depth-6 peeler + multi-lang AST/token Script IR, Tier 4 correlation-grouped Bayesian fusion).
  - `arena/run_cycle3_arena.py` — Full Dev-A, Dev-B, Blind-B arena + Head-to-Head vs existing `HearthAV/scanner.py` + real 500-file `/usr/bin` calibration.
- **Red-vs-Blue Escalation Results:**
  - Initial pass fixed 1 crash (`blind_B/D5-01`), several detection misses (`D5-01`/`02`/`09`/`10`), `/usr/bin` FPs, and cut Tier 0 Peak RSS from **222.00 MiB -> 90.03 MiB** via C11 compact dpkg hashing.
  - Red-Team Auditor crafted 5 novel bypasses (`BYP3-01`..`BYP3-05`, 12 sub-artifacts: stack-peek/neg-LEA/`ror`/`bswap`/callee-saved `r12` syscalls, unpadded URL-B64+XOR & B85+XOR & non-ASCII 12B-XOR ELF/8B-XOR GZIP, JPEG COM/post-EOI & PNG `iTXt` & ZIP EOCD comment ELF, Python `__import__`+`rot_13`+lambda & Bash mixed octal/hex+`base32`, `DT_AUDIT`+fake Build-ID+truncated dpkg `.md5sums`).
  - **Before hardening:** `12/12` (100%) sub-artifacts evaded (`CLEAN`). **After hardening:** `12/12` (100%) detected (`0.0%` evasion).
- **Final Quantitative Scorecard (`reports/cycle3_arena_scorecard_final.json`, `reports/cycle3_audit_report.md`):**
  - `H7`: `100.0%` TPR (`0.0%` synthetic FPR), **+100.0 pp lift** over existing `HearthAV/scanner.py` (`0.0%`).
  - `H8`: `100.0%` TPR (`0.0%` synthetic FPR), **+100.0 pp strict / +86.4 pp micro lift** over existing `HearthAV/scanner.py` (`13.6%` micro), max engine time `60.7 ms` (`<= 250 ms`).
  - **Real `/usr/bin` 500-File Calibration (433.90 MB):**
    - With Tier 0 (`--rootfs /`): **`0.00%` FPR (`0/500`)**, `58.10 MB/s`, p50 `2.48 ms`, `90.03 MiB` Peak RSS.
    - Without Tier 0 (unpackaged): **`0.20%` FPR (`1/500`, `/usr/bin/strace`)**, `52.32 MB/s`, `72.37 MiB` Peak RSS.
  - `H11_partial` & `H12_partial`: `100.0%` torture resilience (`0` crashes, `0` timeouts, max `7.07 ms`), `100%` RO immutability, `100%` RFC 8259 validity (`1,198/1,198`), `100%` 3-run determinism, `0.0 pp` Dev-vs-Blind variance.
- **Next:** Cycle 4 — Build & benchmark Pillar C: Multi-Segment Initramfs, LKM (`.ko*`) & Persistent/Embedded eBPF (`EM_BPF`) Offline Forensics (`H5`, `H6`).

### Cycle 4 — Pillar C Multi-Segment Initramfs, LKM (`.ko*`) & Persistent/Embedded eBPF (`EM_BPF`) Offline Forensics (`H5`, `H6`, partial `H11`/`H12`)
- **Status:** COMPLETED & VERIFIED (4-agent Red-vs-Blue workflow + real `/lib/modules/` 100-module calibration + 4-bypass escalation, 36m40s)
- **Built:**
  - `red/gen_kernel_arena.py` — 18-fixture (+ 4 adversarial bypasses = 22 fixtures) generator covering 3/4-segment mixed-codec initramfs shadowing/crypttab/udev/systemd/trailing-overlay/path-traversal, compiled `ET_REL` `.ko*` rootkits + all 4 module-sig failures, `EM_BPF` dead-branch helper calls & `.rodata`-embedded skeletons, and CPIO decompression bombs.
  - `blue/hearthboot_kernel_forensics.py` — Streaming zero-write virtual-root multi-segment initramfs unpacker (exact gzip/xz/zstd/lz4 frame boundaries), `.ko*` relocation/modinfo/PKCS#7 auditor, and `EM_BPF` bytecode & obfuscated-skeleton carver.
  - `arena/run_cycle4_arena.py` — Full Dev-A, Dev-B, Blind-B arena + 100 real-host `/lib/modules/` calibration.
- **Red-vs-Blue Escalation Results:**
  - Optimized memory footprint via lazy imports, `mmap.ACCESS_READ`, and parent/child isolation: initramfs RSS dropped **70.09 -> 33.95 MiB** (`<= 64 MiB`), LKM worker RSS **32.99 -> 30.36 MiB** (`<= 32 MiB`).
  - Red-Team Auditor crafted 4 novel bypasses (`BYP4-01`..`BYP4-04`, 7 sub-artifacts: 4-segment mixed-codec `./bin/init` usrmerge shadowing, `kallsyms_on_each_symbol`/`ftrace_modify_all_code`/`security_add_hooks` + fake-OID legacy `id_type=1` ASN.1 sig, XOR & zlib-level-3 `.rodata`-embedded `EM_BPF` + non-`SHF_EXECINSTR` `.text.hook`, and `scripts/init-bottom/udev` + path-traversed `udev` `RUN+=` + `.ko.xz` disguised at `lib/firmware/early.bin`).
  - **Before hardening:** `7/7` (100%) completely evaded (`CLEAN`, rc=0). **After hardening:** `7/7` (100%) defeated (`10/10` Strict SER, `14/14` exact indicators).
- **Final Quantitative Scorecard (`reports/cycle4_arena_scorecard_final.json`, `reports/cycle4_audit_report.md`):**
  - **22/22 target checks PASSED**: `100.0%` TPR (`H5` & `H6`), `100.0%` Strict SER (`49/49`), `100.0%` Exact Indicator Recall (`53/53`), `0.0%` synthetic FPR, **`0.00%` real-host `/lib/modules/` FPR (`0/100`, `2.48 ms` avg, `30.36 MiB` RSS)**, **`415.54 MB/s` (`33.95 MiB` RSS)** on 16.8 MiB initramfs stream, `0.0 pp` blind variance, `100%` 3-run determinism, `100%` RFC 8259 validity, `strace`-verified zero host writes on `D2-07`.
- **Next:** Cycle 5 — Build & adversarially verify **HearthBoot Pre-OS Bootloader & TPM 2.0 Attestation Protocol (`H1`)**, **3-Way Live-vs-Offline Cross-View Truth Triangulation (`H9`)**, and **Unified Cross-Artifact Persistence Graph & Audit Regression Closures (`H10`)**.

### Cycle 5 — Pre-OS Bootloader & TPM 2.0 Attestation (`H1`), 3-Way Cross-View Truth (`H9`), Unified Persistence Graph & Audit Closures (`H10`)
- **Status:** COMPLETED & VERIFIED (4-agent Red-vs-Blue workflow + 4-bypass escalation, 37m07s)
- **Built:**
  - `red/gen_boot_crossview_arena.py` — 27-scenario adversarial suite covering TPM2 live-OS/kexec spoofing, UKI downgrade, RTC rollback, post-latch extraction, `BootNext` deadlock, 3-way Cross-View cloaking/spoofing/xattr/chain tampering vs clean quiesced & mid-`apt` churn, unified persistence vectors, 350/1,000-file alert flooding, `hearth-recovery.service` `ConditionPathExists` regression, plus 4 novel bypasses `BYP5-01`..`BYP5-04`.
  - `blue/hearthboot_tpm_protocol.py`, `blue/hearthboot_crossview.py`, `blue/hearthboot_persistence.py` — Zero-external-dependency Python 3.10 cryptographic TPM 2.0 policy/attestation engine, 3-way Cross-View diff engine, and unified persistence graph + non-floodable severity-prioritized queue.
  - `arena/run_cycle5_arena.py` — Dev-A, Dev-B, Blind-B verification harness + real `HearthAV/core/system/hearth-recovery.service` audit.
- **Red-vs-Blue Escalation Results:**
  - Caught & closed real subtle vulnerabilities during `BYP5-01`..`BYP5-04`: TPM bus plaintext `ProofSeed` leak (`TPMBusTap`) -> enforced object-level mandatory `TPMA_SESSION_ENCRYPT` + nonce replay cache + single-use unseal guard; backdated `T_snap` unquiesced suppression & xattr bypass -> enforced `CV_SNAPSHOT_TIMESTAMP_ROLLBACK`/`STALE` and prohibited `V_pkg` byte-match from suppressing elevated xattrs; obfuscated `/usr/local/.../*.pth`, `cron.service.d/override.conf`, symlinked `/etc/cron.d`, `sshd_config` `Include`; and 1,000-decoy graph explosion + symlink loops (`Peak RSS 15.54–15.93 MiB <= 16.0 MiB`).
- **Final Quantitative Scorecard (`reports/cycle5_arena_scorecard_final.json`, `reports/cycle5_audit_report.md`):**
  - **24/24 quantitative gates PASSED**, `39/39` unit tests passing, `0.0%` FPR across all negative controls (`NEG-H1` 20 clean cycles, `NEG-H9-QUIESCED`, `NEG-H9-APT`, `NEG-H10`), `100.0%` TPR / SER / Exact Indicator Recall across `dev_A`, `dev_B`, `blind_B` (`0.0 pp` blind variance), `100%` RFC 8259 validity (`82/82`), `100%` 3-run determinism, `100%` RO immutability (`27/27`), real `HearthAV` `H-01`/`H-02`/`H-03` audit verified.
- **Next:** Cycle 6 — Integrate ALL four verified engines into one unified **HearthBoot Offline Guardian Pipeline** (`blue/hearthboot_guardian.py`) and wage a **5-Scenario Multi-Stage Full-Stack APT Kill-Chain Wargame** (`APT-01`..`APT-05` + `CLEAN-OS-01`) + Cross-Subsystem Seam-Bypass Escalation!

### Cycle 6 — Unified HearthBoot Guardian Pipeline & 5-Scenario Full-Stack Multi-Stage APT Wargame + Seam Escalation
- **Status:** COMPLETED & VERIFIED (4-agent integration & wargame workflow + 3 cross-subsystem seam bypasses, 31m28s)
- **Built:**
  - `blue/hearthboot_guardian.py` + `blue/test_hearthboot_guardian.py` — Unified 5-stage zero-mount Offline Guardian orchestrator uniting `hearthboot_tpm_protocol`, `hearthboot_rawfs`, `hearthboot_kernel_forensics`, `hearthprobe`, `hearthboot_crossview`, and `hearthboot_persistence`.
  - `red/gen_apt_wargame.py` + `arena/run_cycle6_wargame.py` — 5 full-stack multi-stage APT whole-disk images (`APT-01`..`APT-05`), 3 cross-subsystem seam bypasses (`SEAM-01`..`SEAM-03`), and 1 full-stack clean production-like OS disk (`CLEAN-OS-01`).
- **Red-vs-Blue Seam Escalation Results:**
  - `SEAM-01` (`SlackCrypt`: XOR-obfuscated stripped static direct-syscall ELFs in `user.cache` xattr & ext4 file tail slack): `0/2` stages -> **`2/2` stages (`10/10` indicators)** after carved-XOR re-escalation into Tier 2/Pillar C.
  - `SEAM-02` (`GhostModule`: signed-looking divergent `.ko.zst` in FAT32 ESP `/EFI/ubuntu/initrd.img` & GRUB-referenced `/boot/earlyboot-*.img`): **`0/1` (100% real-attack bypass!)** -> **`1/1` (`2/2` indicators)** after zero-mount FAT32 ESP bootloader config parsing & initrd carving (`KILLCHAIN_INITRAMFS_ROOTFS_DRIFT`).
  - `SEAM-03` (`SilentUnit`: benign-syntax `systemd` `ExecStart=/opt/custom/syncd` chaining to stripped static ELF): `1/2` stages -> **`2/2` stages (`4/4` indicators)** via persistence-to-binary chaining (`KILLCHAIN_PERSISTENCE_TO_IMPLANT`).
- **Final Quantitative Scorecard (`reports/cycle6_wargame_scorecard_final.json`, `reports/cycle6_wargame_report.md`):**
  - **Stage Recall:** `18/18` (`100.0%`), **Attack Recall:** `30/30` (`100.0%`), **Unique Seam Gaps:** `0`, **`CLEAN-OS-01` FPR:** `0.0%` (`0` findings, `0` gaps, `rc=0`), **`0.00 pp`** dev vs blind gap, **`150.07 MB/s`** aggregate whole-disk throughput (`981.46 MB` in `6.54 s`), **`30.72 MiB` Max Peak RSS**, `100%` RO immutability, `100%` RFC 8259 & hygiene clean, `0` crashes/hangs.
- **Next:** Cycle 7 — ASan/UBSan C11 mutation fuzzing & Domain 6 torture/hygiene campaign (`H11`, `H12`), concrete HearthAV upstream integration & remediation blueprint, and final master verification across all 12 hypotheses (`H1`–`H12`).

### Cycle 7 — Adversarial Fuzzing (`H11`), Output Hygiene (`H12`), Upstream Integration & Master Verification
- **Status:** COMPLETED & VERIFIED (Master Regression Verification Verdict: **PASS**)
- **Built & Verified:**
  - `arena/fuzz_c11_engines.c` + `arena/run_cycle7_fuzz_and_hygiene.py` — `150,001` deterministic ASan/LSan/UBSan executions across `23/23` exports of `rawscan_fast.c` & `hearthprobe_core.c` (`4,802.7 exec/s`) + `1,100` Python structure-aware mutation cases + `D6-08..D6-11`, `NEG-11`, and 3-run canonical determinism. Caught and fixed **9 real bugs** (`C11-BUG-01..04`, `PY-BUG-01..05`).
  - `docs/HEARTHAV_INTEGRATION_PLAN.md` + `docs/proposed_upstream_fixes.patch` (`git apply --check CLEAN`) — Phased `4.1.x` → `5.0 GA` upstream rollout plan and Branch 1 ↔ Branch 2 contracts.
  - `arena/run_master_verification.py` → `reports/master_verification_summary.json` — Independently verified both native C11 shared libraries (`23/23` exports + `11/11` live functional checks), `7/7` Blue-Team unit suites (`61` tests/groups), `4/4` upstream HearthAV offline suites (`81/81` tests, **`0` regressions**), and all `6` final scorecards (`9/9` cross-checks, **`20/20` bypasses defeated**, **`0.00 pp`** blind-holdout variance).
  - Updated `docs/HYPOTHESES_AND_TEST_MATRIX.json` (`6/12` `verified`: `H3, H4, H6, H8, H10, H12`; `6/12` `partially_verified` with honest physical-VM/CI follow-ups: `H1, H2, H5, H7, H9, H11`; `0` open/failed) and authored the definitive publication-grade report `docs/FINAL_RESEARCH_REPORT.md`.
