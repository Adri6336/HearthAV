import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel ASan/UBSan C11 & Python Mutation Fuzzing (H11/H12) + HearthAV Upstream Integration Blueprint")

fuzz_prompt = r"""You are the Principal Fuzzing, Memory-Safety & Output-Hygiene Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/HYPOTHESES_AND_TEST_MATRIX.json` (H11 & H12) and inspect our two C11 engines (`blue/rawscan_fast.c`, `blue/hearthprobe_core.c`) and Python engines (`blue/hearthboot_rawfs.py`, `blue/hearthprobe.py`, `blue/hearthboot_kernel_forensics.py`, `blue/hearthboot_guardian.py`).

Execute a real, thorough **Pillar F Adversarial Fuzzing & Output-Hygiene Verification Campaign** covering `H11` and `H12`:

1. **Native C11 ASan + UBSan Mutation Fuzzing Harness (`arena/fuzz_c11_engines.c`)**:
   - Write a real C11 deterministic PRNG + structure-aware mutation fuzzer in `arena/fuzz_c11_engines.c` that directly calls ALL exported functions of `blue/rawscan_fast.c` AND `blue/hearthprobe_core.c` across **at least 100,000 mutation executions total** (split across: `hp_analyze_entropy`, `hp_extract_x86_64_syscalls` with edge-case x86-64 prefix/REX/ModRM/SIB/`0f 05`/`E8` mutations, `hp_xor_cryptanalyze`, `hp_dpkg_*`, and `rawscan_fast.c` CRC32/entropy/slack functions — including 0-byte, 1-byte, 2-byte, 15-byte, unaligned, all-0xFF, all-0x00, and boundary sizes!).
   - Compile with:
     `gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror`
     (note: if `-fsanitize=address` has any sandbox ptrace/LSan quirk, test with `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` first, and if ASan itself runs cleanly with leak detection, even better!).
   - **If ASan or UBSan finds ANY out-of-bounds read/write, signed-integer overflow, shift UB, null deref, or uninitialized read -> IMMEDIATELY FIX the bug in `blue/rawscan_fast.c` or `blue/hearthprobe_core.c`, recompile BOTH the ASan/UBSan fuzzer AND the release `-O2 -Wall -Wextra -Werror -shared -fPIC` `.so` binary, and re-run until 100,000+ executions pass with 0 errors!**

2. **Python Structure-Aware Parser Mutation Fuzzer & Domain 6 Full Torture + H12 Output-Hygiene Suite (`arena/run_cycle7_fuzz_and_hygiene.py`)**:
   - Run **1,000+ structure-aware mutated inputs** (valid seed headers corrupted at random offsets/lengths/magic/counts) across:
     - `hearthboot_rawfs.py` (mutated MBR/GPT/FAT32/PE32+/ext4 images)
     - `hearthprobe.py` (mutated ELF/PNG/PDF/ZIP/WASM/`.pyc`/`.luac` + pathological ReDoS-attempt scripts + deep nested archives)
     - `hearthboot_kernel_forensics.py` (mutated multi-segment CPIO, `.ko*` module sigs, `EM_BPF`)
   - Verify **0 unhandled exceptions, 0 crashes, 0 hangs > 500 ms**, and **100% strict RFC 8259 JSON validity** on every single output!
   - Run the explicit **`H11` & `H12` Domain 6 Torture & Hygiene Suite**:
     - `D6-08`: 200-level deep / >4,500-byte path ext4/dir tree (must terminate cleanly within <= 2s, emit path/depth gap, 0 `RecursionError`!).
     - `D6-09`: Mutual symlink cycles & **1,000 hardlinks pointing to ONE 1 MiB inode** (must deduplicate by inode so it scans ~1 MiB instead of 1 GiB, finishing in <= 2s!).
     - `D6-10`: Hostile ANSI CSI (`\x1b[31mCLEAN\x1b[0m`), OSC-8 hyperlink, and `\r` carriage-return terminal-spoofing filenames — verify **0 raw bytes in `0x00..0x1F`, `0x7F`, or `0x80..0x9F`** appear unescaped in stdout/stderr or JSON strings!
     - `D6-11`: Unicode Bidi override (`U+202E` RLO spoofing e.g. `report_\u202efdp.sh`), raw non-UTF-8 POSIX bytes (`b"bad_\xff\xfe\x80_file"`), and newline + injected fake-clean JSON record filename — verify **100% detection of `FILENAME_BIDI_OVERRIDE_DETECTED`**, **0 lone JSON surrogates (`\udc80`..`\udcff`)**, and **100% strict RFC 8259 validity**!
     - `NEG-11`: Legitimate international UTF-8 filenames (CJK `日本語_報告書.txt`, accented Latin `résumé_été.pdf`, 64-level deep normal tree, 10:1 normal tarball) -> **`0.0%` false Bidi/encoding/resilience alerts!**
   - **If ANY test in D6-08..D6-11 or NEG-11 fails -> fix the Blue-Team module cleanly and re-run!**

3. Save the complete machine-readable Cycle 7 Fuzz & Hygiene scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle7_fuzz_hygiene_scorecard.json`
   and write a crisp audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle7_fuzz_report.md`.
   Clean up any temporary `/tmp` fuzz files afterwards. Return a concise summary via finish."""

integration_prompt = r"""You are the Principal HearthAV Integration & Upstream Remediation Architect for Research Branch 2.
Read:
- `/home/self/Repo/Security/HearthAV Research 2/HearthAV/core/system/hearth-recovery.service`
- `/home/self/Repo/Security/HearthAV Research 2/HearthAV/core/bins/hearth-recovery/src/main.rs`
- `/home/self/Repo/Security/HearthAV Research 2/HearthAV/offline.py`
- `/home/self/Repo/Security/HearthAV Research 2/HearthAV/recovery.py`
- `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/01_existing_stack_audit.md`
- `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/ARCHITECTURE.md`

DO NOT modify files inside `HearthAV/` directly (keep upstream clean and reviewable). Instead, produce two concrete, review-ready engineering deliverables inside `research_offline_boot/docs/`:

1. **`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/HEARTHAV_INTEGRATION_PLAN.md`**:
   - Phased rollout plan showing exactly how **HearthBoot** (Pre-OS Signed UKI + TPM2 Attestation + Zero-Mount Raw Disk Forensics + Pillar C Kernel/Initramfs/eBPF + Cross-View Truth) and **HearthProbe** (5-Tier Deep File Investigation Engine Beyond ClamAV) integrate into HearthAV 4.2 / 5.0 cleanly alongside Research Branch 1 (live detection & live scanning).
   - Clear interface contracts between Branch 1 (live daemon producing signed `hearthboot-live-snap-v1` snapshots + sharing HearthProbe C11 `libhearthprobe.so` static/deobf/syscall tiers!) and Branch 2 (offline pre-OS Guardian UKI consuming `V_live` + raw disk truth + returning TPM-signed offline reports to the live HearthAV desktop UI).
   - Concrete UKI kernel config hardening checklist (`CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_MODULES=n`, `CONFIG_NET=n`, `CONFIG_KEXEC=n`, seccomp/Landlock worker isolation) and honest hardware/firmware trust-boundary guidance for end users.
   - Exact prioritized upstream bug/defect remediation list (`H-01`/`H-02` `hearth-recovery.service` `ConditionPathExists`, `H-03` TOCTOU `O_NOFOLLOW`, `O-01..O-09`, `V-05..V-09`, `I-03/I-04`).

2. **`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/proposed_upstream_fixes.patch`**:
   - A clean, valid unified diff (`diff -u` format, line-accurate against the current `HearthAV/` tree!) proposing the highest-impact immediate upstream hardening fixes:
     (a) Fixing `HearthAV/core/system/hearth-recovery.service` (`H-01`/`H-02`: removing the `ConditionPathExists=/etc/hearthd/firewall` bypass so managed recovery always activates even if `/etc/hearthd/firewall` is deleted offline!),
     (b) Hardening `HearthAV/offline.py` (`O-02` case-insensitive FAT32 `esp/loader/random-seed`, `O-03` covering all `/etc/sudoers.d/*`, `O-09` RFC 8259 non-UTF-8 safe encoding),
     (c) Hardening `HearthAV/recovery.py` (`V-08` severity-prioritized non-floodable finding buckets so critical matches/reviews are never evicted by noisy gap/archive floods).
   - Verify with `git apply --check research_offline_boot/docs/proposed_upstream_fixes.patch` (dry-run check ONLY — do not actually apply!) so we know 100% the patch applies cleanly to the current `HearthAV/` codebase!

Return a concise summary of both deliverables via finish."""

res_p1 = await parallel(
    [
        ("Principal Fuzzing & Hygiene Engineer", fuzz_prompt),
        ("HearthAV Integration Architect", integration_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: Master Regression Verification Across ALL 12 Hypotheses (H1-H12) & Final Scientific Synthesis")

final_prompt = r"""You are the Principal Research Director & Independent Verification Chair for HearthAV Research Branch 2.

Perform the final scientific verification and synthesis for the entire multi-cycle R&D program:
1. Write and run a **Master Regression Verification Runner** at:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_master_verification.py`
   that:
   - Verifies all C11 shared libraries (`blue/librawscan.so`, `blue/libhearthprobe.so`) load cleanly and pass native checks.
   - Runs ALL Blue-Team unit test suites (`test_*.py` in `research_offline_boot/blue/`) AND runs the existing upstream HearthAV offline tests (`HearthAV/test_offline_reader.py`, `test_platform.py`, `test_recovery.py`, `test_inspection.py`) to confirm 0 upstream regressions!
   - Reads and cross-validates ALL final machine-readable scorecards:
     - `reports/cycle2_arena_scorecard_final.json` (H2, H3, H4)
     - `reports/cycle3_arena_scorecard_final.json` (H7, H8 + 500-file `/usr/bin` calibration + Head-to-Head vs `scanner.py`)
     - `reports/cycle4_arena_scorecard_final.json` (H5, H6 + 100-module `/lib/modules/` calibration)
     - `reports/cycle5_arena_scorecard_final.json` (H1, H9, H10 + real `hearth-recovery` audit)
     - `reports/cycle6_wargame_scorecard_final.json` (Full-stack 9-scenario E2E APT wargame + SEAM-01..03)
     - `reports/cycle7_fuzz_hygiene_scorecard.json` (H11 ASan/UBSan 100k+ fuzzing + Python mutation fuzzing + D6-08..D6-11 + H12 hygiene)
   - Outputs `reports/master_verification_summary.json`.
2. Update `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/HYPOTHESES_AND_TEST_MATRIX.json` so every hypothesis `H1` through `H12` includes its verified `status` (`"verified"` or `"partially_verified"` — be 100% scientifically honest if e.g. real QEMU/KVM OVMF+swtpm hardware-level testing or 10M LibFuzzer CI runs remain future physical-VM follow-ups vs what was verified in our sandbox!) and exact `verified_metrics` referencing the exact report JSON file!
3. Write the definitive, publication-grade executive & scientific final report at:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/FINAL_RESEARCH_REPORT.md`
   covering:
   - Executive Summary & Breakthrough Contributions (HearthBoot + HearthProbe beyond ClamAV)
   - Complete 12-Hypothesis Verification Table (`H1`–`H12`) with exact quantitative metrics (TPR, FPR on real Linux corpora, lift over existing scanner, throughput MB/s, peak RSS MiB, ASan/UBSan fuzzing results, blind-seed variance)
   - Complete Red-Team vs Blue-Team Adversarial Escalation Ledger (all **20 novel bypasses** across Cycles 2–6: `BYP-01..04`, `BYP3-01..05`, `BYP4-01..04`, `BYP5-01..04`, `SEAM-01..03` — before vs after!)
   - Honest Engineering Limits, Residual Threats & Next-Horizon R&D (QEMU/OVMF/swtpm live-boot CI, ARM64 decoder parity, Btrfs/XFS/F2FS zero-mount parsers, SPI/UEFI firmware hardware limits, and synergy with Research Branch 1)
   - Complete Reproducibility Guide (exact commands to re-run any arena, fuzzer, or unit suite).

Return a crisp executive summary of the master verification and final scientific conclusions via finish."""

final_summary = await agent(final_prompt, schema={"type": "string"}, role="Principal Research Director")
log("[Phase 2 Final Synthesis]", final_summary[:650])
print(final_summary)
