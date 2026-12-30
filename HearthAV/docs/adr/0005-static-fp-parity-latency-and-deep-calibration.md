# ADR-0005: Static False-Positive Reduction, Py↔Rs Parity, Latency Bounds & Deep/Runtime Calibration

- **Status:** Accepted
- **Date:** 2026-12-29
- **Pillars / Triggers:** CIRS Tier 3 (high-blast-radius scanning/ELF/ACG/Deep/monitoring modules), `>= 3` subsystems (`scanning`, `hearth-probe`, `immune`, `monitoring`/`hearth-fusion`), Regime-3 dual-language parity (`HearthAV/src/scanning/` ↔ `HearthAV/core/crates/hearth-probe/`, `hearth_mesh_rules.py` ↔ `hearth-fusion::mesh`).
- **Supersedes / Extends:** Extends [ADR-0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md) (Regime-3 parity).
- **Evidence Basis:** `HearthAV-Research-Data` (`scan-data/` v1 & `ambient-data/` v1, commit `121b5a3`), strict `train+val` TESSERACT audit (`research/refinement_audit_v1/`).

## Context

Empirical air-gapped probing across 4 benign Linux distros and 2 red-team distros (`1,515,403` unique files, `290,638` counterfactual triplets, `281,268` exact 16-channel benign runtime samples, **zero ClamAV**) identified structural root causes degrading precision, parity, latency tail, and counterfactual routing:

1. **Benign FPR (`AM-07`):** `0.4464%` Py / `0.4066%` Rs (`train+val` strict benign `N = 238,559`) driven by detached GNU `.debug` `SHT_NOBITS` sections, non-Linux DSP/MCU RWX firmware, SYSLINUX COM32R modules, `ET_REL`/UEFI embedded-ELF carves, binary GNU Gettext `.mo` catalogs, erased compressed-stream virtual paths (`bash.1.gz!gzip`), troff comment preambles, and bare-token matching in C headers/`.symbols`/`.md5sums`/AppArmor/APT/`.service`/PPD files.
2. **Py↔Rs Parity (`AM-24`):** Cohen's `κ = 0.6900` driven by missing Rust GNU `ar` `//` long-name parsing + clean-`ar` carve cascade, missing Rust doc-prose suppression, Stage 2 signal-name drift, Ruby/Perl rule drift, and Python `klen < 4` XOR false positives.
3. **Latency Tail (`AM-23`):** Python `p99 = 158.69 ms` (`4,958 > 250 ms`), Rust `p99 = 22.11 ms` (`938 > 250 ms`) driven by Rust `.a` carving cascade, Python `.mo` binary text scanning, redundant Stage 1 worklist fan-out, CPython column-XOR loops, and unbounded multi-member archive scans.
4. **Counterfactual Calibration (`HearthProbe Deep v1`):** Missing `base_rate=DEFAULT_BASE_RATE` (`0.05`) inflated clean `cf_unowned` risk to `~50.0`; unconditioned `microvm_recommended` escalated clean unowned binaries (`36,254` hits) and `39` `T4` truncated tampered binaries; `_magic_nature` misclassified `.gem` and `.mo`.
5. **Runtime Robustness (`HearthImmune ML v2` & `HearthMesh`):** Hardcoded `dt=2.0` caused stale `kworker_*` `state_norm` persistence (`0.97–0.99` in `P11`/`P12`); global `inotify` `rename_unlink_rate` tripped `xv[12] > 0.010` on trusted benign writes; `dpkg-query` and GCC backend tools (`cc1`, `cc1plus`, `collect2`, `as`, `ar`, `ranlib`) were missing from verified benign role maps.

## Decision

Implement **root-cause, anti-spoofing, Regime-3 synchronized** fixes (`R1`–`R11`) with zero hardcoded distro package allowlists and zero ClamAV:

1. **R1 (Rust `stage0`):** Implement GNU SVR4 `//` string-table resolution in `parse_ar_archive` with traversal validation on resolved names, and avoid falling through to `carve_non_zero_magics()` on cleanly parsed root archives.
2. **R2–R3 (Py `hearthprobe_binary_elf.py` + `hearthprobe_polyglot.py` ↔ Rs `stage3/elf.rs` + `stage0/polyglot.rs`):** Skip `SHT_NOBITS` init/fini/preinit array checks; scope ELF W^X rules to Linux-host ISAs `{3, 8, 20, 21, 22, 40, 62, 183, 243, 258}`; exempt structurally verified SYSLINUX COM32R modules (`EM_386`, `DT_NEEDED` `*.c32`, zero raw syscall shellcode/suspicious cribs); skip standalone `carve.embedded_elf` for `ET_REL` or valid PE/COFF UEFI hosts (`Subsystem ∈ {10, 11, 12}`) without Stage 3 findings.
3. **R4–R5 (Py ↔ Rs Stage 1/2/3):** Add structurally validated GNU Gettext `.mo` magic detection (LE/BE, `revision <= 1`, bounds-checked string tables); preserve compressed inner virtual paths (`bash.1.gz!gzip` → `bash.1`); broaden troff/texinfo/changelog doc-prose suppression (strictly disabled on `#!` shebangs or Stage-1 decoded views) and port identically to Rust `stage2`.
4. **R6 & R8 (Py ↔ Rs Stage 2):** Require call syntax for `memfd_create`/`fexecve`/`execveat`/`ptrace`; require write/install verb context for `systemd_generator`; add non-executable declarative format guards (AppArmor, APT RFC-822, PPD, systemd `Description=`/`Documentation=`); synchronize Stage 2 signal names (`ACG_PERSIST_LOADER_HIJACK`, `ACG_PERSIST_TRANSIENT_LOTL`, `ACG_PERSIST_SCHEDULED_LINK`) and Ruby/Perl `REMOTE_FETCH` + `ACG_STAGED_REMOTE_EXEC` gating.
5. **R7 (Py ↔ Rs Stage 1 & containers):** Harden `klen < 4` XOR acceptance criteria; prefix-filter CPython column-XOR candidates; bound redundant Stage 1 worklist fan-out and homogeneous multi-member archive scans while prioritizing executable/script/hook members.
6. **R9 (`hearthprobe_deep.py`):** Explicitly pass `base_rate=DEFAULT_BASE_RATE` (`0.05`); gate `microvm_recommended` on active anomalies or high dissonance/uncertainty while keeping `T4` truncated tampered binaries decisive without MicroVM; add `ustar` TAR and validated `.mo` magic in `_magic_nature`.
7. **R10–R11 (`hearth_immune_ml.py`, `hearth_mesh_rules.py` ↔ `hearth-fusion::mesh`):** Add optional `obs_ts: float | None = None` elapsed-time `dt` clamping (`[0.1, 3600.0] s`, preserving default `dt=2.0` compatibility); widen `xv[12]` calm-gate to `0.080` **only** when `orig == 0` and `xv[13] <= 0.030`; add `dpkg-query` (`Pkg`) and `cc1`, `cc1plus`, `collect2`, `as`, `ar`, `ranlib` (`Build`) to canonical trusted-prefix role maps in both Python and Rust.

## Consequences & Verification

- Preserves zero-`unsafe` Rust, clippy indexing/unwrap denials, downward-only DAG, file/function LOC ceilings, and existing TCB/BPF freeze boundaries (`confinement/{lsm,sensor}/` untouched).
- Every suppression guard is paired with an adversarial anti-spoofing regression test and audited by an independent read-only Red-Team subagent (Laws 4 & 5) before one-shot evaluation on held-out `test` splits (`scan-data/` and `ambient-data/`).
