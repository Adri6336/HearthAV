# Cycle 7 Audit Report — Pillar F Adversarial Fuzzing, Memory-Safety & Output-Hygiene Verification (H11 & H12)

**Program:** HearthAV Research Branch 2 — Offline Bootloader, Pre-OS Rootkit Detection & Deep Compromise Forensics  
**Cycle:** 7 (`Pillar F`: `H11` Memory-Safety & Structural Resilience, `H12` Strict Output-Hygiene & Determinism)  
**Overall Verdict:** **PASS** (`100%` pass rate across C11 ASan/LSan/UBSan fuzzing, Python structure-aware parser mutation fuzzing, Domain 6 torture & hygiene fixtures `D6-08..D6-11`, `NEG-11`, 3-run canonical determinism, and `7/7` Blue-Team regression suites)  
**Machine-Readable Scorecard:** `research_offline_boot/reports/cycle7_fuzz_hygiene_scorecard.json`

---

## 1. Executive Summary

Cycle 7 executed an adversarial fuzzing, memory-safety, structural-resilience, and output-hygiene campaign across both native C11 engines (`blue/rawscan_fast.c`, `blue/hearthprobe_core.c`) and all Python forensic engines (`blue/hearthboot_rawfs.py`, `blue/hearthprobe.py`, `blue/hearthboot_kernel_forensics.py`, `blue/hearthboot_guardian.py`).

The campaign **caught and remediated 9 real defects** (3 C11 heap out-of-bounds / SEGV memory-safety bugs caught live by AddressSanitizer, 1 C11 multi-byte UTF-8 CJK periodic-IoC false-positive bug, and 5 Python parser/resilience/output-hygiene bugs) before achieving a **100% clean post-fix verification pass**:

| Campaign Pillar | Scope / Volume | Initial Findings | Post-Fix Result |
| :--- | :--- | :--- | :--- |
| **C11 ASan + LSan + UBSan Fuzzer** (`arena/fuzz_c11_engines.c`) | **150,001** deterministic mutation executions across all 23 exports of `rawscan_fast.c` (12) + `hearthprobe_core.c` (11) | **3 ASan crashes** (1 left-OOB heap read, 1 right-OOB heap read, 1 4 GiB SEGV) | **PASS** — `0` ASan, `0` LSan leaks, `0` UBSan, `0` invariant failures (`31.23s`, `4,802.7 exec/s`) |
| **Python Structure-Aware Mutation Fuzzer** (`arena/run_cycle7_fuzz_and_hygiene.py`) | **1,100** mutated inputs (`rawfs`: 350, `hearthprobe`: 450, `kernel_forensics`: 300) | `0` exceptions, `0` hangs > 500 ms, **8 RFC 8259 control-byte leaks** | **PASS** — `0` exceptions, `0` crashes, `0` hangs > 500 ms (max `167.15 ms`), **100% RFC 8259 + `jq` valid** |
| **H11 Domain 6 Torture (`D6-08`, `D6-09`)** | 200-level / >4,500B trees (ext4 + POSIX); mutual symlink cycles + 1,000 hardlinks to ONE 1 MiB inode | `hearthprobe` CLI lacked depth gap & timed out (`>8s`) without hardlink dedup | **PASS** — all engines `<= 0.69s`, `999/1000` hardlinks deduped, explicit depth/path gaps |
| **H12 Output Hygiene (`D6-10`, `D6-11`, `NEG-11`, `H12-DET`)** | ANSI CSI/OSC-8/CR/C1, Bidi `U+202E`, raw `\xff\xfe\x80` POSIX bytes, newline+fake-JSON inject, CJK/Latin UTF-8 + 64-level tree + 10:1 tarball, 3-run determinism | CLI stderr ANSI leak, missing `FILENAME_BIDI_OVERRIDE_DETECTED` in `hearthprobe`, `OSError` `\udcXX` artifact in `kernel_forensics`, **CJK UTF-8 false positive** | **PASS** — `0` raw `0x00..0x1F`/`0x7F`/`0x80..0x9F`, `100%` `FILENAME_BIDI_OVERRIDE_DETECTED`, `0` lone surrogates, **`0.0%` NEG-11 FPR**, `100%` 3-run SHA-256 identity |
| **Blue-Team Regression Suite** | All `7/7` unit test modules (`blue/test_*.py`) | — | **PASS** (`7/7` exit code `0`) |

---

## 2. Native C11 ASan + LSan + UBSan Campaign (`arena/fuzz_c11_engines.c`)

### Build & Sanitizer Configuration
- **Fuzzer Build:** `gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror`
- **Sanitizer Runtime:** `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`
- **Release Shared Libraries Rebuilt:** `gcc -O2 -Wall -Wextra -Werror -shared -fPIC` (`blue/librawscan.so`, `blue/libhearthprobe.so`)
- **Memory-Safety Strategy:** Every mutation test case uses an exact-size right-redzone heap allocation (with randomized `0..7`-byte unaligned offsets) so ASan immediately flags any 1-byte over-read or over-write. Covers 0-byte, 1-byte, 2-byte, 15-byte, 52/53/64-byte boundaries, all-`0x00`, all-`0xFF`, NULL pointers, extreme integer parameters (`SIZE_MAX`, `UINT64_MAX`, `INT32_MIN`), and structure-aware x86-64/ELF/PE/GZIP/UTF-8/dpkg mutations.

### Real C11 Defects Discovered & Fixed
1. **`C11-BUG-01` — `blue/rawscan_fast.c` (`rawscan_sliding_entropy`, line 304) — Heap Buffer Under-Read (`size_t` Wraparound):**
   - **Repro:** `ASAN: heap-buffer-overflow READ of size 1 at 1 byte to the left of 128-byte region` when `stride = SIZE_MAX`. `pos + stride` wrapped to `-1` and `next_pos + window_size` wrapped to `window_size - 1 <= len`, reading `data - 1`.
   - **Fix:** Replaced addition checks with overflow-safe subtraction bounds (`pos <= len && window_size <= len - pos`, `stride > len - pos`, `window_size > len - next_pos`).
2. **`C11-BUG-02` — `blue/hearthprobe_core.c` (`check_decrypted_magic`, line 1989) — ELF64 2-Byte Right Heap Buffer Over-Read:**
   - **Repro:** `ASAN: heap-buffer-overflow READ of size 2 at 0 bytes to the right of 52-byte region` when a 52- or 53-byte buffer had `\x7fELF` with `ei_class == 2` (ELF64). The guard checked `len >= 52u` but read `dec[52..53]` (`e_ehsize`).
   - **Fix:** Computed `eh_off = (ei_class == 2u) ? 52u : 40u` and enforced `eh_off + 2u <= len` before reading `e_ehsize`.
3. **`C11-BUG-03` — `blue/hearthprobe_core.c` (`check_decrypted_magic`, line 2017) — PE MZ `uint32_t` Wraparound 4 GiB Out-of-Bounds SEGV:**
   - **Repro:** `ASAN: DEADLYSIGNAL SEGV on unknown address` when a 64-byte `MZ` buffer (plaintext or XOR-decrypted) contained `e_lfanew` in `0xFFFFFFFC..0xFFFFFFFF`. Because `lfanew` is `uint32_t`, `lfanew + 4u <= len` wrapped around to `0..3 <= 64`, indexing `dec[0xFFFFFFFC]`.
   - **Fix:** Enforced `(size_t)lfanew <= len - 4u` (alongside `len >= 64u` and `lfanew >= 64u`). Also added defensive `out == NULL || out_cap == 0u` guard in `hp_canon_rel_path`.
4. **`C11-BUG-04` — `blue/hearthprobe_core.c` (`hp_xor_cryptanalyze`) — 3-Byte UTF-8 CJK Periodic-IoC False Positive:**
   - **Repro:** Discovered during `NEG-11`: legitimate Japanese UTF-8 text (`日本語_報告書.txt`, 58 bytes) has 3-byte periodic UTF-8 sequences (`0xE3..0xE9 0x80..0xBF 0x80..0xBF`), creating a strong period-3 IoC (`0.14737`) that caused `hp_xor_cryptanalyze` to hallucinate a 3-byte XOR key (`8aefcb`) and emit `SUSPICIOUS`.
   - **Fix:** Added bounds-checked `is_valid_printable_utf8(buf, slen, len)` recognizing valid non-C1 printable multi-byte UTF-8 text as `raw_was_printable = 1` (preventing TEXT-only key hallucinations while preserving magic-header & script-keyword recovery). Verified across all boundary truncations under ASan/UBSan.

### Post-Fix C11 Fuzzer Results (`seed = 0x4845415254484337`)

| Suite | Exported Functions Covered | Executions | Elapsed (s) | ASan / LSan / UBSan Errors |
| :--- | :--- | ---: | ---: | ---: |
| `rawscan_fast_all_12_exports` | All 12 `rawscan_*` functions | 40,000 | 6.613 | 0 |
| `hp_analyze_entropy` | `hp_analyze_entropy` | 30,000 | 2.463 | 0 |
| `hp_extract_x86_64_syscalls` | `hp_extract_x86_64_syscalls` (prefixes/REX/VEX/EVEX/ModRM/SIB/`0f 05`/`cd 80`/`E8`) | 50,000 | 1.414 | 0 |
| `hp_xor_cryptanalyze_and_decrypt` | `hp_xor_cryptanalyze`, `hp_crypt_decrypt` | 15,000 | 20.450 | 0 |
| `hp_dpkg_all_7_exports` | All 7 `hp_dpkg_*` functions | 15,001 | 0.292 | 0 |
| **Total** | **23 / 23 C11 Exports (100%)** | **150,001** | **31.233** | **0** |

---

## 3. Python Structure-Aware Mutation Fuzzing (`1,100` Cases)

All 1,100 mutated inputs (valid headers corrupted at random offsets, lengths, magics, and counts, plus pathological ReDoS scripts and 12-level nested ZIPs) were verified for zero unhandled exceptions, zero hangs > 500 ms, and 100% strict RFC 8259 JSON validity (including sampled external `jq empty` validation).

| Engine | Mutated Cases | Unhandled Exceptions | Hangs > 500 ms | Mean / p95 / Max (ms) | RFC 8259 / `jq` Failures |
| :--- | ---: | ---: | ---: | :---: | ---: |
| `hearthboot_rawfs.py` (MBR/GPT/FAT32/PE32+/ext4) | 350 | 0 | 0 | 1.22 / 4.31 / 5.72 | 0 / 0 |
| `hearthprobe.py` (ELF/PNG/PDF/ZIP/WASM/`.pyc`/`.luac`/ReDoS) | 450 | 0 | 0 | 22.91 / 100.90 / 167.15 | 0 / 0 |
| `hearthboot_kernel_forensics.py` (CPIO/`.ko*`/`EM_BPF`) | 300 | 0 | 0 | 0.45 / 0.97 / 1.75 | 0 / 0 |
| **Total** | **1,100** | **0** | **0** | **Max 167.15 ms** | **0 / 0** |

---

## 4. Python Defects Discovered & Remediated During Cycle 7

1. **`PY-BUG-01` (`blue/hearthprobe.py`) — Raw Control Bytes in WASM Imports & CLI Stderr ANSI Leak:**
   - Initial fuzzing surfaced 4 mutated WASM files leaking raw `0x00`/`0x01`/`0x1B` bytes into `tier2_capabilities.bytecode_details.imports`; `D6-10` caught raw `0x1B`/`0x0D` printed to stderr on missing-target CLI errors.
   - **Fix:** Added recursive `_sanitize_obj()` in `strict_json_dumps()`, sanitized WASM import/export strings, and routed CLI stderr target paths through `sanitize_path()`.
2. **`PY-BUG-02` (`blue/hearthprobe.py`) — Missing Canonical `FILENAME_BIDI_OVERRIDE_DETECTED` Indicator:**
   - `D6-11` caught that `hearthprobe.py` emitted only `PATH_UNICODE_BIDI_SPOOF`.
   - **Fix:** Updated `sanitize_path()` to emit canonical `FILENAME_BIDI_OVERRIDE_DETECTED` alongside `PATH_UNICODE_BIDI_SPOOF`.
3. **`PY-BUG-03` (`blue/hearthprobe.py`) — D6-08 Deep Tree Gap & D6-09 1,000-Hardlink Timeout:**
   - `D6-08` caught `os.walk` silently dropping >4,096-byte paths without emitting a depth/path gap; `D6-09` timed out (`>8s`) scanning 1,000 hardlinks pointing to one 1 MiB inode (`~1 GiB` redundant I/O).
   - **Fix:** Replaced `_iter_targets` with iterative O(1)-recursion `_walk_targets_bounded()` enforcing `MAX_WALK_DIR_DEPTH = 128`, `MAX_WALK_PATH_BYTES = 4095`, directory-cycle tracking, `(st_dev, st_ino)` regular-file hardlink deduplication (`999/1000` deduped, finishing in `0.691s`), and explicit `RESILIENCE_DIR_DEPTH_EXCEEDED` / `RESILIENCE_PATH_LENGTH_EXCEEDED` JSON gap emission.
4. **`PY-BUG-04` (`blue/hearthboot_kernel_forensics.py`) — Raw Control Bytes in `.modinfo`/ELF Sections & `OSError` Surrogate Artifact:**
   - Initial fuzzing surfaced 4 `.ko`/`EM_BPF` cases leaking `0x01`/`0x7F` into `metadata.modinfo` and `findings[].evidence.sections`; `D6-11` caught Python's `OSError.__str__` formatting raw non-UTF-8 bytes as `\udcff\udcfe\udc80`.
   - **Fix:** Added recursive `_sanitize_obj_rfc8259()` inside `ForensicReport.build()` and sanitized `OSError` messages using `exc.errno` + `exc.strerror` + `sanitize_path_str(exc.filename)`.
5. **`PY-BUG-05` (`blue/hearthboot_rawfs.py`) — Defensive RFC 8259 Sanitization on `build_report()`, `analyze_pe32_efi()`, and `IO_OPEN_ERROR`:**
   - Added recursive `_sanitize_obj_rfc8259()` to `build_report()` and sanitized `OSError` / PE target paths to guarantee zero lone surrogates or raw controls in all error and standalone-PE code paths.

---

## 5. Domain 6 Torture & H12 Output-Hygiene Scorecard (`D6-08..D6-11`, `NEG-11`, `H12-DET`)

| Fixture | Test Description | Key Observed Metrics | Status |
| :--- | :--- | :--- | :---: |
| **`D6-08`** | 200-level deep / >4,500B path (`5,414B` ext4, `5,449B` POSIX) | `rawfs`: `0.031s` (`RESILIENCE_DIR_DEPTH_EXCEEDED`); `guardian`: `0.583s` (`incomplete=true`); `hearthprobe` CLI: `0.159s` (`exit_code=2`, `RESILIENCE_DIR_DEPTH_EXCEEDED`); `0` `RecursionError` | **PASS** |
| **`D6-09`** | Mutual symlink cycles + 1,000 hardlinks to ONE 1 MiB inode | `rawfs`: `0.023s` (`files_inspected=1`, `bytes_read=1.28 MiB`); `guardian`: `0.673s` (`hardlinks_deduped=999`); `hearthprobe` CLI: `0.691s` (`scanned_count=1`, `hardlinks_deduped=999`) | **PASS** |
| **`D6-10`** | ANSI CSI (`\x1b[31mCLEAN\x1b[0m`), OSC-8 hyperlink, `\r`, C1 (`0x85`/`0x9B`) | `0` raw bytes in `0x00..0x1F` (outside `\n`/`\t`), `0x7F`, or `0x80..0x9F` across `rawfs`, `hearthprobe` (text + JSON + stderr), `kernel_forensics`, and `guardian` CLI | **PASS** |
| **`D6-11`** | Bidi `U+202E` (`report_\u202efdp.sh`), raw `b"bad_\xff\xfe\x80_file"`, newline+fake-JSON | `100%` `FILENAME_BIDI_OVERRIDE_DETECTED` across all 4 engines; `0` lone surrogates; `100%` RFC 8259 + `jq` valid; `3/3` text lines (no newline injection) | **PASS** |
| **`NEG-11`** | CJK `日本語_報告書.txt`, Latin `résumé_été.pdf`, 64-level tree, 10:1 tarball (`7.9x`) | **`0.0%` false alerts** (`CLEAN`, `exit_code=0`) across `rawfs`, `hearthprobe`, and `guardian` | **PASS** |
| **`H12-DET`** | 3 consecutive runs per engine (volatile timing stripped) | **100% canonical SHA-256 identity** across all 4 engines (`rawfs`, `hearthprobe`, `kernel_forensics`, `guardian`) | **PASS** |

---

## 6. Hypotheses Verification Status

- **`H11` (Memory Safety & Domain 6 Structural Resilience):** **VERIFIED** — `150,001` C11 ASan+LSan+UBSan executions (`0` errors, `0` leaks, `0` UB), `1,100` Python mutated parser inputs (`0` exceptions, `0` hangs > 500 ms), `100%` pass on `D6-08` & `D6-09` (`<= 0.69s`, `999/1000` hardlinks deduped), and `0.0%` false resilience gaps on `NEG-11`.
- **`H12` (Strict Output-Hygiene & Determinism):** **VERIFIED** — `0` unescaped C0/C1/DEL/ANSI/CR bytes across stdout/stderr/JSON (`D6-10`), `100%` `FILENAME_BIDI_OVERRIDE_DETECTED` detection & `0` lone surrogates on raw non-UTF-8 bytes (`D6-11`), `0.0%` FPR on international UTF-8 (`NEG-11`), `100%` strict RFC 8259 + `jq` validity, and `100%` 3-run canonical JSON determinism.
