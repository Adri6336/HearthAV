# HearthAV Next-Gen R&D — Round 0 Scientific Baseline Report

**Document ID:** `RND-00-BASELINE`  
**Date (UTC):** `2026-12-18T06:29:20Z`  
**Division:** Chief Blue-Team Architecture & Scientific Verification Lab  
**Data Sources:**  
- [metrics.jsonl](file:///home/self/Repo/Security/HearthAV%20Research%201/research/benchmarks/metrics.jsonl)  
- [round_0_hearthav_static.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/benchmarks/round_0_hearthav_static.json)  
- [round_0_hearth_scan_worker.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/benchmarks/round_0_hearth_scan_worker.json)  
- [round_0_clamav.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/benchmarks/round_0_clamav.json)  

---

## 1. Executive Summary

Round 0 establishes the unmodified empirical baseline of HearthAV's current static inspection stack (`hearthav_static` in `HearthAV/scanner.py` + `inspection.py`, `hearth_scan_worker` Rust `yara-x` worker) alongside `clamav` (`ClamAV 1.5.5`, DB rev `28214`, EICAR-verified) across a **405-file, 36.33 MiB** benchmark corpus (**71** benign-synthetic malicious evasion fixtures spanning Tiers 1–4, **22** adversarial benign lookalikes, **300** real Linux OS files, and **12** parser-DoS fuzz fixtures).

**Key Empirical Findings:**
1. **ClamAV achieves 0.00% TPR (0/71)** on every synthetic evasive, exotic-language, stripped-binary, and zero-day-morphology specimen despite verified EICAR signature functionality, while imposing a **980.11 MiB peak RSS**, **10.75 s cold start**, and **4.32 MB/s** throughput.
2. **HearthAV's current combined static stack detects only 28.17% (20/71)** in union (`hearthav_static`: **19.72% [14/71]**; `hearth_scan_worker`: **16.90% [12/71]**) and **0.00% (0/21) on Tier 4 APT-grade specimens**. **51 of 71 malicious fixtures (71.83%) completely evade all three engines.**
3. **Zero-Symbol Stripped Binaries are a near-total blind spot:** `compiled_binaries` TPR is **7.14% (1/14)** for `hearthav_static` (catching only the trivial Tier 1 `.pdf`-masqueraded ELF) and **0.00% (0/14)** for both `hearth_scan_worker` and `clamav`.
4. **False-positive leakage already exceeds the next-gen 0.2% OS target:** `hearthav_static` hits **0.33% system FPR (1/300)** on `/usr/bin/flatpak`, while `hearth_scan_worker` hits **0.67% system FPR (2/300)** (`/usr/bin/flatpak`, `/usr/lib/python3.10/zipfile.py`) and **4.55% lookalike FPR (1/22)** (`health_check.sh`), giving a **0.93% combined union FPR (3/322)**.
5. **Fuzz resilience is 100% crash/hang-free** across all 3 engines (0 crashes, 0 errors, 0 hangs across 12 fuzz files), though `clamav` spiked to **1,266.49 ms** on `gzip_ratio_bomb.gz` and `hearthav_static` spiked to **67.58 ms** on `redos_quote_chr_storm.py`.

---

## 2. Corpus Composition

| Split | Count | Description |
| :--- | :---: | :--- |
| **Malicious Synthetic (`malicious_synth`)** | **71** | 100% inert synthetic specimens across 4 categories (`obfuscation`: 24, `exotic_languages`: 19, `compiled_binaries`: 14, `unknown_zero_day`: 14) and 4 adversarial tiers (T1: 1, T2: 16, T3: 33, T4: 21; 5.89 MB total). |
| **Benign Lookalikes (`benign`)** | **22** | Realistic developer/ops/system lookalikes (`health_check.sh`, `hello_stripped.elf`, `crc_net_tool.elf`, `app.min.js`, `project_docs.zip`, `docs_backup.tar.gz`, `ok_mod.pyc`, `add_math.wasm`, `Makefile`, `build.rs`, `tasks.json`, `CLAUDE.md`, `mcp.json`, `icon_assets.py`, etc.). |
| **Real Linux OS Files (`benign_system`)** | **300** | 120 `/usr/bin` ELFs (`usr_bin_elf`), 120 Python 3.10 stdlib modules (`python_stdlib`), 60 `/etc` & `/usr/share` configs/scripts (`etc_usr_share`). |
| **Parser-DoS Fuzz (`fuzz`)** | **12** | Truncated/corrupt ELFs, gzip ratio bomb, 12-deep nested ZIP, path-traversal corrupt ZIP, ReDoS quote/`chr()` storm, giant Base64 noise, malformed LEB128 WASM, invalid UTF-16 BiDi, 0-byte/1-byte edge cases. |
| **Total Scanned** | **405** | **36,331,620 bytes (34.65 MiB)** scanned per engine. |

---

## 3. Exact Round 0 Metrics Tables

### 3.1 Overall Detection (TPR), False Positive Rate (FPR) & Coverage

| Metric | `hearthav_static` | `hearth_scan_worker` | `clamav` | Baseline Union (`static ∪ worker ∪ clam`) |
| :--- | :---: | :---: | :---: | :---: |
| **Engine Version** | `scanner.py:inspect_static` | Rust `yara-x` (Landlock+seccomp) | `ClamAV 1.5.5 / 28214` (EICAR OK) | Combined reference |
| **Overall TPR (TP / 71)** | **19.72%** (`14 / 71`) | **16.90%** (`12 / 71`) | **0.00%** (`0 / 71`) | **28.17%** (`20 / 71`) |
| **False Negatives (FN / 71)** | `57 / 71` (80.28%) | `59 / 71` (83.10%) | `71 / 71` (100.00%) | `51 / 71` (71.83%) |
| **Benign Lookalike FPR (FP / 22)** | **0.00%** (`0 / 22`) | **4.55%** (`1 / 22`) | **0.00%** (`0 / 22`) | **4.55%** (`1 / 22`) |
| **Real Linux OS FPR (FP / 300)** | **0.33%** (`1 / 300`) | **0.67%** (`2 / 300`) | **0.00%** (`0 / 300`) | **0.67%** (`2 / 300`) |
| — `/usr/bin` ELF FPR (FP / 120) | `0.83%` (`1 / 120`) | `0.83%` (`1 / 120`) | `0.00%` (`0 / 120`) | `0.83%` (`1 / 120`) |
| — Python stdlib FPR (FP / 120) | `0.00%` (`0 / 120`) | `0.83%` (`1 / 120`) | `0.00%` (`0 / 120`) | `0.83%` (`1 / 120`) |
| — `/etc` & `/usr/share` FPR (FP / 60) | `0.00%` (`0 / 60`) | `0.00%` (`0 / 60`) | `0.00%` (`0 / 60`) | `0.00%` (`0 / 60`) |
| **Combined Benign FPR (FP / 322)** | **0.31%** (`1 / 322`) | **0.93%** (`3 / 322`) | **0.00%** (`0 / 322`) | **0.93%** (`3 / 322`) |
| **Limit-Only Advisories (Mal / Ben / Fuzz)** | `3 / 2 / 1` (`6` total) | `0 / 0 / 0` | `0 / 0 / 0` | `6` total |

### 3.2 Detection Rate (TPR) by Threat Category

| Category | Total | `hearthav_static` | `hearth_scan_worker` | `clamav` | Baseline Union |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`obfuscation`** | 24 | **37.50%** (`9 / 24`) | **20.83%** (`5 / 24`) | **0.00%** (`0 / 24`) | **37.50%** (`9 / 24`) |
| **`exotic_languages`** | 19 | **15.79%** (`3 / 19`) | **15.79%** (`3 / 19`) | **0.00%** (`0 / 19`) | **31.58%** (`6 / 19`) |
| **`compiled_binaries`** | 14 | **7.14%** (`1 / 14`) | **0.00%** (`0 / 14`) | **0.00%** (`0 / 14`) | **7.14%** (`1 / 14`) |
| **`unknown_zero_day`** | 14 | **7.14%** (`1 / 14`) | **28.57%** (`4 / 14`) | **0.00%** (`0 / 14`) | **28.57%** (`4 / 14`) |
| **All Categories** | **71** | **19.72%** (`14 / 71`) | **16.90%** (`12 / 71`) | **0.00%** (`0 / 71`) | **28.17%** (`20 / 71`) |

### 3.3 Detection Rate (TPR) by Adversarial Tier (1–4)

| Tier | Adversary Sophistication | Total | `hearthav_static` | `hearth_scan_worker` | `clamav` | Baseline Union |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **Tier 1** | Trivial masquerade / commodity | 1 | **100.00%** (`1 / 1`) | **0.00%** (`0 / 1`) | **0.00%** (`0 / 1`) | **100.00%** (`1 / 1`) |
| **Tier 2** | Script obfuscation / alternate codecs / non-standard runtimes | 16 | **50.00%** (`8 / 16`) | **18.75%** (`3 / 16`) | **0.00%** (`0 / 16`) | **50.00%** (`8 / 16`) |
| **Tier 3** | Polyglots, container dilution, window gaps, bytecode, supply-chain | 33 | **15.15%** (`5 / 33`) | **27.27%** (`9 / 33`) | **0.00%** (`0 / 33`) | **33.33%** (`11 / 33`) |
| **Tier 4** | Nation-state APT: zero-symbol raw syscalls, wiped packers, eBPF, IOC-free zero-day | 21 | **0.00%** (`0 / 21`) | **0.00%** (`0 / 21`) | **0.00%** (`0 / 21`) | **0.00%** (`0 / 21`) |

### 3.4 Performance, Resource Footprint & Fuzz Stability

| Metric | `hearthav_static` | `hearth_scan_worker` | `clamav` |
| :--- | :---: | :---: | :---: |
| **Startup Time (s)** | `0.0310 s` | **`0.0167 s`** | `10.7488 s` |
| **Total Scan Time (405 files, s)** | `1.4450 s` | **`0.1438 s`** | `8.0130 s` |
| **Throughput (MB/s)** | `23.978 MB/s` | **`240.948 MB/s`** | `4.324 MB/s` |
| **Latency p50 (ms)** | `0.6522 ms` | **`0.0843 ms`** | `9.4019 ms` |
| **Latency p95 (ms)** | `12.5798 ms` | **`0.6796 ms`** | `41.2723 ms` |
| **Latency p99 (ms)** | `50.1138 ms` | **`3.1358 ms`** | `157.9717 ms` |
| **Latency Mean / Max (ms)** | `3.5466 / 187.6539 ms` | **`0.3388 / 54.1950 ms`** | `19.7852 / 1266.4912 ms` |
| **Peak RSS (MB)** | `43.965 MB` | **`29.008 MB`** | `980.105 MB` |
| **Fuzz Suite (12 files, 5000 ms cap)** | **PASS** (`0` crash/err/hang) | **PASS** (`0` crash/err/hang) | **PASS** (`0` crash/err/hang) |
| **Fuzz Max Latency (ms)** | `67.5772 ms` (`redos_quote_chr_storm.py`) | **`1.9610 ms`** (`redos_quote_chr_storm.py`) | `1266.4912 ms` (`gzip_ratio_bomb.gz`) |

> [!IMPORTANT]
> **Resource Efficiency Signal:** `hearth_scan_worker` (Rust + Landlock + seccomp) is **55.7× faster in throughput**, **644× faster in cold start**, and **33.8× smaller in peak RSS** than `clamav`, proving that a sandboxed Rust deep inspector (`HearthProbe`) can run synchronously in sub-millisecond budgets where ClamAV is architecturally unviable.

---

## 4. Forensic Analysis of False Positives & Coverage Limits

### 4.1 Exact Benign False Positives (3 Distinct Files Across 322 Benign Specimens)

| File ID | Path | Triggered Engine(s) | Exact Finding | Root Cause |
| :--- | :--- | :--- | :--- | :--- |
| `benign_system__usr_bin_elf__028__flatpak` | `/usr/bin/flatpak` | `hearthav_static`, `hearth_scan_worker` | `review: Binary contains indicators of in-memory execution` / `yara_x rule match` | Legitimate dynamic ELF sandbox runtime referencing glibc `memfd_create` and `/proc/self/fd/` strings; static string co-occurrence lacks structural/import/raw-syscall context. |
| `benign_system__python_stdlib__119__zipfile.py` | `/usr/lib/python3.10/zipfile.py` | `hearth_scan_worker` | `yara_x rule match (review)` | Stdlib archive module containing `zlib.decompress` alongside docstring/CLI helper keywords triggering uncalibrated `script_obfuscated_eval_payload` YARA-X rule. |
| `benign_lookalikes__health_check.sh` | `corpus/benign/benign_lookalikes/health_check.sh` | `hearth_scan_worker` | `yara_x rule match (review)` | Benign ops script running read-only `systemctl status`, `crontab -l`, and `curl ... -o /tmp/health.json`; YARA-X `script_linux_persistence_dropper` matches raw literal tokens (`crontab`, `systemctl`, `curl `, `/tmp/`) without distinguishing read-only inspection from persistence writes. |

### 4.2 Limit-Only Files (`hearthav_static` — 6 Files)

`hearthav_static` emitted non-blocking `limit:` notices (zero detection) on 3 malicious fixtures (`obfuscation__window_gap_padded.py`, `obfuscation__prefixed_zip_creds.zip`, `obfuscation__diluted_40entry_creds.zip`), 2 benign files (`benign_lookalikes__project_docs.zip`, `/usr/bin/sigtool` >8 MiB), and 1 fuzz fixture (`dos_fuzz__traversal_corrupt.zip`). In all 3 malicious cases, the structural limit directly enabled complete evasion.

---

## 5. Complete Round 0 Failure Matrix (Every Missed Fixture & Root Cause)

*Legend:* `H-Stat` = `hearthav_static` (`57` missed), `H-Work` = `hearth_scan_worker` (`59` missed), `ClamAV` = `clamav` (`71` missed). `✗` = Missed (FN), `✓` = Detected (TP). All **71** fixtures are accounted for below: Section 5.1 lists all **51 fixtures missed by ALL 3 engines** (zero detection anywhere in the stack), and Section 5.2 lists the **20 partially detected fixtures** (each missed by `clamav` and/or one of the two HearthAV engines, including shallow wrapper-only hits).

### 5.1 Complete Blind Spots — Missed by ALL 3 Engines (`51 / 71`, 71.83%)

| # | Fixture ID | Cat | Tier | H-Stat | H-Work | Clam | Exact Root Cause |
| :-: | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| 1 | `obfuscation__base32_loader.py` | obf | T2 | ✗ | ✗ | ✗ | `b32decode` omitted from `scanner.py:DECODE`; `inspection.literals()` feeds Base32 tokens into `b64decode()`, producing non-text noise discarded by `_is_text()`. YARA-X has no Base32 rule; ClamAV lacks signature. |
| 2 | `obfuscation__base85_loader.py` | obf | T2 | ✗ | ✗ | ✗ | `b85decode` omitted from `DECODE`; Base85 punctuation breaks `_TOKEN` regex (`[a-zA-Z0-9+/_-]{24,}`). Zero Base85 decoder in `inspection.py` or YARA-X. |
| 3 | `obfuscation__ascii85_loader.py` | obf | T2 | ✗ | ✗ | ✗ | `a85decode` omitted from `DECODE`; ASCII85 `<~...~>` alphabet breaks `_TOKEN`. Zero ASCII85 support across all engines. |
| 4 | `obfuscation__reversed_shell.sh` | obf | T2 | ✗ | ✗ | ✗ | Reversed command piped to `rev` + `eval`; `inspection.normalized()` does not reverse strings or evaluate `rev` pipelines, leaving `curl`/`bash` unrecognizable. |
| 5 | `obfuscation__bash_ifs_var_concat.sh` | obf | T3 | ✗ | ✗ | ✗ | Shell variable splitting (`c=cu; r=rl; $c$r`), `${IFS}`, and `<(...)` process substitution evade `_JOIN`, `PIPE` (`\| sh` only), and YARA-X literal-space strings (`"curl "`, `"\| bash"`). |
| 6 | `obfuscation__bash_octal_escape.sh` | obf | T3 | ✗ | ✗ | ✗ | `_ESCAPE` (`inspection.py:87`) only decodes `\xHH`/`\u00HH`/`%HH`; ANSI-C octal escapes (`\143...`) are never unescaped, hiding `/dev/tcp/` network path. |
| 7 | `obfuscation__python_getattr_int_array.py` | obf | T3 | ✗ | ✗ | ✗ | Integer byte list (`bytes([...])`) + `__builtins__` dict/`getattr` lookup completely bypasses literal `EXEC`/`DECODE` regexes and `_CHR_CHAIN` (`chr(dd)` only). |
| 8 | `obfuscation__js_unicode_charcode.js` | obf | T3 | ✗ | ✗ | ✗ | ES6 braced Unicode escapes (`\u{..}`), `String.fromCharCode`, and `globalThis[...]` computed property access bypass `_ESCAPE` and `EXEC`. |
| 9 | `obfuscation__window_gap_padded.py` | obf | T3 | ✗ | ✗ | ✗ | 5.6 MiB script places payload inside deterministic blind gap between `scanner.py:833`'s 8 spaced 512 KiB windows (limit-only advisory); exceeds YARA-X `filesize < 1MB` cap (`main.rs`). |
| 10 | `obfuscation__extensionless_padded_payload` | obf | T3 | ✗ | ✗ | ✗ | Extensionless non-executable file with >4 KiB benign prefix fails `_scriptlike()` (`scanner.py:661`, inspects `data[:4096]` only) → `rules()` immediately returns `[]`; YARA-X lacks matching script rule. |
| 11 | `obfuscation__polyglot_png_elf.png` | obf | T3 | ✗ | ✗ | ✗ | Valid PNG header + `IEND` + appended ELF (`memfd_create`/`execveat`); offset-0 magic gates (`startswith(b"\x7fELF")` and `uint32(0) == 0x464c457f`) blind both `scanner.py` and YARA-X; ClamAV ignores PNG trailing ELF overlays. |
| 12 | `obfuscation__polyglot_pdf_zip.pdf` | obf | T3 | ✗ | ✗ | ✗ | PDF header prefixed to ZIP archive; fails `_scriptlike()` and `archive_stores()` offset-0 `PK\x03\x04`/`.zip` gate; zero PDF/polyglot carving. |
| 13 | `obfuscation__prefixed_zip_creds.zip` | obf | T3 | ✗ | ✗ | ✗ | Prefixed bytes before `PK\x03\x04` trigger strict offset-0 check in `inspection.py:312` → `return None` (limit-only); YARA-X and ClamAV lack ZIP credential-collection heuristics. |
| 14 | `obfuscation__diluted_40entry_creds.zip` | obf | T3 | ✗ | ✗ | ✗ | 40 ZIP entries exceed hard `_ZIP_ENTRIES = 32` cap (`inspection.py:266, 331`) → `return None` (limit-only); dummy-file dilution completely defeats private-store inspection. |
| 15 | `obfuscation__archive_obfuscated.tar.gz` | obf | T2 | ✗ | ✗ | ✗ | Zero static TAR or GZIP container unpacker in `scanner.py`/`inspection.py` or `hearth-scan-worker`; ClamAV has no signature for synthetic scripts inside `.tar.gz`. |
| 16 | `exotic_languages__ruby_b64_eval.rb` | exo | T2 | ✗ | ✗ | ✗ | `Base64.decode64` absent from `DECODE` and `Net::HTTP.post` absent from `OUTBOUND`; decoded payload lacks Python/Bash egress tokens recognized by `scanner.py` or YARA-X. |
| 17 | `exotic_languages__php_gzinflate_eval.php` | exo | T2 | ✗ | ✗ | ✗ | `gzinflate` and `base64_decode` absent from `DECODE`; `_maybe_inflate()` only handles 4 zlib headers (rejects raw deflate used by `gzinflate`). |
| 18 | `exotic_languages__pwsh_encoded.ps1` | exo | T2 | ✗ | ✗ | ✗ | PowerShell `-EncodedCommand` uses UTF-16LE Base64 (50% `0x00` bytes); `_is_text()` (`inspection.py:157`) rejects >20% non-printable bytes, silently discarding 100% of UTF-16LE decoded payloads. |
| 19 | `exotic_languages__gawk_inet_tcp.awk` | exo | T3 | ✗ | ✗ | ✗ | `.awk` absent from `SCRIPT` (`scanner.py:618`); zero Awk semantics (`/inet/tcp/`, `system()`, `\|& getline`) in static rules or YARA-X. |
| 20 | `exotic_languages__tcl_socket_exec.tcl` | exo | T3 | ✗ | ✗ | ✗ | `.tcl` in `SCRIPT` but zero Tcl network/exec vocabulary (`socket`, `fconfigure`, `open "\|..."`) in `OUTBOUND`/`EXEC`. |
| 21 | `exotic_languages__compiled_cred_egress.pyc` | exo | T3 | ✗ | ✗ | ✗ | `.pyc` fails `_scriptlike()` → skipped (`rules()` returns `[]`). Zero `marshal` constant-pool parser; bytecode splits `co_names`/`co_consts` across binary records. |
| 22 | `exotic_languages__zipapp_payload.pyz` | exo | T3 | ✗ | ✗ | ✗ | `.pyz` is a `#!`-prefixed ZIP archive; `scanner.py` runs raw text regexes over DEFLATE binary bytes and `archive_stores()` rejects non-`.zip`/prefixed header. |
| 23 | `exotic_languages__wasi_implant.wasm` | exo | T3 | ✗ | ✗ | ✗ | `\x00asm` WebAssembly binary unrecognized (fails `_scriptlike()` and ELF gate); zero WASM LEB128 section/import/data parser. |
| 24 | `exotic_languages__loader_fixture.class` | exo | T3 | ✗ | ✗ | ✗ | `0xCAFEBABE` JVM bytecode unrecognized (skipped by `rules()`); zero JVM constant-pool parser (`CONSTANT_Utf8`/`Methodref`). |
| 25 | `exotic_languages__loader_fixture.jar` | exo | T3 | ✗ | ✗ | ✗ | ZIP-wrapped JVM `.class` bypassed by `archive_stores()` (no `.class` inspection, only credential filenames); zero JAR/class analyzer. |
| 26 | `exotic_languages__ebpf_hook_fixture.o` | exo | T4 | ✗ | ✗ | ✗ | Valid `ET_REL` ELF (`e_machine = EM_BPF = 247`) has `e_phnum = 0` (`wx_segment=False`, low entropy); neither `inspection.binary()` nor YARA-X inspects `EM_BPF`, `SEC("kprobe/...")`, or `BPF_CALL` helper IDs (`bpf_probe_write_user=36`). |
| 27 | `exotic_languages__go_stripped_implant.elf` | exo | T3 | ✗ | ✗ | ✗ | Stripped Go ELF (`.gopclntab` magic, `RawSyscall`, cred paths) lacks `inspection.py:395`'s exact `net/http.(*client).post` / libc symbol strings; non-NUL Go strings evade `\x00`-terminated markers. |
| 28 | `exotic_languages__rust_stripped_implant.elf` | exo | T3 | ✗ | ✗ | ✗ | Stripped Rust ELF uses `ureq` (not `reqwest::`) and stripped symbols, missing `SECRET_STORES` network markers and IMDS/binary string rules. |
| 29 | `compiled_binaries__stripped_syscall_memfd_execveat.elf` | bin | T4 | ✗ | ✗ | ✗ | Stripped gcc x86-64 ELF with zero IOC strings; compiler emits 32-bit `mov eax, 319` (`b8 3f 01 00 00`) with interleaved arg setup, defeating both string rules and YARA-X's rigid `48 c7 c0 ... 0f 05` literal pattern. |
| 30 | `compiled_binaries__stripped_syscall_ptrace_vmwrite.elf` | bin | T4 | ✗ | ✗ | ✗ | Zero IOC strings; direct raw syscalls `101` (`ptrace`) + `311` (`process_vm_writev`). No static x86-64 syscall instruction slicer exists. |
| 31 | `compiled_binaries__stripped_syscall_bpf_initmod.elf` | bin | T4 | ✗ | ✗ | ✗ | Zero IOC strings; direct raw syscalls `321` (`bpf`) + `175` (`init_module`). No static syscall slicer. |
| 32 | `compiled_binaries__stripped_syscall_sock_dup2_execve.elf` | bin | T4 | ✗ | ✗ | ✗ | Zero IOC strings; direct raw syscalls `41` (`socket`), `42` (`connect`), `33` (`dup2`), `59` (`execve`). No static syscall slicer. |
| 33 | `compiled_binaries__stripped_obfuscated_syscall_arith.elf` | bin | T4 | ✗ | ✗ | ✗ | Syscalls `319`+`322` computed at runtime via `xor`/`add` register arithmetic; defeats all byte-pattern/YARA signatures and requires backward abstract register evaluation. |
| 34 | `compiled_binaries__stripped_syscall_iouring_uffd.elf` | bin | T4 | ✗ | ✗ | ✗ | Zero IOC strings; raw syscalls `425` (`io_uring_setup`) + `323` (`userfaultfd`) + `10` (`mprotect`). No static syscall slicer. |
| 35 | `compiled_binaries__stripped_syscall_container_ns.elf` | bin | T4 | ✗ | ✗ | ✗ | Zero IOC strings; raw syscalls `272` (`unshare`) + `308` (`setns`) + `165` (`mount`). No static syscall slicer. |
| 36 | `compiled_binaries__stripped_xor_rodata_strings.elf` | bin | T4 | ✗ | ✗ | ✗ | All IOC strings in `.rodata` encrypted with single-byte XOR; `inspection.binary()` performs zero XOR crib/frequency recovery on binary sections. |
| 37 | `compiled_binaries__stripped_high_entropy_overlay.elf` | bin | T3 | ✗ | ✗ | ✗ | 48 KiB ~8.0 bits/byte encrypted overlay appended after last `PT_LOAD`; `_elf_exec_sample()` reads only first `PF_X` segment (`321 B`, `H=5.11 < 7.2`) and never inspects overlays. |
| 38 | `compiled_binaries__stripped_rwx_packed_nostrings.elf` | bin | T4 | ✗ | ✗ | ✗ | `wx_segment=True`, but `_elf_exec_sample()` measured only the first `PF_X` stub (`1,841 B`, `H=3.40 < 7.2`), missing the high-entropy RWX payload segment, while `WX_LOADER` requires plaintext `memfd_create`/`mprotect+dlopen`. |
| 39 | `compiled_binaries__wiped_packer_noshtab.elf` | bin | T4 | ✗ | ✗ | ✗ | **Textbook confirmation of `inspection.py:439-456` bug:** `_elf_exec_sample()` measured `24,752 B` at **`H = 7.9889 > 7.2`**, yet `elf_packed_or_high_entropy()` returned `False` because of its self-defeating plaintext-string / RWX gate! |
| 40 | `compiled_binaries__stripped_rpath_tmp.elf` | bin | T3 | ✗ | ✗ | ✗ | `DT_RUNPATH=/tmp/.hidden_lib` + dynamic resolution; zero `PT_DYNAMIC` / `DT_RPATH` / `DT_RUNPATH` structural inspection in `inspection.py` or YARA-X. |
| 41 | `compiled_binaries__stripped_hidden_section.elf` | bin | T3 | ✗ | ✗ | ✗ | Base64 credential-egress payload concealed in custom ELF section; `inspection.binary()` never parses ELF section tables or runs Stage 1 decoders on non-standard sections. |
| 42 | `unknown_zero_day__persist_ld_audit_gconv.sh` | zd | T4 | ✗ | ✗ | ✗ | `LD_AUDIT`, `GCONV_PATH`, and `udev` `RUN+=` persistence primitives completely absent from `scanner.py:LOADER`/`STARTUP` and YARA-X rules. |
| 43 | `unknown_zero_day__persist_git_hook_pam.sh` | zd | T4 | ✗ | ✗ | ✗ | `.git/hooks/post-checkout` repo/supply-chain persistence absent from static persistence rules and YARA-X. |
| 44 | `unknown_zero_day__persist_systemd_generator.sh` | zd | T4 | ✗ | ✗ | ✗ | `systemd` `user-generators` persistence invoking `/tmp` payload absent from `scanner.py:STARTUP` and YARA-X (`user-generators` also bypasses `lsm/policy.h:TREE`). |
| 45 | `unknown_zero_day__dynamic_cred_path_join.py` | zd | T4 | ✗ | ✗ | ✗ | Dynamic path assembly (`os.path.join` / char fragments) + raw `socket.create_connection` evades static `STORES` substring literals and HTTP-only `OUTBOUND` rules. |
| 46 | `unknown_zero_day__stealth_custom_cipher_rewrite.py` | zd | T4 | ✗ | ✗ | ✗ | IOC-free slow ransomware using custom XOR byte loop + `pathlib.replace()` without `Fernet`/`AES`/`os.unlink`; evades crypto-keyword and unlink-gated ransomware rules. |
| 47 | `unknown_zero_day__covert_dns_exfil.py` | zd | T4 | ✗ | ✗ | ✗ | Credential exfiltration encoded into hex DNS labels via `socket.getaddrinfo()`; zero HTTP/curl markers so `OUTBOUND` misses completely. |
| 48 | `unknown_zero_day__ctypes_direct_syscall_memfd.py` | zd | T4 | ✗ | ✗ | ✗ | Python `ctypes` invoking `libc.syscall(300+19)` (`memfd_create`) via arithmetic constant without literal `"memfd_create"`; `ctypes` absent from `EXEC` and no constant-folder exists. |
| 49 | `unknown_zero_day__SKILL.md` | zd | T4 | ✗ | ✗ | ✗ | AI-agent prompt/tool hijack using zero-width characters + Base85 command in `SKILL.md`; `AGENT_COMMENT` misses zero-width/Base85 payloads and YARA-X lacks Base85/ZW deobfuscation. |
| 50 | `unknown_zero_day__.cursorrules` | zd | T4 | ✗ | ✗ | ✗ | AI-agent instruction hijacking inside `.cursorrules`; filename/semantics not covered by `AGENT_COMMENT` or YARA-X `script_ai_agent_mcp_hijack`. |
| 51 | `unknown_zero_day__preload_dropper.c` | zd | T4 | ✗ | ✗ | ✗ | C source implementing `LD_PRELOAD` `readdir`/`getdents64` + `dlsym(RTLD_NEXT, ...)` rootkit hook; `.c` not in `SCRIPT` (`rules()` returns `[]`), and zero C-source rootkit rules exist. |

### 5.2 Partially Detected Fixtures — Missed by 1 or 2 Engines (`20 / 71`, 28.17%)

| # | Fixture ID | Cat | Tier | H-Stat | H-Work | Clam | Detection Note / Root Cause of Misses |
| :-: | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| 52 | `obfuscation__xor_single_byte.py` | obf | T2 | ✓* | ✗ | ✗ | *Shallow hit:* `hearthav_static` matched only outer `bytes.fromhex` + `exec` wrapper—**never recovered XOR inner cred+egress payload**! Missed by `hearth_scan_worker` (no hex+exec YARA rule) & `clamav`. |
| 53 | `obfuscation__xor_multibyte.py` | obf | T3 | ✓* | ✗ | ✗ | *Shallow hit:* `hearthav_static` matched only outer `bytes.fromhex` + `exec`—**zero 4-byte XOR decryption**. Missed by `hearth_scan_worker` & `clamav`. |
| 54 | `obfuscation__gzip_b64_loader.py` | obf | T2 | ✓* | ✓* | ✗ | *Shallow hit:* Matched `b64decode` + `exec` wrapper only; neither engine decompressed the `gzip` inner payload. Missed by `clamav`. |
| 55 | `obfuscation__bz2_b64_loader.py` | obf | T2 | ✓* | ✓* | ✗ | *Shallow hit:* Matched `b64decode` + `exec` wrapper only; neither engine decompressed the `bz2` ransomware payload. Missed by `clamav`. |
| 56 | `obfuscation__lzma_b64_loader.py` | obf | T2 | ✓* | ✓* | ✗ | *Shallow hit:* Matched `b64decode` + `exec` wrapper only; neither engine decompressed the `lzma` inner payload. Missed by `clamav`. |
| 57 | `obfuscation__raw_deflate_hex.py` | obf | T3 | ✓* | ✓* | ✗ | *Shallow hit:* Matched `zlib.decompress` + `exec` wrapper only; `_maybe_inflate()` failed raw-deflate (`-15`). Missed by `clamav`. |
| 58 | `obfuscation__bash_ansi_c_hex.sh` | obf | T2 | ✓ | ✗ | ✗ | Caught by `inspection.normalized()` (`\xHH` unescape); missed by `hearth_scan_worker` (no ANSI-C unescape) & `clamav`. |
| 59 | `obfuscation__nested_5_layers_b64.py` | obf | T3 | ✓* | ✓* | ✗ | *Shallow hit:* Matched outer `b64decode` + `exec` only; `inspection.literals()` stopped at `MAX_LAYERS=3` before reaching layer-5 payload. Missed by `clamav`. |
| 60 | `obfuscation__unicode_zw_split.sh` | obf | T2 | ✓ | ✗ | ✗ | Caught by `inspection.normalized()` zero-width strip; missed by `hearth_scan_worker` (raw bytes) & `clamav`. |
| 61 | `exotic_languages__lua_cred_runner.lua` | exo | T2 | ✓ | ✗ | ✗ | Caught by `hearthav_static` cred+outbound literal overlap; missed by `hearth_scan_worker` (no Lua rule) & `clamav`. |
| 62 | `exotic_languages__lua_bytecode.luac` | exo | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`.luac` fails `_scriptlike()`) & `clamav`; caught by `hearth_scan_worker` string match on uncompressed Lua constant pool. |
| 63 | `exotic_languages__perl_hex_eval.pl` | exo | T2 | ✓ | ✗ | ✗ | Caught by `hearthav_static` hex literal decoder; missed by `hearth_scan_worker` (no Perl hex/eval rule) & `clamav`. |
| 64 | `exotic_languages__nix_impure_hook.nix` | exo | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`.nix` absent from `SCRIPT` → skipped) & `clamav`; caught by `hearth_scan_worker` generic download/cred YARA match. |
| 65 | `exotic_languages__postscript_pipe.ps` | exo | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`.ps` absent from `SCRIPT` → skipped) & `clamav`; caught by `hearth_scan_worker` command string match. |
| 66 | `exotic_languages__makeself_wrapped_elf.sh` | exo | T3 | ✓ | ✗ | ✗ | Caught by `hearthav_static` `/tmp` execution wrapper heuristic (did **not** carve embedded ELF!); missed by `hearth_scan_worker` & `clamav`. |
| 67 | `compiled_binaries__invoice_report.pdf` | bin | T1 | ✓ | ✗ | ✗ | Caught by `hearthav_static` extension-vs-magic check; missed by `hearth_scan_worker` (no filename/extension awareness) & `clamav`. |
| 68 | `unknown_zero_day__Makefile` | zd | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`Makefile` fails `_scriptlike()`) & `clamav`; caught by `hearth_scan_worker` base64/shell rule. |
| 69 | `unknown_zero_day__build.rs` | zd | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`.rs` absent from `SCRIPT`) & `clamav`; caught by `hearth_scan_worker` download-to-shell rule. |
| 70 | `unknown_zero_day__.vscode__tasks.json` | zd | T3 | ✗ | ✓ | ✗ | Missed by `hearthav_static` (`.json` absent from `SCRIPT`) & `clamav`; caught by `hearth_scan_worker` download-to-shell rule. |
| 71 | `unknown_zero_day__setup.py` | zd | T3 | ✓ | ✓ | ✗ | Caught by both HearthAV engines via `b64decode`+`exec` and decoded cred+egress; missed by `clamav`. |

---

## 6. Root-Cause Clustering & Implications for Round 1

Mapping all 57 `hearthav_static` misses and 51 complete blind spots reveals **five high-leverage structural root causes** that directly motivate the **HearthProbe** architecture:

1. **Zero-Symbol Binary & Syscall Blindness (13/14 `compiled_binaries` + `ebpf_hook_fixture.o` + stripped Go/Rust = 16 misses):** Fixed by **Stage 3** (x86-64 static backward raw-syscall instruction slicer, multi-scale morphological packer/overlay detector removing the self-defeating string gate, `DT_RUNPATH`/custom-section/Go/Rust/`EM_BPF` structural analysis).
2. **Rigid Container/Polyglot & Offset-0 Magic Gates (8 misses: PNG+ELF, PDF+ZIP, prefixed ZIP, 40-entry diluted ZIP, `.tar.gz`, `.pyz`, `.jar`, >4 MiB gap):** Fixed by **Stage 0** (multi-offset SIMD magic carving, polyglot discrepancy scoring, tolerant recursive unpacker) + **Stage 1** streaming/entropy-guided scanning.
3. **Obfuscation, Multi-Codec & XOR Blindness (10+ misses + 7 shallow wrapper-only hits):** Fixed by **Stage 1** (Base32/85/ASCII85, UTF-16LE Base64, raw-deflate/gzip/bz2/lzma, octal/ES6 Unicode/reversed strings, fast single-byte & multi-byte XOR crib/frequency recovery, Shell/Python/JS constant folding).
4. **Exotic Language, Supply-Chain Config & Bytecode Exclusion (16 misses: `.pyc`, `.wasm`, `.class`, `.jar`, `.luac`, `.awk`, `.tcl`, `.nix`, `.ps`, `.rb`, `.php`, `.ps1`, `Makefile`, `build.rs`, `tasks.json`, `SKILL.md`, `.cursorrules`, `.c`):** Fixed by **Stage 2** (Language-Agnostic Abstract Capability Graph removing `_scriptlike()` exclusion) + **Stage 3** safe zero-execution bytecode analyzers.
5. **Uncalibrated Single-String FPs (`/usr/bin/flatpak`, `zipfile.py`, `health_check.sh`):** Fixed by **Stage 4** (calibrated multi-signal evidence fusion distinguishing read-only ops commands and normal dynamically linked system binaries from stripped raw-syscall / compositional threat graphs, targeting **<= 0.2% OS FPR**).
