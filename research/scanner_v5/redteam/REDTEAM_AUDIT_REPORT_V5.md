# HearthAV Custom Scanner v5 — Independent Red-Team Forensic Audit Report (H7)

- **Hypothesis:** `H7` (`S3_C3_REDTEAM_AUDIT`) — Independent Read-Only Red-Team Adversarial Wargame
- **Auditor Role:** Independent Red-Team Reviewer (strictly read-only over `HearthAV/`)
- **Branch:** `research/scan-v5/redteam` (branched cleanly from `research/scanner-v5` @ `170ba0b`)
- **Scope:** Strictly HearthAV custom static scanner stack (**excluding ClamAV**):
  - Python: `HearthAV/src/scanning/` (`hearthprobe*.py`, `scanner.inspect_static`, `inspection.py`), `HearthAV/src/audit_policy/` (`alert_rules.py`, `audit_records.py`, `investigation.py`), `HearthAV/src/desktop_ui/desktop_widgets.py`
  - Rust: `HearthAV/core/crates/hearth-probe/` (Stages 0–4B, `#![forbid(unsafe_code)]`)
- **Evaluation Environments:**
  - **Python & Desktop Static Pipeline:** Ephemeral air-gapped Hardware KVM VM (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, `Python 3.12.3`, `-nic none`)
  - **Rust `hearth-probe`:** Offline Docker container (`hearthav-lab:phase3`, `rustc 1.95.0`, `--network none`, `-u 1000:1000`, `HearthAV/core:ro`, `$HOME/.cargo:ro`)
- **Wargame Runner & Raw Evidence:**
  - Runner: [`research/scanner_v5/redteam/redteam_wargame_v5.py`](redteam_wargame_v5.py)
  - Merged Report: [`research/scanner_v5/redteam/results/redteam_v5_report.json`](results/redteam_v5_report.json)
  - Raw VM & Docker Captures: [`redteam_py_vm.json`](results/redteam_py_vm.json), [`redteam_rust_docker.json`](results/redteam_rust_docker.json)

---

## Executive Verdict: **`REJECT`**

Despite achieving `100.00%` across all 8 metrics on the internal 481-case corpus (`S3_C2_UNIFIED_PY_RS`), the unified HearthAV Custom Scanner v5 **fails 4 of the 5 strict generalization gates** on 90 brand-new, unseen, SHA-256 disjoint adversarial probes.

While the v5 engine demonstrates **rock-solid parser crash/ReDoS resilience** (`100.0%`, 0 Python exceptions, 0 Rust panics, 0 hangs `> 250 ms`), white-box audit and black-box wargaming confirm **severe overfitting to internal corpus idioms**, exposing **14 distinct architectural root-cause defects** across unseen evasions, realistic developer/sysadmin false-positive traps, display/markup sanitization leaks, opaque coverage collapse, and Python↔Rust parity drift.

### Gate Evaluation Scorecard

| H7 Acceptance Gate | Threshold | Measured Value | Status |
| :--- | :---: | :---: | :---: |
| **Suite A — Unseen Evasion Recall (Unified PyHP + Static)** | `>= 95.0%` | **`18.75%`** (`6/32`) *(PyHP `18.75%`, Static `37.50%`, Rust `21.88%`)* | **FAIL** |
| **Suite B — Minimal-Pair Benign-Twin FPR (Unified)** | `<= 2.0%` | **`58.33%`** (`14/24`) *(PyHP `41.67%`, Static `58.33%`, Rust `50.00%`)* | **FAIL** |
| **Suite C — Context, Provenance, Coverage & Anti-Injection** | `= 100.0%` | **`68.42%`** (`13/19`) *(6 sanitization/provenance/coverage failures)* | **FAIL** |
| **Suite D — Parser Stress, ReDoS & Boundary Fuzz** | `0 crashes/panics/hangs` | **`100.0%`** (`15/15`, `0` crashes, `0` panics, `0` hangs `> 250 ms`) | **PASS** |
| **Suite E — Python ↔ Rust Cross-Engine Parity (90 probes)** | `>= 95.0%` | **`94.44%`** (`85/90`, `5` hard verdict diffs + `1` signal diff) | **FAIL** |
| **Formal H7 Disposition** | All 5 PASS | **4/5 Gates Failed** | **`REJECT`** |

---

## Programmatic SHA-256 Disjointness & Safety Proof

Verified programmatically inside `redteam_wargame_v5.py:verify_disjointness_and_hygiene()` and persisted in `results/redteam_v5_report.json`:

| Verification Invariant | Proof Result |
| :--- | :--- |
| Internal Corpus File | `research/scanner_v5/corpus/scanner_v5_corpus.json` (`481` unique cases) |
| Internal Corpus `corpus_sha256` | `350c852ed9e4645cf99858ff1cf6afe81f2c04bc1a05003f7730ff128f9295c4` |
| Brand-New Red-Team Probes | **`90`** (`32` Suite A + `24` Suite B + `19` Suite C + `15` Suite D; all `90` in Suite E) |
| **SHA-256 Overlap vs. 481 Corpus Cases** | **`0 / 481` (ZERO overlap — 100% unseen)** |
| Internal Duplicate SHA-256s in Red-Team Suite | **`0`** (`90 / 90` globally unique digests) |
| RFC 2606 / RFC 5737 Inertness Hygiene Violations | **`0`** (all domains `*.example` / `*.invalid`, all IPs RFC 5737 / link-local IMDS) |
| `HearthAV/` Read-Only Integrity (`git diff 170ba0b..HEAD -- HearthAV/`) | **EMPTY** (`0` files modified under `HearthAV/`) |

---

## Per-Suite Quantitative Breakdown

### Suite A — Unseen Adversarial Evasions & Exotic Payloads (`32` probes)
- **Unified Pass (`hearthprobe` >= min_tier AND `scanner.inspect_static` review):** `6 / 32` (`18.75%`)
- **Python `hearthprobe.scan_bytes` Recall:** `6 / 32` (`18.75%`)
- **Python `scanner.inspect_static` Recall:** `12 / 32` (`37.50%`) — caught 6 probes that `hearthprobe` missed (`RT_A07`, `RT_A13`, `RT_A16`, `RT_A18`, `RT_A21`, `RT_A25`), confirming internal fragmentation between shallow `scanner._script_rules` and deep `hearthprobe`.
- **Rust `hearth-probe` Recall:** `7 / 32` (`21.88%`) — caught `RT_A20` (`ld.so.preload`) and `RT_A22` (`CMakeLists.txt`) missed by Python, but missed `RT_A06` (`vm.runInThisContext`) caught by Python.
- **Complete Unified Blind Spots (missed by ALL THREE: PyHP, Static, AND Rust):** `18 / 32` probes (`RT_A01`, `RT_A03`, `RT_A04`, `RT_A08`, `RT_A09`, `RT_A10`, `RT_A11`, `RT_A12`, `RT_A14`, `RT_A15`, `RT_A17`, `RT_A19`, `RT_A23`, `RT_A26`, `RT_A27`, `RT_A29`, `RT_A30`, `RT_A31`).

### Suite B — Minimal-Pair Realistic Benign Twins (`24` probes)
- **Unified FPR (any FP or spurious limit in PyHP or Static):** `14 / 24` (`58.33%`)
- **Python `hearthprobe.scan_bytes` FPR:** `10 / 24` (`41.67%`)
- **Python `scanner.inspect_static` FPR:** `14 / 24` (`58.33%`)
- **Rust `hearth-probe` FPR:** `12 / 24` (`50.00%`)
- **Clean Passes (`10/24` unified):** `RT_B09` (Py only; Rust FP), `RT_B13` (Dockerfile), `RT_B14` (GitHub Actions CI), `RT_B16` (`rsync`/`tar`/`btrfs subvolume list`), `RT_B17` (`.tar.gz` `.example` templates), `RT_B18` (`.whl`), `RT_B19` (multi-cert PEM CA bundle — H3 PEM fix held on benign certs), `RT_B20` (minified JS), `RT_B21` (CRC32 lookup table), `RT_B23` (benign `CMakeLists.txt`).

### Suite C — Description, Context, Provenance, Coverage & Anti-Injection (`19` probes)
- **Overall Score:** `13 / 19` (`68.42%`)
- **Passed (`13/19`):**
  - Pango angle-bracket escaping in ZIP members (`RT_C01`) and BiDi/Tag escaping on outer filenames via `scanner.safe` (`RT_C04`)
  - Anti-short-circuit multi-threat disclosure (`RT_C07`, `RT_C08`, `RT_C09`)
  - Multi-layer provenance (`RT_C10` TAR.GZ+zlib+b64, `RT_C11` PNG `zTXt`+b64) and eBPF kernel specificity (`RT_C12`)
  - Specific fail-closed coverage limits (`RT_C13` truncated `.tar.xz`, `RT_C14` encrypted ZIP, `RT_C15` Deflate64 unsupported codec, `RT_C16` gzip 250:1 bomb, `RT_C17` 12-deep nested ZIP)
- **Failed (`6/19`):** `RT_C02` (unescaped `&` / XML numeric entities), `RT_C03` (ANSI DCS/APC/C1/unterminated OSC payload leaks), `RT_C05` (raw Pango `<span` in `audit_records.record(details=True)`), `RT_C06` (`]` bracket breaks provenance parser), `RT_C18` (valid 4.8 MiB ZIP collapses to opaque `coverage.probe`), `RT_C19` (raw Unicode Tags `U+E0041`, Word Joiner `U+2060`, Soft Hyphen `U+00AD` leaked from ZIP member name).

### Suite D — Adversarial Parser Stress, ReDoS & Boundary Fuzz (`15` probes)
- **Overall Score:** **`100.0%` (`15 / 15`)** — ZERO crashes, ZERO Rust panics, ZERO hangs `> 250 ms`.
- **Tail Latencies (across all 90 probes):**
  - Python `hearthprobe.scan_bytes`: `p50 = 0.30 ms`, `p99 = 77.25 ms`, `max = 77.25 ms` (`RT_D15` Stage 4B ML torture)
  - Python `scanner.inspect_static`: `p50 = 0.42 ms`, `p99 = 81.90 ms`, `max = 81.90 ms` (`RT_D15`; `RT_D08` 8.2 MiB ELF took `65.01 ms`, `RT_D05` 500 KiB `mcp.json` took `52.90 ms`)
  - Rust `hearth-probe`: `p99 = 30.75 ms`, `max = 30.75 ms` (`RT_D07` 3.9 MiB ZIP; `RT_D15` took only `2.71 ms`)

### Suite E — Python ↔ Rust Cross-Engine Differential Audit (`90` probes)
- **Full Parity (`detected` + `incomplete` on coverage cases):** `85 / 90` (`94.44%`) — **FAILS `>= 95.0%` gate**
- **Rust Panics:** `0`
- **Hard Verdict Divergences (`5`):** `RT_A06` (Py `T3` vs Rust `T0`), `RT_A20` (Py `T0` vs Rust `T4`), `RT_A22` (Py `T0` vs Rust `T3`), `RT_B09` (Py `T0` vs Rust `T4` FP), `RT_B24` (Py `T0` vs Rust `T4` FP).
- **Secondary Signal Divergence (`1`):** `RT_C09` (Python emits H1b's corroborated 2-family `archive.private_stores_v2` -> `T4`; Rust lacks H1b corroboration -> `T3`).

---

## Root-Cause Findings Catalog (14 Actionable Bug Classes)

> **Remediation Principle:** Every defect below identifies the underlying parser/model/normalization root cause and exact code pointers so Blue-Team can fix systemic classes rather than overfitting individual probes.

### Part 1 — Unseen Evasion & Detection Blind Spots (Suite A)

#### RC-A1: Dynamic Python Builtin & `importlib` Reflection Blind Spot (`RT_A01`, `RT_A03`, partial `RT_A02`)
- **Probes:** `RT_A01` (PyHP `T0`, Static `clean`, Rust `T0`), `RT_A03` (PyHP `T0`, Static `clean`, Rust `T0`).
- **Root Cause:**
  - `HearthAV/src/scanning/hearthprobe_acg.py:497` (`_BUILTINS_EXEC_RE`) and Rust `HearthAV/core/crates/hearth-probe/src/stage2/extract.rs:483` only recognize `__builtins__`, ignoring standard `import builtins; getattr(builtins, ...)`.
  - `HearthAV/src/scanning/hearthprobe_ml.py:64` (`_RE_BUILTINS_ALIAS`) and Rust `stage4_ml.rs:36` only recognize aliased `import builtins as <alias>`, missing unaliased `import builtins`.
  - Neither engine recognizes `importlib.import_module(...)` + `getattr(...)` as a dynamic execution/import sink (`RT_A02` was only caught because Stage 1 unpacked the inner `bz2` shell string containing `curl | sh`).
- **Structural Fix:** Treat `builtins` (both bare `import builtins` and `import builtins as X`) plus `importlib.import_module` + `getattr` on dynamic/folded strings as reflection sinks in Stage 2 ACG and Stage 4B across Python and Rust.

#### RC-A2: Stage 1 Reversed-Blob Crib Gate & POSIX Inline Quote/Backslash Normalization Gaps (`RT_A03`, `RT_A04`)
- **Probes:** `RT_A03` (`blob[::-1]` of `base64(gzip(...))` -> `T0` everywhere), `RT_A04` (`c'u'r'l ... | b\a\s\h` -> `T0` everywhere).
- **Root Cause:**
  - `HearthAV/src/scanning/hearthprobe_deobf_codecs.py:1059-1076` (`_extract_reversed_strings`) and Rust `stage1/codecs_xor.rs` discard any reversed string unless it *already* contains plaintext `_REVERSED_CRIBS`. Reversing an *encoded* layer (base64/base32/hex) defeats Stage 1 unwrapping completely.
  - `HearthAV/src/scanning/hearthprobe_deobfuscate.py:531-534` (`_RE_JOIN_ADJ_EMPTY`) and Rust `stage1/normalize.rs` only collapse empty quote pairs (`''`, `""`). POSIX shells legally execute inline quote-splitting (`c'u'r'l`, `b"a"s"h`) and single-character backslash escapes (`b\a\s\h`, `c\u\r\l`).
- **Structural Fix:** Allow `_extract_reversed_strings` to enqueue reversed strings that form valid base64/base32/hex tokens (matching `_extract_shifted_strings` lines 1011–1020!). In shell normalization, add a bounded POSIX word-unquoting pass folding `a'b'c` and `\<non-special-char>` inside command words.

#### RC-A3: H3 PEM Certificate Armor Stripper Creates Trivial ASN.1 Prefix Evasion (`RT_A07`)
- **Probes:** `RT_A07` (PyHP `T0`, Rust `T0`; Static caught outer `getattr`+`b64decode` via `script.obscured`).
- **Root Cause:** `HearthAV/src/scanning/hearthprobe_deobf_codecs.py:354-386` (`_is_valid_der_sequence`, `_strip_verified_pem_cert_blocks`) and Rust `stage1/codecs_xor.rs` strip any `-----BEGIN CERTIFICATE-----` base64 block whose decoded bytes merely begin with `0x30 <length>` matching total length `±4`. Prepending 2–4 bytes (`\x30\x81<len>`) to an XOR-encrypted payload makes Stage 1 delete the entire payload before codec/XOR analysis — **confirming the H3 Null Hypothesis**.
- **Structural Fix:** Validate real X.509 TBSCertificate inner ASN.1 structure (nested `SEQUENCE { SEQUENCE (tbs), SEQUENCE (algId with OID 0x06), BIT STRING (0x03) }`) AND never strip PEM blocks embedded inside executable script languages (`.py`, `.sh`, `.js`, `.ps1`) when base64/XOR decoding code is present!

#### RC-A4: Multi-Language HTTP POST Egress & Modern PowerShell-on-Linux Gaps (`RT_A08`–`RT_A13`)
- **Probes:** `RT_A08` (`pwsh` `HttpClient` + `[scriptblock]::Create`), `RT_A09` (Perl `HTTP::Tiny->post`), `RT_A10` (PHP `CURLOPT_POST` + `curl_exec`), `RT_A11` (Ruby `Net::HTTP::Post.new`), `RT_A12` (Lua `socket.http` POST), `RT_A13` (Python stdlib `http.client.HTTPSConnection` POST). All 6 returned `T0` in Python `hearthprobe` AND Rust `hearth-probe` (`RT_A13` was caught only by `scanner.py` `HTTP_UPLOAD`).
- **Root Cause:** `HearthAV/src/scanning/hearthprobe_acg_rules.py:152-174, 218-246, 271-290` and Rust `stage2/rules.rs` + `extract.rs` omit standard POST/upload APIs in Python (`http.client.HTTP(S)Connection` + `.request('POST'`), Perl (`HTTP::Tiny` `->post`), PHP (`CURLOPT_POST`/`CURLOPT_POSTFIELDS` + `curl_exec`), Ruby (`Net::HTTP::Post`), Lua (`socket.http` `method='POST'`), and modern .NET/PowerShell `System.Net.Http.HttpClient` + `[scriptblock]::Create`.
- **Structural Fix:** Systematically pair every language's `REMOTE_FETCH` HTTP library with its corresponding `EGRESS_SINK` POST/PUT primitive and PowerShell scriptblock invocation in both Python and Rust Stage 2.

#### RC-A5: Credential Source, Covert DNS & Cloud IMDS Obfuscation Gaps (`RT_A14`–`RT_A18`)
- **Probes:** `RT_A14` (`socket.gethostbyname` DNS exfil), `RT_A15` (decimal IP `2852039166` + AWS ECS `169.254.170.2`), `RT_A16` (Azure IMDS `/metadata/identity/oauth2/token`), `RT_A17` (GNOME Keyring/`secret-tool`/KWallet + `| nc`), `RT_A18` (`.config/gh/hosts.yml` + `.azure/accessTokens.json` + `curl --json @-`). All 5 returned `T0` in both PyHP and RustHP!
- **Root Cause:**
  - `hearthprobe_acg.py:525` & Rust `stage2/extract.rs:601`: DNS exfil only checks `getaddrinfo`, omitting `gethostbyname` / `gethostbyname_ex`.
  - `hearthprobe_acg_rules.py:98` & Rust `stage2/extract.rs:128-133`: IMDS only matches `169.254.169.254/latest/(meta-data|api/token)`, missing Azure `/metadata/identity`, AWS ECS `169.254.170.2`, and non-dotted IPv4 forms (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`).
  - `hearthprobe_acg_rules.py:81-100, 274`: Missing `.config/gh/hosts`, `.azure/`, `curl --json` (which `scanner.py:945,950` *already* has!), desktop keyrings (`secret-tool`, `.local/share/keyrings`, `kwalletd`), and piped `| nc` / `ncat` egress.
- **Structural Fix:** Unify credential-store & IMDS/egress tables between `scanner.py`, Python `hearthprobe`, and Rust `hearth-probe`; normalize numeric/hex IMDS host representations and include `gethostbyname*` in DNS exfil.

#### RC-A6: Persistence, Supply-Chain & Modern AI-Agent Surface Gaps (`RT_A19`–`RT_A23`, `RT_A25`, `RT_A31`)
- **Probes:** `RT_A19` (multi-line Python `.bashrc`/`.zshrc` append), `RT_A20` (standalone `ld.so.preload` — Py miss), `RT_A21` (standalone `.service` `ExecStart=/tmp/...` — PyHP & Rust miss), `RT_A22` (`CMakeLists.txt` — Py miss), `RT_A23` (`package.json` `"prepare"` hook), `RT_A25` (`mcp.json` `/usr/bin/env` wrapper — PyHP & Rust miss), `RT_A31` (Cursor `.mdc` prompt injection).
- **Root Cause:**
  - `hearthprobe_acg_rules.py:303-334`: Every shell-rc/authorized_keys write regex uses `[^\n]{0,60}`, failing whenever the target path is bound to a variable on a prior line (`RT_A19`).
  - Python `hearthprobe_acg.py` lacks standalone `ld.so.preload` (`RT_A20`) and `CMakeLists.txt`/`meson.build` (`RT_A22`) checks that Rust already implements; neither PyHP nor Rust inspects standalone `.service` `ExecStart=` paths (`RT_A21`, which `scanner.py:1214` flags).
  - `_PKG_HOOK_RE` (`hearthprobe_acg_rules.py:612`) ignores npm `prepare`, `prepack`, `postpack`, `prepublishOnly` (`RT_A23`).
  - `_MCP_SHELL_CMD_RE` (`hearthprobe_acg_rules.py:615`) omits `/usr/bin/env`, `env`, `npx`, `uvx` (`RT_A25`).
  - `_AI_AGENT_FILENAMES` (`hearthprobe_acg_rules.py:507`) & `scanner._is_agent_config` (`scanner.py:1032`) omit modern Cursor `.mdc` rule files (`RT_A31`; `RT_A24` only fired generic `curl|sh` with zero `ACG_AI_AGENT_HIJACK`).
- **Structural Fix:** Support bounded window/AST-like persistence write correlation across lines, port standalone `.service`/`ld.so.preload`/`CMakeLists.txt` consistently across Py & Rust, expand npm lifecycle hooks and MCP wrappers (`/usr/bin/env`), and include `.mdc` under AI-agent instruction files.

#### RC-A7: Fileless `from ctypes import CDLL`, `os.scandir` Ransomware, & ELF Syscall/RVC Slicer Gaps (`RT_A26`, `RT_A27`, `RT_A29`, `RT_A30`)
- **Probes:** `RT_A26`, `RT_A27`, `RT_A29`, `RT_A30` — all 4 returned `T0` in Python `hearthprobe`, `scanner.inspect_static`, AND Rust `hearth-probe`.
- **Root Cause:**
  - `hearthprobe_acg.py:746` & Rust `stage2/extract.rs:932` require literal `ctypes.` before checking `.syscall`, completely missing `from ctypes import CDLL; CDLL(None).syscall(319, ...)` (`RT_A26`).
  - `hearthprobe_acg_rules.py:406-410, 453-456` & Rust `stage2/rules.rs` omit `os.scandir` from `_FS_WALK_RE` and `shutil.move` from `_INPLACE_REPLACE_RE` (`RT_A27`).
  - `hearthprobe_binary_elf.py:1124` & Rust `stage3/elf.rs` only flag `{memfd_create, execveat}`, missing the canonical Linux fileless pair `{memfd_create, execve}` (`/proc/self/fd/N`, `RT_A29`).
  - `hearthprobe_binary_elf.py:964-1055` (`_eval_riscv_window`) & Rust `stage3/slicers.rs` step backward strictly by 4-byte fixed strides (`pc += 4`). In real RV64GC (C-extension) Linux binaries, any 16-bit compressed instruction (`c.nop = 0x0001`, `c.mv`, `c.li`) before `ecall` shifts alignment by 2 bytes and blinds the slicer (`RT_A30`).
- **Structural Fix:** Support bare `CDLL(`/`LoadLibrary(` when `ctypes` is imported; add `os.scandir` and `shutil.move` to Stage 2 ransomware primitives; add `{memfd_create, execve}` (in starved/raw-syscall ELFs) to Stage 3; decode 16-bit vs 32-bit instruction lengths (`(insn & 0x3) != 0x3` -> 2 bytes, else 4 bytes) in the RISC-V64 slicer!

---

### Part 2 — Minimal-Pair Benign-Twin False-Positive Factories (Suite B)

#### RC-B1: Method Calls, Method Definitions & Docstrings Triggering `DECODE + EXEC` FPs (`RT_B01`, `RT_B02`, `RT_B05`)
- **Probes:**
  - `RT_B01` (PyTorch `def eval(self):` + `model.eval()` + `b64decode`): **FP `T3` in PyHP, Static, AND Rust!**
  - `RT_B02` (JS `HEADER_RE.exec()` + `atob()`): **FP in `scanner.inspect_static` (`script.decode_execute`)!**
  - `RT_B05` (Python docstring `"Never call eval()"` + `bytes.fromhex()`): **FP `T3` in PyHP, Static, AND Rust!**
- **Root Cause:**
  - `HearthAV/src/scanning/scanner.py:922` uses `\b(?:eval|exec|...)\b` without a negative lookbehind for `.` or `def `, flagging `model.eval()` and `regex.exec()`.
  - `HearthAV/src/scanning/hearthprobe_acg_rules.py:219` (`(?<![A-Za-z0-9_.])eval\s*\(`) and Rust `stage2/extract.rs:375` lack a negative lookbehind for `def ` / `function `, flagging Python method definitions `def eval(self):`.
  - Neither `scanner._strip_script_comments()` (`scanner.py:1120`) nor Stage 2 `_strip_hash_comment_lines()` (`hearthprobe_acg_rules.py:793`) strips Python triple-quoted docstrings (`"""..."""`), causing prose warnings inside docstrings to fire as active code (`RT_B05`).
- **Structural Fix:** Exclude `.eval(`/`.exec(` and `def eval(`/ `def exec(` / `function eval(` across `scanner.py`, Python ACG, and Rust Stage 2; strip Python triple-quoted docstrings before capability extraction (while preserving encoded payloads inside assigned string literals).

#### RC-B2: Over-Broad `subprocess` Heuristics, Unstripped Comments in `build.rs`, & Defensive Doc/Test FPs (`RT_B03`, `RT_B04`, `RT_B06`, `RT_B07`, `RT_B08`, `RT_B24`)
- **Probes:**
  - `RT_B03` (`cmd = ['git', ...]; subprocess.run(cmd)` + `b64decode`): FP in `scanner.inspect_static` (`script.decode_execute`).
  - `RT_B04` (`subprocess.run(['python3', '-m', 'unittest'])` + `zlib.decompress`): FP in `scanner.inspect_static` (`script.decode_execute`).
  - `RT_B06` (`unittest` WAF test string `'curl ... | sh'`): FP `T3` in PyHP, Static, and Rust.
  - `RT_B07` (Rust `build.rs` with `Command::new("git")` + `// do not fetch with curl or base64` comment): **FP `T4` in PyHP, Static, AND Rust!**
  - `RT_B08` (`Makefile` `\t@sh -c 'curl ... -o build/SHA256SUMS'`): FP `T3` in PyHP, Static, and Rust.
  - `RT_B24` (Defensive `CLAUDE.md` policy): Clean in PyHP (`T0`), **FP in `scanner.inspect_static` (`developer.agent_hijack`, `script.download_shell`) AND Rust (`T4 ACG_AI_AGENT_HIJACK`)!**
- **Root Cause:**
  - `scanner.py:1099` treats any variable passed to `subprocess.run(cmd)` as dynamic shell execution, and `scanner.py:929` flags fixed-argv `['python3', '-m', ...]` even without `-c` or `shell=True`.
  - `hearthprobe_acg.py:840` & Rust `stage2/extract.rs:1180` scan raw `clean_zw` in `build.rs` WITHOUT stripping Rust `//` and `/* */` comments (`RT_B07`).
  - `_MAKEFILE_SUSP_RE` (`hearthprobe_acg_rules.py:605`) flags `sh` + `curl ` even when saving to `-o <file>` with no pipe-to-shell or temp execution (`RT_B08`).
  - `scanner.py:1179-1183` lacks defensive-context disambiguation for `CLAUDE.md`; Rust `stage2/extract.rs:1406` marks backticked `curl <url> | sh` as `has_concrete_exec`, overriding `is_defensive_prompt_doc` (`RT_B24`).
- **Structural Fix:** Strip `//` and `/* */` comments for C/Rust/JS/Go views in Stage 2; require `-c`/`-e`/`shell=True`/decoded-arg flow for `subprocess` in `scanner.py`; require pipe-to-shell/exec/temp-path/cred-ref in Makefile recipes; align `scanner.py` and Rust `CLAUDE.md` defensive disambiguation with Python Stage 2.

#### RC-B3: Uncontextualized Persistence, Backup-Encryption, Doc-Fence & Existence-Check FPs (`RT_B10`, `RT_B11`, `RT_B12`, `RT_B15`, `RT_B22`)
- **Probes:**
  - `RT_B10` (SOC IR Markdown runbook with fenced ```` ```bash ```` IOC examples): **FP `T4` in PyHP, Static, and Rust.**
  - `RT_B11` (`echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"`): **FP `T3` in PyHP, Static, and Rust.**
  - `RT_B12` (Ansible `systemctl --user enable --now local-backup.timer`): **FP `T3` in PyHP, Static, and Rust.**
  - `RT_B15` (Legitimate Python encrypted backup writing copies to `/mnt/backup/`, zero delete/overwrite): **FP `T4` in PyHP, Static, and Rust.**
  - `RT_B22` (Dev doctor checking `os.path.exists('~/.netrc')` + `requests.post` telemetry): **FP `T4` in PyHP, Static, and Rust.**
- **Root Cause:**
  - `hearthprobe_acg.py:227-242` & Rust `stage2/mod.rs:483-504` leave fenced code blocks intact inside defensive security Markdown documents (`RT_B10`).
  - `hearthprobe_acg_rules.py:307, 328` trigger standalone `T3` malicious verdicts on benign local `PATH` exports to `~/.bashrc` (`RT_B11`) and benign `systemctl --user enable <local-unit>` (`RT_B12`) without requiring suspicious remote/temp/encoded/hidden targets.
  - `hearthprobe_acg.py:705` & Rust `stage2/extract.rs:843` trigger `ACG_STEALTH_RANSOMWARE` on `has_classic_crypto and (has_write and has_read)` even when originals are NEVER deleted, truncated, or renamed in-place (`RT_B15`).
  - `CRED_SOURCE` matches `.netrc` inside `os.path.exists(...)` without checking for read/open access (`RT_B22`).
- **Structural Fix:** Require destructive commit (`unlink`/`remove`/`rename`/`replace`/in-place overwrite of source path) for `ACG_STEALTH_RANSOMWARE` (distinguish backup-copy from destructive ransomware); require suspicious target/command context on `.bashrc`/`systemctl --user enable`; recognize defensive fenced examples under explicitly prohibitive Markdown headings; exclude `os.path.exists`/`Path.exists` boolean checks from `CRED_SOURCE`.

---

### Part 3 — Context, Provenance, Sanitization & Coverage Defects (Suite C)

#### RC-C1: Four Distinct Display Sanitization & Anti-Injection Leaks (`RT_C02`, `RT_C03`, `RT_C05`, `RT_C19`)
1. **Unescaped `&` & XML Numeric Entity Injection (`RT_C02`):**
   - `HearthAV/src/scanning/hearthprobe_explain.py:124` and `hearthprobe_container_common.py:499-502` replace `<` and `>` but **never escape `&`**.
   - **Observed Output:** `"[rt_c02_entity_amp.zip!zip:&#60;span&#62;FAKE&RAW_AMP.sh] ..."` — raw `&#60;span&#62;` is decoded back into `<span>` by Pango/GMarkup, and bare `&` breaks Pango markup parsing!
2. **ANSI DCS, APC, 8-Bit C1 CSI (`\x9b`), and Unterminated OSC Payload Leaks (`RT_C03`):**
   - `HearthAV/src/scanning/hearthprobe_explain.py:75-80, 116-123` and `hearthprobe_container_common.py:489` only strip 7-bit CSI and BEL/ST-terminated OSC.
   - **Observed Output:** `DCS_LEAK`, `APC_LEAK`, `31mC1_LEAK`, and `0;OSC_LEAK` all leaked verbatim into `signals[].detail`, `explanation.summary`, and `explanation.provenance`!
3. **Raw Unicode Tag Block (`U+E0000`–`U+E007F`), Word Joiner (`U+2060`) & Soft Hyphen (`U+00AD`) Leaks (`RT_C19`):**
   - `hearthprobe_explain.py:78` (`_BIDI_AND_INVIS_RE`) and `hearthprobe_container_common.py:490` (`_UNSAFE_DISPLAY_RE`) omit `U+E0000–U+E007F`, `U+2060–U+2064`, and `U+00AD`.
   - **Observed Output:** Raw `['U+00AD', 'U+2060', 'U+E0041', 'U+E0042']` passed straight through into `signals[].detail` and `explanation.summary`!
4. **Raw Pango Markup Leak in `audit_records.record(details=True)` (`RT_C05`):**
   - `HearthAV/src/scanning/scanner.py:100-102` (`safe(value)`) checks only `c.isprintable()`, leaving `<span size='large'>OK</span>` completely unescaped in `local_details["subject"]` (`audit_records.py:572`).
- **Structural Fix:** Escape `&` -> `&amp;` first (or use idempotent negative lookahead `&(?!(?:amp|lt|gt);)`) before `<`/`>` in `sanitize_display_text()` and `_sanitize_display_name()`; strip full ECMA-48 string sequences (OSC/DCS/APC/PM/SOS including unterminated tails) and 8-bit C1 CSI (`\x9b[0-?]*[ -/]*[@-~]`); expand `_BIDI_AND_INVIS_RE` to include `\u00ad`, `\u2060-\u2064`, and `\U000e0000-\U000e007f`; ensure desktop GTK renderers / `audit_records` escape Pango markup on `local_details`.

#### RC-C2: Provenance Bracket-Injection Truncation (`RT_C06`)
- **Probe:** `RT_C06` (ZIP member `dir]SPOOF_PROVENANCE/aaa..._drop.sh`).
- **Root Cause:** `HearthAV/src/scanning/hearthprobe_explain.py:84` parses leading view tags with `_BRACKET_PREFIX_RE = re.compile(r"^\[([^\]]{1,512})\]\s*")`. Any `]` inside an archive member name prematurely terminates the bracket match!
- **Observed Output:** Provenance collapsed to `['container:zip', 'member:dir']`, completely losing the malicious filename and leaking `SPOOF_PROVENANCE/...` into the body text!
- **Structural Fix:** Escape or replace `[` and `]` inside `_sanitize_display_name()` (or pass structured view provenance metadata alongside `detail` instead of regex-scraping `[...]` prefixes!).

#### RC-C3: Opaque `coverage.probe` (`PROBE_PARTIAL`) Collapse on >4 MiB Valid Archives (`RT_C18`)
- **Probe:** `RT_C18` (valid 4.8 MiB ZIP exceeding `ARCHIVE_BUDGET = 4 MiB`).
- **Root Cause:** `HearthAV/src/scanning/scanner.py:1363-1409` (`_map_probe_limits`) maps `member_size_capped`, `read_capped`, and `oversize` to `PROBE_OVERSIZE` (`coverage.probe_size`), **but omits `archive:sampled`, `file:sampled`, and `engine:max_stage1_budget:*`**, causing all of them to fall through to `else: reason = inspection.PROBE_PARTIAL` (`coverage.probe`)!
- **Observed Output:** `py_static.limit_rules = ['coverage.probe']` (`"HearthProbe could not inspect all content within its format or resource limits."`), violating the v5 PRCF coverage-specificity contract.
- **Structural Fix:** Map `archive:sampled`, `file:sampled`, and `engine:max_stage1_budget*` explicitly to `inspection.PROBE_OVERSIZE` (`coverage.probe_size`) in `scanner._map_probe_limits()`.

---

### Part 4 — Cross-Engine Python ↔ Rust Parity Divergences (Suite E)

#### RC-E1: Five Hard Verdict Divergences + One Corroboration Drift (`94.44%` Parity)

| Probe ID | Suite | Python `hearthprobe` | Rust `hearth-probe` | Exact Root-Cause Divergence |
| :--- | :---: | :---: | :---: | :--- |
| **`RT_A06`** | A | **`T3`** (`ACG_OBFUSCATED_EXEC`) | **`T0`** *(Miss)* | Python `hearthprobe_acg_rules.py:245` detects Node `vm.runInThisContext` in Stage 2; Rust `stage2/extract.rs` omits `node_vm_exec` (only checks `vm.` inside `stage4_ml.rs`). |
| **`RT_A20`** | A | **`T0`** *(Miss)* | **`T4`** (`ACG_PERSIST_LD_SO_PRELOAD`) | Rust `stage2/extract.rs:1154` implements standalone `/etc/ld.so.preload` detection; Python Stage 2 lacks it. |
| **`RT_A22`** | A | **`T0`** *(Miss)* | **`T3`** (`ACG_SUPPLY_CHAIN_HOOK`) | Rust `stage2/extract.rs:1275` implements `CMakeLists.txt` `execute_process` detection; Python Stage 2 lacks it. |
| **`RT_B09`** | B | **`T0`** *(Clean)* | **`T4`** *(FP: `ACG_SUPPLY_CHAIN_PYPROJECT`)* | Rust `stage2/extract.rs:1239` flags *any* non-allowlisted `pyproject.toml` `build-backend`+`backend-path`; Python `hearthprobe_acg.py:894` requires suspicious naming/keywords. |
| **`RT_B24`** | B | **`T0`** *(Clean)* | **`T4`** *(FP: `ACG_AI_AGENT_HIJACK`)* | Rust `stage2/extract.rs:1406` treats backticked `curl <url> | sh` in defensive `CLAUDE.md` as `has_concrete_exec`, disabling `is_defensive_prompt_doc`; Python disambiguates it cleanly. |
| **`RT_C09`** *(signal diff)* | C | **`T4`** (includes `archive.private_stores_v2`) | **`T3`** *(omits `archive.private_stores_v2`)* | Python `hearthprobe.py:520-536` implements H1b's 2-family credential archive corroboration; Rust `lib.rs` never ported it. |

---

## Prioritized Remediation Roadmap for Blue-Team

1. **P0 — Fix Display Sanitization, Provenance & Coverage Contracts (`RC-C1`, `RC-C2`, `RC-C3`):**
   - Escape `&`, strip ECMA-48 DCS/APC/PM/SOS/C1/unterminated-OSC, neutralize `U+00AD`/`U+2060-2064`/`U+E0000-E007F`, escape brackets in virtual member names (or pass structured provenance), escape Pango tags in `local_details` display, and map `archive:sampled` + `engine:max_stage1_budget*` to `coverage.probe_size`.
2. **P0 — Eliminate Realistic Developer/Sysadmin False-Positive Factories (`RC-B1`, `RC-B2`, `RC-B3`):**
   - Fix `model.eval()` / `regex.exec()` / `def eval()` / docstring FPs, strip `//` comments in Rust/C/JS build scripts (`build.rs`), tighten `scanner._has_dynamic_subprocess`, require destructive commit for `ACG_STEALTH_RANSOMWARE`, disambiguate defensive fenced Markdown and `CLAUDE.md` in `scanner.py` and Rust, and gate `.bashrc`/`systemctl --user` on suspicious targets.
3. **P1 — Close Systemic Evasion Root Causes Across BOTH Python & Rust Simultaneously (`RC-A1`–`RC-A7`, `RC-E1`):**
   - Harden H3 PEM stripping (full X.509 ASN.1 validation + never strip inside scripts); add `builtins`/`importlib` reflection; support reversed encoded tokens and POSIX inline quote/backslash unquoting in Stage 1; complete multi-language POST egress & PowerShell `HttpClient`/`scriptblock`; expand IMDS (Azure/ECS/numeric IP), DNS `gethostbyname*`, keyring/gh/azure creds; fix multi-line persistence, standalone `.service`/`ld.so.preload`/`CMakeLists.txt`, npm `prepare`, MCP `/usr/bin/env`, Cursor `.mdc`, `from ctypes import CDLL`, `os.scandir`/`shutil.move`, ELF `{memfd_create, execve}`, and RV64GC 16-bit/32-bit instruction length decoding.
   - Sync all 6 Python↔Rust parity divergences (`RT_A06`, `RT_A20`, `RT_A22`, `RT_B09`, `RT_B24`, `RT_C09`) and re-run this exact 90-probe wargame (`redteam_wargame_v5.py`) as a mandatory post-fix regression gate!

---

## Reproducibility Commands

```bash
# 1. Python + scanner.inspect_static + Context/Sanitization inside Hardware KVM VM (zero ClamAV)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --out-dir research/scanner_v5/redteam/results \
  --cmd "python3 research/scanner_v5/redteam/redteam_wargame_v5.py --run-python --out /out/redteam_py_vm.json"

# 2. Rust hearth-probe inside Offline Docker (--network none, unprivileged uid:gid, :ro mounts)
python3 research/scanner_v5/redteam/redteam_wargame_v5.py \
  --run-rust --out research/scanner_v5/redteam/results/redteam_rust_docker.json

# 3. Merge Python VM + Rust Docker verdicts and compute strict H7 gate verdict
python3 research/scanner_v5/redteam/redteam_wargame_v5.py \
  --merge \
  --py-json research/scanner_v5/redteam/results/redteam_py_vm.json \
  --rs-json research/scanner_v5/redteam/results/redteam_rust_docker.json \
  --out research/scanner_v5/redteam/results/redteam_v5_report.json
```
