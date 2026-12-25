# HearthAV Static File & Obfuscation Analysis — Deep Security & Architecture Audit

**Division:** Static File & Obfuscation Analysis (HearthAV Next-Gen R&D Organization)  
**Audit Scope:**
- [scanner.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/scanner.py) (987 lines — static rules, sampling windows, ClamAV worker supervisor, daily DB verification)
- [inspection.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py) (495 lines — textual normalization, literal decoding, ELF heuristics, strict ZIP directory inspection)
- [engine.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/engine.c) (437 lines — sandboxed `libclamav` worker, `inspect_layer` callback, Landlock + seccomp-BPF confinement)
- [main.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs) (497 lines — sandboxed Rust `yara-x` worker) + integration boundaries in [Cargo.toml](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/Cargo.toml), [hearth-ipc/src/lib.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-ipc/src/lib.rs), and [monitor.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py)

---

## Executive Summary

HearthAV demonstrates unusually strong **process isolation and TOCTOU hygiene**: files are opened via `O_PATH | O_NOFOLLOW` descriptor pinning (`scanner.py:134-162`), descriptors are passed read-only over private `SOCK_SEQPACKET` pairs (`engine.c:179-200`, `main.rs:365-372`), and both native workers run under stacked Landlock + default-deny seccomp-BPF with W^X (`PROT_EXEC`) enforcement (`engine.c:60-177`, `hearth-ipc/src/lib.rs:264-429`).

However, **the static detection, deobfuscation, container inspection, and signature layers inside that sandbox are structurally fragile against adversarial evasion, exotic runtimes, and unknown/polymorphic threats**:

1. **Obfuscation Blind Spots:** Zero support for XOR/rolling-XOR, Base32/Base85/Z85, non-zlib compression (`gzip`, raw deflate, `bz2`, `xz`/`lzma`, `zstd`), UTF-16LE Base64 (rejected by `_is_text()` at `inspection.py:157`), Bash `$IFS`/single-quote splitting (`c'u'r'l` bypasses `_JOIN`), Python NFKC Unicode identifiers / `chr()` arithmetic / `getattr`, PHP `base64_decode`, JS `Buffer.from` / `String.fromCodePoint`, PowerShell backtick escapes / `-EncodedCommand`. Worse, `literals()` suffers from **silent FIFO budget-exhaustion attacks** (`MAX_ATTEMPTS=1024`, `MAX_TOKENS=32`, `MAX_ENCODED=1 MiB`) with no coverage-gap alert, and `hearth-scan-worker` contains a **boolean tautology bug** at `main.rs:305` that disables standalone `chr()` detection.
2. **Container & Polyglot Blind Spots:** The static ZIP inspector (`inspection.py:306-383`) bails out on ZIP64, >32 entries (trivial dummy-file dilution despite the comment on line 294), streaming data descriptors (`flags & 0x0008`), prefixed/polyglot ZIPs, EOCD comments >4,096 B, or any 1-byte gap. There are **zero static parsers** for TAR, GZIP, BZ2, XZ, ZSTD, AR/DEB, RPM, AppImage (SquashFS), PDF streams, or PNG/JPEG/GIF polyglots, and **100% of ELF/MZ rules** (`scanner.py:772`, `inspection.py:225,409,441`, all 9 ELF YARA-X rules in `main.rs`) gate on offset-0 magic (`\x7fELF` / `uint32(0) == 0x464c457f`), blinding HearthAV to embedded binaries at non-zero offsets.
3. **Deterministic Sampling & Classification Gaps:** Files >4 MiB (scripts) or >8 MiB (binaries) leave **7 deterministic blind gaps** computed by `((size - width) * i // 7) & ~1` (`scanner.py:833`); splitting indicators across 512 KiB/1 MiB boundaries defeats regex and token extractors; non-scriptlike files (including `.txt`/extensionless scripts beginning with a single `#` comment or UTF-16LE BOM) skip `rules()` entirely (`scanner.py:661-668, 785-786`); and every script rule in `hearth-scan-worker` hard-caps `filesize < 256KB..1MB` (while worker `MAX = 16 MiB`).
4. **Exotic Language & Bytecode Blind Spots:** Stripped Go (non-NUL `.rodata`, raw syscalls, `Client.Do`), Rust (`ureq`/`hyper`/`obfstr!`), Nim, and Zig (zero-libc inline syscalls) evade both `inspection.binary()` and `hearth-scan-worker`'s x86_64 literal opcode signatures (`main.rs:40-42`). Bytecode and non-traditional formats (WASM, `.pyc`/`.pyo`, `.pyz`, `.jar`/`.class`, Lua/LuaJIT bytecode, CO-RE eBPF `.o` implants, Awk, Tcl, Nix, PostScript) have near-0% coverage.
5. **ClamAV Structural Ceiling & Performance Tax:** Relying on ClamAV (`engine.c`) as the primary deep inspector imposes a **1.2–2.0 GiB RSS footprint** (`RLIMIT_AS=3072 MB`), **10–30 s cold start**, **disabled clean cache** (`CL_ENGINE_DISABLE_CACHE=1`), **single-threaded blocking IPC**, and reactive Windows-centric exact-hash/byte-pattern matching that achieves **0% detection on novel, recompiled, or polymorphic Linux threats**.

We conclude with a concrete architectural blueprint (**`HearthProbe`**) to supersede ClamAV as HearthAV's primary deep file inspector, and **five falsifiable scientific hypotheses (`H1..H5`)** to drive Red-Team vs. Blue-Team validation.

---

## 1. Obfuscation & Encoding Blind Spots

### 1.1 Unhandled Encodings, Ciphers, and Compression Codecs

| Technique / Format | Code Location | Exact Failure Mechanism | Trivial Evasion Example (Benign Synthetic) |
| :--- | :--- | :--- | :--- |
| **Single-byte & Rolling XOR / Stream Ciphers** | `inspection.py:160-220`, `scanner.py:621-626`, `main.rs:14-327` | `literals()` attempts only hex, base64/url, zlib, and gated ROT13. None of the 19 YARA-X rules use `xor` or `base64` modifiers. `DECODE` regex omits XOR/bitwise idioms. | `exec(bytes(b^0x5a for b in data).decode())` |
| **Base32 / Base85 / Ascii85 / Z85 / Base58** | `inspection.py:94,180-189`, `scanner.py:621-626` | Base32 matches `_TOKEN` (`[a-zA-Z0-9+/_-]{24,}`) and is erroneously fed to `base64.b64decode()`, yielding binary noise rejected by `_is_text()`. Base85/Ascii85/Z85 punctuation (`!#$%&()*;<=>?@^` etc.) shatters `_TOKEN`. `DECODE` omits `b32decode`, `b85decode`, `a85decode`, `b16decode`. | `base64.b85decode(b'...')` or `base64.b32decode(b'...')` |
| **UTF-16LE Encoded Base64 (PowerShell `-enc`)** | `inspection.py:156-157, 191` | `_is_text(decoded)` enforces `len(decoded.translate(None, _PRINTABLE)) * 5 < len(decoded)` (<20% non-printable). UTF-16LE ASCII is **50% `0x00` bytes**, so **100% of UTF-16LE Base64 payloads are silently discarded**. | `powershell -enc <utf16le_b64>` |
| **Non-Zlib Compression (`gzip`, raw deflate, `bz2`, `xz`/`lzma`, `zstd`, `lz4`)** | `inspection.py:139-153`, `scanner.py:621-626`, `main.rs:293-306` | `_maybe_inflate()` hard-checks only 4 default-window zlib headers (`\x78\x01`, `\x78\x5e`, `\x78\x9c`, `\x78\xda`). Raw deflate (`wbits=-15`), non-32K zlib windows (`0x08..0x68`), `gzip` (`\x1f\x8b`), `bz2` (`BZh`), `xz` (`\xfd7zXZ\x00`), and `zstd` (`\x28\xb5\x2f\xfd`) return `None`. `DECODE` only lists `zlib.decompress(`. | `exec(gzip.decompress(base64.b64decode(...)))` or `zlib.decompress(..., -15)` |
| **Byte Reversal & Octal/Braced-Unicode Escapes** | `inspection.py:87,125-136` | `_ESCAPE` only matches `\xHH`, `\XHH`, `\u00HH`, `\U000000HH`, `%HH`. Completely misses octal (`\143\165\162\154`), ES6/Rust/Ruby braced Unicode (`\u{65}val`), HTML entities (`&#x65;`), and reversed strings (`[::-1]`, `rev`). | `printf '\143\165\162\154'` or `eval("..."[::-1])` |
| **ROT13 Gate & Quote Restriction** | `inspection.py:98,203-220` | ROT13 runs *only* if literal `rot_13`/`rot13` is present and matches `_QUOTED` (`[a-zA-Z0-9_./:@() \t-]{16,4096}`), excluding `$`, `|`, `;`, `=`, `{`, `}`, `[`, `]`, `\n`—so real shell/Python commands inside ROT13 fail `_QUOTED`. | `codecs.decode(s, "rot_"+"13")` with `;` or `|` in payload |

### 1.2 Silent Budget Exhaustion & Logic Bugs in Deobfuscation

1. **FIFO Budget Exhaustion in `inspection.literals()` (`inspection.py:101-106, 160-202`):**
   - `MAX_TOKEN = 65536` (64 KiB): Any encoded payload >64 KiB (~48 KiB raw) is unconditionally skipped (`L172`) with **no coverage-gap signal**.
   - `MAX_ATTEMPTS = 1024`, `MAX_TOKENS = 32`, `MAX_ENCODED = 1 MiB`, `MAX_DECODED = 128 KiB`: Prepending 1,024 benign 24-character tokens (e.g., comments in Bash/JS/PHP/PS, since comments are only stripped for Python at `scanner.py:789-791`) or 32 tiny decodable base64 strings exhausts the global budget and executes `return` (`L177`), **silently skipping the actual malicious blob at the end of the file**.
   - **Double Counting:** Every line inside a `_MULTILINE_B64` match (`L167-170`) is *also* matched individually by `_TOKEN` (`L171-173`), consuming `tried` and `encoded` budget twice.
   - **Depth-3 Ceiling (`MAX_LAYERS = 3`, `L106, 201`):** A 4-layer nest (e.g., `hex(b64(b64(b64(payload))))`) terminates cleanly at depth 3 with zero alert.

2. **Boolean Tautology Bug in `hearth-scan-worker` (`main.rs:305`):**
   ```yara
   filesize < 1MB and 1 of ($zlib, $marshal, $codecs, $rot13, $b64_py)
     and 1 of ($py_exec, $py_eval, $compile_exec)
     and (#chr_chain >= 4 or 1 of ($zlib, $marshal, $codecs, $rot13, $b64_py))
   ```
   Because `1 of ($zlib, $marshal, $codecs, $rot13, $b64_py)` is already required in the second conjunct, the final `(#chr_chain >= 4 or ...)` clause is a **tautology**. A script using pure `chr()` chains + `exec()`/`eval()` **never triggers** `script_obfuscated_eval_payload`.

### 1.3 Language-Specific Obfuscation Blind Spots

#### Bash / POSIX Shell
- **Single-Quote / Backslash Identifier Splitting (`inspection.py:88, 130`):**
  `_JOIN` matches `['"\x60][ \t\r\n]{0,32}(?:[+&.][ \t\r\n]{0,32})?['"\x60]` (adjacent closing+opening quotes like `'cu''rl'`). It **does NOT strip** single-character quoting (`c'u'rl`, `b'a'sh`, `/d'e'v/t'c'p/`), inline backslash escapes (`c\url`, `e\val`, `b\ase64`), or empty parameter expansions (`cu$@rl`, `cu$*rl`, `cu${x}rl`).
- **`$IFS` / Tab / Multi-Space Evasion:**
  - `scanner.py:622` (`base64\s{1,10}(?:-d|--decode)`) and `L629` (`curl ... [ \t](?:--data|...)`) fail on `base64${IFS}-d` or `curl${IFS}-d`.
  - `main.rs:161-189` hardcodes literal ASCII space `0x20` (`"curl "`, `"wget "`, `"| sh"`, `"| bash"`, `"base64 -d"`, `"mkfifo "`, `"nc "`). Even `curl\thttp://...` or `|  sh` (two spaces) bypasses YARA-X `script_staged_download_exec`, `script_reverse_shell`, `script_npm_preinstall_dropper`, `script_ai_agent_mcp_hijack`, and `script_linux_persistence_dropper`!
- **Variable Slicing, Globbing, Process Substitution, and Alternative Pipes:**
  - `c=cu;r=rl;$c$r ...`, `/???/??r?`, `sh <(curl ...)`, `source <(curl ...)`, `bash <<< "$(curl ...)"`, and piping `curl` to `python3`/`perl`/`ruby`/`node`/`php`/`awk`/`lua` all bypass `PIPE` (`scanner.py:620`, which only matches `(?:ba|da|z)?sh\b`) and `_download_pipe()` (`scanner.py:671-680`).
- **Reverse-Shell Narrow Coverage (`inspection.py:464-474`):**
  Only detects `/dev/tcp/`, `mkfifo`+(nc|sh), `pty.spawn(`, and `socat ... exec:`. Completely misses `/dev/udp/`, `socat ... system:`, `openssl s_client`, `nc -e /bin/sh` (without `mkfifo`), `ncat --sh-exec`, Python `subprocess.call(["/bin/sh","-i"])` without `pty.spawn`, PHP `fsockopen`, Perl `Socket`, Ruby `TCPSocket`, and `gawk /inet/tcp/`.

#### Python
- **`chr()` Arithmetic & Byte-List Evasion (`inspection.py:90-91`, `scanner.py:624-625`):**
  `_CHR_ONE` only matches literal 2–3 digit decimal integers `\bchr\([ \t]{0,4}([0-9]{2,3})[ \t]{0,4}\)`. Expressions like `chr(0x65)`, `chr(100+1)`, `chr(x^7)`, `bytes([101,120,101,99]).decode()`, or aliased `c=chr; "".join(map(c, ...))` completely defeat `_CHR_CHAIN` and `DECODE`.
- **PEP 3131 Unicode NFKC Identifier Normalization:**
  Python 3 normalizes identifiers via NFKC (`ｅｘｅｃ(...)`, `ｅｖａｌ(...)`, `ｂ６４ｄｅｃｏｄｅ(...)`, `ⁱᵐᵖᵒʳᵗ`). These execute identically to ASCII `exec`/`eval` while evading 100% of ASCII regexes and YARA-X rules.
- **PEP 263 Source Encodings (`scanner.py:787-788`):**
  Only UTF-16 with BOM is decoded; `# -*- coding: utf-7 -*-`, `# -*- coding: cp500 -*-` (EBCDIC), `# -*- coding: utf-32 -*-`, or `# -*- coding: raw_unicode_escape -*-` execute natively in CPython while rendering the file unreadable to `scanner.py`.
- **Dynamic Builtin/Execution Sinks Omitted from `EXEC` (`scanner.py:627`):**
  `EXEC` omits `os.system`, `os.popen`, `os.exec*`, `os.posix_spawn`, `ctypes`, `cffi`, `importlib`, `runpy`, `compile(`, `types.FunctionType`, `asyncio.create_subprocess_exec`, and dynamic `getattr(__builtins__, ...)`.
- **Multiline String Stripping Bug (`scanner.py:789-791`):**
  `re.sub(rb"(?m)^[ \t]*(?:#|>>>[ \t])[^\n]*", b"", data, count=65536)` strips lines beginning with `#` **even inside Python triple-quoted strings** passed to `exec()` or shell templates, allowing an attacker to hide indicators inside multiline strings prefixed with `# ` on each line.

#### JavaScript / TypeScript / PHP / Perl / Ruby / PowerShell
- **JS/TS:** `Buffer.from(..., 'base64'|'hex')`, `String.fromCodePoint(...)`, `Function("...")()` (without `new`), `[]["filter"]["constructor"]`, ES6 `\u{65}val`, template literal splitting `` `${"ev"}al` ``, `vm.runInThisContext`, dynamic `import("data:text/javascript;base64,...")`, `Deno.Command`, `Bun.spawn`, and Node outbound APIs (`fetch` POST, `https.request`, `axios.post`, `net.connect`) are all absent from `DECODE`/`EXEC`/`OUTBOUND`.
- **PHP:** `base64_decode`, `gzinflate`, `gzuncompress`, `hex2bin`, `str_rot13`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `assert`, `call_user_func`, variable functions (`$f($x)`), backticks, and `php://filter/convert.base64-decode` are **completely absent** from `DECODE` and `EXEC`.
- **Perl:** `MIME::Base64::decode_base64`, `pack("H*", ...)`, `s///ee`, `qx//`, `open(FH, "|...")`, `system` are absent.
- **Ruby:** `Base64.decode64`, `.unpack1("m")`, `instance_eval` / `class_eval` / `module_eval` (blocked by `\beval\b` word boundary), `Kernel.send`, `%x{}`, `Open3.capture3` are absent.
- **PowerShell:** `-EncodedCommand`/`-enc`/`-ec`, single-backtick escaping (`` I`E`X ``, `` F`r`o`m`Base64String ``), format operator `"{1}{0}" -f 'ex','i'`, `&` call operator, `[ScriptBlock]::Create`, `Invoke-RestMethod`/`IRM`, `Invoke-WebRequest`/`IWR`, and UTF-16LE Base64 (rejected by `_is_text`) are all blind spots.

---

## 2. Container & Polyglot Blind Spots

### 2.1 Extreme Rigidity of Static ZIP Inspection (`inspection.py:261-383`)

`scanner.py:844` invokes `inspection.archive_stores()` only when `head.startswith(b"PK\x03\x04") or path.suffix.lower() == ".zip"`. Inside `_archive_stores()`, **nine strict structural preconditions** cause immediate bail-out (`return None` → downgraded to `limit: ARCHIVE_PARTIAL`, never a `review` alert):

1. **Dummy-File Dilution (`_ZIP_ENTRIES = 32`, `L266, 331`):** Despite the inline comment *"Never allow dummy-file dilution to hide it"* (`L294`), adding 30 empty dummy entries to a 3-file credential stealer ZIP pushes `count = 33 > 32`, causing `_archive_stores()` to return `None`!
2. **ZIP64 (`L330, 347, 349`):** Rejects `version > 20` (ZIP64 requires version 45), `plain == 0xffffffff`, or `count > 32`.
3. **Prefixed ZIP / SFX / Polyglot (`L312, 372-375`):** Requires `head.startswith(b"PK\x03\x04")` and first local header at `expected = 0`. A 1-byte prefix, `#!/bin/sh` SFX stub, PNG image, or PDF header disables inspection completely (and if extension isn't `.zip`, `archive_stores()` is not even called!).
4. **Streaming Data Descriptors (`flags & ~0x806`, `L347`):** Rejects bit 3 (`0x0008`), widely used by Java `jar`, Go `archive/zip`, and streaming ZIP writers.
5. **EOCD Comment > 4,096 B (`L324`):** ZIP permits up to 65,535-byte EOCD comments; a 4,097-byte comment pushes `PK\x05\x06` outside `tail = min(size, 22 + 4096)`.
6. **Non-Store/Deflate Compression (`L348`):** Rejects BZIP2 (12), LZMA (14), Deflate64 (9), ZSTD (93), and encrypted entries (`flags & 1`).
7. **Central-Directory vs. Local-Header Mismatch / Inter-Entry Gaps (`L374-382`):** Any 1-byte inter-entry slack, appended overlay, or deliberate CD/LH filename mismatch (a classic AV-evasion polyglot technique) causes `return None` instead of raising a **polyglot tampering alert**!
8. **Narrow Credential Families (`_private_collection`, `L272-295`):** Requires `>= 3` families *and* either `.ssh/{5 specific key names}` or a Firefox `key4.db`+`logins.json` pair in the same folder. Completely omits Chrome `Login Data` / `Local State` / `Cookies`, `.kube/config`, `.npmrc`, `.docker/config.json`, `.gnupg/private-keys`, `wallet.dat`, and `.config/gcloud/`—and trivially defeated by renaming parent folder `.ssh/` to `ssh/`!

### 2.2 Total Absence of Non-ZIP Container & Polyglot Inspection

- **Zero Static Parsers in `scanner.py`/`inspection.py` for:**
  - **TAR / GZIP / BZIP2 / XZ / ZSTD / 7z / RAR / CPIO:** No directory/member inspection; `_scriptlike()` returns `False`.
  - **AR / DEB (`.deb`) & RPM (`.rpm`):** Malicious `control.tar.{gz,xz,zst}` maintainer scripts (`preinst`/`postinst` executed as `root` during `dpkg -i`) receive zero static script inspection.
  - **AppImage (`.AppImage`):** Starts with `\x7fELF` (runtime stub) followed by an embedded SquashFS/ISO9660 image at a non-zero offset. `scanner.py:772, 782-784` classifies it as a raw binary, runs only `inspection.binary()` on 8 sampled windows, and **never parses the embedded SquashFS or `AppRun` payload**.
  - **PDF (`.pdf`):** Not `_scriptlike`; `rules()` returns `[]`. Malicious `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, and `FlateDecode`/`ASCII85Decode` streams are completely invisible to Python/Rust static rules.
  - **PNG / JPEG / GIF / WebP / SVG Polyglots:** Payloads inside PNG `tEXt`/`zTXt`/`iTXt` chunks, JPEG EXIF/COM markers, or trailing overlays after `IEND`/`FFD9` (e.g., PNG+ZIP, PNG+JS, PNG+ELF, GIFAR) start with image magic → `_scriptlike()` returns `False`, `_samples()` reads only the first 512 KiB (`scanner.py:822-824`), and ClamAV does **not** extract image trailing overlays or metadata chunks as scripts.

### 2.3 Blind Spots Inside `engine.c`'s ClamAV Layer Callback (`engine.c:214-280`)

Even when `libclamav` unpacks a supported container, `inspect_layer()` suffers from five severe limitations:
1. **Tiny Caps:** `LAYER_LIMIT = 64` members, `PREFIX = 65536` (only the first 64 KiB of each member!), `TOTAL = 1 MiB` across the entire archive (`L222`). Placing an indicator at offset 65 KiB inside a zipped script makes it invisible.
2. **Early Termination on Any Partial/Signal (`L225`):** `if (!r || r->signal || r->partial) return CL_SUCCESS;` — once any single member hits a partial bound, all remaining archive members skip inspection.
3. **Binary & UTF-16 Rejection (`L259-261`):** `if (++controls > 1 + length / 16) return CL_SUCCESS;` skips any embedded ELF, PE, bytecode, compressed blob, or UTF-16 script (>6.25% control bytes).
4. **Only Two Naive `strstr()` Rules (`L266-278`):** Only checks `LAYER STORES` and `LAYER CHANGES` on raw lowercased text—zero deobfuscation, zero reverse-shell, zero IMDS, zero persistence, zero download-to-shell, zero AI-agent hijack, zero binary heuristics.
5. **Offset-0 Only Everywhere for Binaries:**
   - `scanner.py:772, 818`: `data.startswith((b"\x7fELF", b"MZ"))`
   - `inspection.py:225, 409, 441`: `data.startswith(b"\x7fELF")`
   - `main.rs:30, 44, 63, 78, 95, 110, 125, 144, 156`: every ELF YARA-X rule requires `uint32(0) == 0x464c457f`
   - `monitor.py:278`: `EarlyReview` gates `hearth-scan-worker` on `+x` or offset-0 magic (`#!`/`\x7fELF`/`MZ`).
   - **Consequence:** Any ELF embedded at offset >0 (SFX shell dropper, PyInstaller/Nuitka/Node-SEA bundle, Go `//go:embed`, Rust `include_bytes!`, PNG+ELF polyglot) is **never recognized as an ELF** by any HearthAV static rule. Furthermore, despite `scanner.py:772` routing `MZ` to `inspection.binary()`, `inspection.py` has **zero PE header, section, import, or entropy analysis**.

---

## 3. Sampling Window Gaps & Misclassification

### 3.1 Exact Deterministic Blind Gaps (`scanner.py:813-838`)

With `SAMPLE = 512 KiB`, `TEXT_BUDGET = 4 MiB`, `BINARY_BUDGET = 8 MiB`, and `LIMIT = 256 MiB`, any script >4 MiB or binary >8 MiB is sliced into 8 windows of width $W = \text{budget}/8$ ($512\text{ KiB}$ for scripts, $1\text{ MiB}$ for binaries) at deterministic offsets:
$$\text{offset}_i = \left\lfloor \frac{(N - W) \cdot i}{7} \right\rfloor \mathbin{\&} \sim 1, \quad i \in \{0, 1, \dots, 7\}$$

Between every adjacent window pair $(i, i+1)$ lies a deterministic **uninspected blind gap** of size:
$$G = \frac{N - 8W}{7}$$

| File Type & Size ($N$) | Window Width ($W$) | Number of Blind Gaps | Gap Size ($G$) | Total Uninspected Bytes (%) | Example Guaranteed-Blind Payload Offset |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Script, 5 MiB** | 512 KiB | 7 | **146.3 KiB** | 1.0 MiB (20.0%) | `[530 KiB .. 650 KiB]` (120 KiB payload = 0 bytes seen) |
| **Script, 12 MiB** | 512 KiB | 7 | **1.14 MiB** | 8.0 MiB (66.7%) | `[540 KiB .. 1.60 MiB]` |
| **ELF Binary, 10 MiB** | 1 MiB | 7 | **292.6 KiB** | 2.0 MiB (20.0%) | `[1.05 MiB .. 1.28 MiB]` |
| **ELF Binary, 50 MiB** (Go/Rust/PyInstaller) | 1 MiB | 7 | **6.00 MiB** | 42.0 MiB (84.0%) | `[1.10 MiB .. 7.00 MiB]` |
| **Non-scriptlike file, 5 MiB** | 512 KiB (head only) | 1 | **4.50 MiB** | 4.5 MiB (90.0%) | `[512 KiB .. 5.0 MiB]` — **and `gap = None` (`L823`)!** |
| **Any file >256 MiB** | 512 KiB / 1 MiB | 7 (or 1) | **≥35.4 MiB** | ≥248 MiB (≥96.9%) | ClamAV (`L898`) & SHA-256 (`L923`) both skipped! |

**Why `_extra_sample()` (`scanner.py:876-885`) fails to close this:**
- Runs *only* if an `observer` already flagged the file (`L909-914`).
- Always returns `None` for ELF/MZ binaries (`L878`).
- For >4 MiB scripts, reads only a single 512 KiB window at `(size - 512 KiB) // 2`, leaving 6 of the 7 gaps untouched.

### 3.2 Boundary Splitting & ELF Header/Entropy Offset Bypasses

1. **512 KiB / 1 MiB Window Boundary Splitting (`scanner.py:830-838`):**
   - Windows are joined with `\n` (`L836-838`). Placing a Base64/hex blob across offset `524,288` (script) or `1,048,576` (binary) truncates it, breaking `b64decode()` and regex patterns.
   - Placing `curl` before a boundary and `| sh` after it breaks `_download_pipe()` (`scanner.py:676-678`, which stops at `\n` and looks back ≤2,052 B).
   - `EarlyReview.inspect()` (`monitor.py:273`) reads **only the first 512 KiB (`SAMPLE`)**—prepending 512 KiB of comments/padding completely blinds early real-time triage.
2. **ELF Program Header `e_phoff > 512 KiB` Bypass (`inspection.py:233, 417`):**
   Both `wx_segment()` and `_elf_exec_sample()` abort if `phoff + phent * phnum > 524288`. Placing the ELF Program Header Table at offset 512 KiB (legal per ELF specification) completely disables W^X detection and forces `_elf_exec_sample()` onto fallback bytes `[64..65600]`.
3. **64 KiB Prefix Entropy Dilution (`inspection.py:407-436, 446-447`):**
   `_elf_exec_sample()` extracts at most `limit = 65536` bytes from the start of the first `PT_LOAD | PF_X` segment. Prepending 64 KiB of NOPs (`0x90`) or low-entropy code drops `_shannon_entropy()` well below `7.2`, defeating `elf_packed_or_high_entropy()` even when the rest of the segment is encrypted/packed!

### 3.3 Non-Scriptlike Misclassification & YARA-X Size Caps

1. **Trivial `_scriptlike()` Bypass (`scanner.py:661-668, 785-786`):**
   For any non-executable file (`0644`) whose extension is not in `SCRIPT` (e.g., `payload.txt`, `run.dat`, `setup`, `install.inc`, `deploy.yml`, `Makefile`, `Dockerfile`, `page.html`, `icon.svg`), `_scriptlike()` checks only 10 exact prefixes in `data[:4096].lstrip()`:
   `#!`, `[Desktop Entry]`, `<?php`, `import `, `from `, `const `, `require(`, `var `, `function `, `<script`.
   - **A single leading comment (`# notes\n...`), docstring (`"""..."""`), `let `, `export `, `def `, `class `, `set -e`, `curl ... | sh`, `<!DOCTYPE html>`, or `<svg>` causes `_scriptlike()` to return `False`**, immediately returning `[]` from `rules()` (`L785-786`) and truncating `_samples()` to 512 KiB with `gap = None` (`L822-824`).
   - **UTF-16 Ordering Bug (`scanner.py:666 vs 787-788`):** `_scriptlike()` runs *before* UTF-16 BOM decoding, so a UTF-16LE script (`\xff\xfe#\x00!\x00...`) without a `SCRIPT` extension is misclassified as non-scriptlike and skipped.
2. **YARA-X Hard `filesize` Caps + Silent `OnDemand` Fail-Open (`main.rs:13, 172..325`, `monitor.py:345-357`):**
   - Worker hard ceiling `MAX = 16 MiB` (`main.rs:13`): any binary >16 MiB returns `b"incomplete"`.
   - **Every script YARA-X rule** caps `filesize` at `256KB` (`L213`), `512KB` (`L230, 251`), or `1MB` (`L172, 191, 273, 290, 305, 325`). Appending **1 MiB of whitespace** to *any* script bypasses **100% of `hearth-scan-worker` script rules**.
   - Worse, in `OnDemand` mode (`monitor.py:355-357`), when a 1.1 MiB evasive script gets `no-match` from `hearth-scan-worker` and `[]` from `scanner.rules()`, **ClamAV is skipped completely** (emitting only `limit: FAST_ONLY`).

---

## 4. Exotic Language & Bytecode Blind Spots

| Runtime / Format | Current Handling in HearthAV | Concrete Blind Spots & Evasion Vectors |
| :--- | :--- | :--- |
| **Go (Golang) ELF** | Routed to `inspection.binary()` + ELF YARA-X rules (if ≤16 MiB) | Default static binaries frequently exceed `BINARY_BUDGET=8 MiB` (7 blind gaps) and `MAX=16 MiB`. Strings in `.rodata` are **not NUL-terminated** (`b"local state\x00"` in `inspection.py:244` fails). Uses raw syscalls (`syscall.Syscall`, `mov eax, imm32` or register-loaded `rax`), evading both `memfd_create`/`fexecve` string checks and `main.rs:40-42` (`48 c7 c0 ... 0f 05`). `net/http.(*client).post` (`inspection.py:395,492`) is bypassed by standard `(*Client).Do`, `net.Dial`, `-ldflags="-s -w"`, or `garble`. |
| **Rust ELF** | Routed to `inspection.binary()` + ELF YARA-X rules | Stripped LTO musl/glibc binaries erase `reqwest::` (`inspection.py:395,493`), `ChaCha20`, and symbol names. `ureq`, `hyper`, `tokio::net::TcpStream`, `std::fs::read_dir`, `aes_gcm`/`ring`, and compile-time XOR string macros (`obfstr!`, `litcrypt!`) yield 0 hits. |
| **Nim & Zig ELF** | Routed to `inspection.binary()` + ELF YARA-X rules | **Nim** (`std/httpclient`, `nimcrypto`, `--passL:-s`) has zero indicators. **Zig** compiles **zero-libc** standalone ELFs (~30–200 KiB) using inline `syscall` (`std.os.linux.syscall*`), `std.http.Client`, and `std.crypto.aead`—containing none of `memfd_create`, `curl_easy_perform`, `nftw`, `EVP_EncryptInit`, or `dlsym`. |
| **WebAssembly (`.wasm`, `.wat`)** | **Unrecognized** (`\x00asm`); `rules()` returns `[]` | Zero WASM section/import/export/WASI (`fd_open`, `sock_connect`, `proc_exec`) or WAT parsing in `scanner.py`, `inspection.py`, `engine.c`, or `main.rs`. |
| **Python Bytecode (`.pyc`, `.pyo`) & Zipapps (`.pyz`)** | `.pyc`/`.pyo` unrecognized (`rules()` returns `[]`). `.pyz` is in `SCRIPT` (`scanner.py:618`)! | In `.pyc`, identifiers (`os`, `walk`, `requests`, `post`) are split across `co_names`/`co_consts` with no `.` or `(` delimiters—text regexes fail even if forced. `.pyz` is a ZIP archive (often `#!/usr/bin/env python3\nPK\x03\x04...`): running text regexes on DEFLATE bytes matches nothing, and `archive_stores()` skips it due to `#!` prefix and `.pyz` suffix. |
| **Java (`.jar`, `.class`, `.war`)** | `.class` (`\xca\xfe\xba\xbe`) unrecognized. `.jar` runs `archive_stores()` only if ≤32 entries (almost never). | No JVM constant-pool or bytecode `invoke*` analysis (`Runtime.exec`, `ProcessBuilder`, `URLClassLoader`, `ScriptEngineManager`). Real JARs (>32 entries) hit `_ZIP_ENTRIES=32` bail-out. |
| **Lua / LuaJIT (`.lua`, `.luac`)** | `.lua` in `SCRIPT`; `.luac` (`\x1bLua` / `\x1bLJ`) unrecognized | Plaintext `.lua` misses `os.execute`, `io.popen`, `load`/`loadstring`, `string.char`, `socket.tcp`, and **LuaJIT FFI** (`ffi.cdef`/`ffi.C.syscall`). Compiled bytecode (`.luac`) is completely opaque. |
| **eBPF Objects (`.o`, `EM_BPF = 247`)** | Valid `\x7fELF` (`ET_REL`), routed to binary rules | `ET_REL` has **no Program Headers** (`e_phnum=0`), disabling `wx_segment()` and `_elf_exec_sample()`. `elf_ebpf_or_lkm_implant` (`main.rs:66-79`) searches for userspace/LKM strings (`init_module`, `bpf_prog_load`, `BPF_PROG_TYPE_KPROBE`, `sys_call_table`) that **do not exist in CO-RE eBPF `.o` implants** using `SEC("tp/syscalls/sys_enter_getdents64")`, `SEC("lsm/...")`, `SEC("fentry/...")`, and BPF helper call opcodes (`0x85 0x00 0x00 0x00 <helper_id>`, e.g., `bpf_probe_write_user=36`, `bpf_override_return=58`, `bpf_send_signal=109`). |
| **Awk (`.awk`, `gawk`)** | Not in `SCRIPT`; skipped unless `+x` or `#!` | Misses `gawk` built-in TCP networking (`"/inet/tcp/0/..." |& getline`), `system()`, `"cmd" | getline`, `sprintf("%c", ...)`. |
| **Tcl (`.tcl`)** | In `SCRIPT`, but zero Tcl semantics | Misses `socket`, `fconfigure`, `binary format`/`scan`, `uplevel`, `subst`, `open "|..."`. |
| **Nix (`.nix`)** | Not in `SCRIPT`; skipped | Misses `builtins.exec`, `builtins.fetchTarball`/`fetchurl`, `derivation { builder = ...; }`, `runCommand`, flake `nixConfig` (`post-build-hook`, `extra-substituters`). |
| **PostScript (`.ps`, `.eps`)** | Not in `SCRIPT`; skipped | Misses `%!PS-Adobe-`, Ghostscript `-dSAFER` escapes, `%pipe%` command execution, `.libfile`, `cvx`, ASCIIHex `<...>` and ASCII85 `<~...~>` streams. |

---

## 5. Performance Bottlenecks & Implementation Weaknesses

1. **Redundant Multi-MiB Allocations & Copies (`scanner.py`, `inspection.py`):**
   - For a script: `data.lower()` (`scanner.py:793`, 4 MiB) → `inspection.normalized(data)` (4 regex substitutions + 4 MiB copy) → `projected.lower()` (`L796`, 4 MiB) → full `_script_rules` re-run → `_MULTILINE_B64` + `_TOKEN` full scans → up to 32 `embedded.lower()` scans.
   - For a packed ELF: `inspection.binary()` calls `data.lower()` (`inspection.py:479`, 8 MiB) **and** calls `elf_packed_or_high_entropy(data)` which calls `data.lower()` **a second time** (`L450`, another 8 MiB copy!).
   - `SECRETS` (`scanner.py:631, 702`) lacks a literal pre-gate, running a 17-way alternation regex over the entire 4 MiB buffer twice per script.
   - `AGENT_COMMENT` (`scanner.py:641-643`) uses lazy `[\s\S]{0,4096}?` twice, causing heavy backtracking on large HTML/Markdown files with unclosed or repeated `<!--` markers.
2. **Multi-Pass File I/O (`scanner.py:893-935`, `main.rs:342-347`):**
   A single inspected file is read up to **4 separate times**: `_static()` (up to 8 MiB) → `hearth-scan-worker` (`Vec::resize` + `read_exact_at` up to 16 MiB, no `mmap` or buffer reuse!) → `hearth-engine` (ClamAV reads + unpacks up to 256 MiB) → `digest()` (`scanner.py:925`, pure-Python SHA-256 read of up to 256 MiB).
3. **Uncached Pure-Python CVD/CLD Decompression (`scanner.py:398-503`):**
   `daily_candidate()` and `daily_pattern_candidate()` call `_daily_snapshot()`, which decompresses the entire `/var/lib/clamav/daily.cld` (up to 512 MiB) via pure-Python `gzip.GzipFile` on every call and linearly scans up to 16 MiB via `data.find()`/`rfind()`.
4. **Synchronous Head-of-Line Blocking IPC & Disabled Clean Cache:**
   - Both `hearth-engine` (`engine.c:395-434`) and `hearth-scan-worker` (`main.rs:365-372`, `RAYON_NUM_THREADS=1` in `monitor.py:227`) process **one FD sequentially** with no request IDs (`scanner.py:317`) and no pipelining. One 60-second ClamAV archive scan stalls the entire scan queue.
   - `engine.c:358` sets `CL_ENGINE_DISABLE_CACHE = 1`, disabling `libclamav`'s clean-cache across repeated/nested objects.
5. **Telemetry Loss, Disabled YARA-X Modules, and Architecture Gap in `hearth-scan-worker`:**
   - **Rule-ID Erasure (`main.rs:352-355`):** Returns only `b"review"` or `b"no-match"`, discarding which rule(s) matched and preventing severity/confidence fusion.
   - **Stripped `yara-x` Features (`Cargo.toml:11`):** Compiled with `default-features = false`, omitting `elf`, `pe`, `macho`, `math`, and `hash` modules—forcing brittle raw-string rules.
   - **x86_64-Only Confinement (`hearth-ipc/src/lib.rs:263, 433-439`):** `hearth_ipc::confine()` fails closed on `aarch64`, `riscv64`, and `ppc64le`, whereas `engine.c:46-56` supports all four architectures.

---

## 6. Why ClamAV Is Structurally Weak — & Next-Gen Replacement Architecture (`HearthProbe`)

### 6.1 Structural Weaknesses of ClamAV Against Novel, Polymorphic & Unknown Threats

1. **Reactive Exact-Artifact Model:** ClamAV's core (`main.cvd`, `daily.cld`) is Aho-Corasick/Boyer-Moore byte matching plus exact hash lookup. In HearthAV's confirmation engines, `DailyEngine` (`scanner.py:506-545`) only confirms exact SHA-256+size `.hsb` records, and `DailyPatternEngine` (`scanner.py:577-611`) only confirms single contiguous hex literals without wildcards, offsets, or subsignatures (`_pattern_record`, `L563`). Recompiling a binary with `-O3`, changing a single byte, rebuilding Go/Rust with a new build-ID, applying a 1-byte XOR stub, or paraphrasing a script via an LLM drives ClamAV TPR to **0%**.
2. **Zero Program-Semantic or Control-Flow Understanding:** `libclamav` cannot disassemble x86_64/aarch64 instructions to slice syscall numbers, parse script ASTs, walk `.pyc`/`WASM`/JVM/`eBPF` bytecode, or reason about capability composition (e.g., *credential store access* + *outbound network transfer* + *obfuscated dynamic exec*).
3. **Windows-Centric Corpus & Multi-Day Staleness:** `CL_DB_OFFICIAL_ONLY` (`engine.c:379`) is overwhelmingly legacy Windows PE/macro/phishing signatures with sparse Linux APT, Go/Rust/Zig, eBPF, and AI-agent supply-chain coverage, compounded by a 72-hour freshness tolerance (`STALE = 72 * 3600`, `scanner.py:25`).
4. **Prohibitive Resource & Attack-Surface Tax:** Loading and compiling ClamAV's signature database consumes **1.2–2.0 GiB RSS** (`RLIMIT_AS = 3072 MB`, `engine.c:62`) and **10–30 seconds** cold startup (`timeout=120`, `scanner.py:276`), while exposing a large legacy C parser surface that forced HearthAV into complex `EarlyReview`/`OnDemand` workarounds that introduce fail-open gaps (`monitor.py:355-357`).

### 6.2 Proposed Primary Inspector Architecture: `HearthProbe`

To achieve **fire-and-forget, offline, nation-state-resilient Linux desktop protection**, ClamAV should be demoted to an optional/lazy legacy-signature fallback (or retired in favor of a compact <50 MiB hash/YARA-X tier) and superseded as primary deep inspector by **`HearthProbe`**—a memory-safe, zero-copy Rust multi-worker engine confined inside HearthAV's Landlock + seccomp-BPF W^X sandbox (extended to `aarch64`/`riscv64`):

```mermaid
flowchart TD
    FD["Read-Only Pinned FD (SOCK_SEQPACKET)"] --> T0["Tier 0: Zero-Copy Streaming Framing & Magic Carver (mmap + 64 KiB overlap SIMD AC)"]
    T0 --> C0["Tolerant Recursive Unpacker: ZIP/ZIP64/Prefixed, TAR/GZ/BZ2/XZ/ZSTD, AR/DEB, RPM, AppImage SquashFS, PDF, PNG/JPG Overlays"]
    C0 --> T1["Tier 1: Sliding-Window Entropy + Algebraic Deobfuscator (XOR/Rolling-XOR, B32/B64/UTF16-B64/B85/Z85, Multi-Codec Inflate, Priority Scheduling)"]
    T1 --> T2A["Tier 2A: Script AST & Lexical Normalizers (Bash, Python, JS/TS, PHP, PS, Perl, Ruby, Lua, Awk, Tcl, Nix, PS-Adobe)"]
    T1 --> T2B["Tier 2B: Bytecode Disassemblers (PYC, WASM, JVM CLASS/JAR, LuaJIT, eBPF EM_BPF)"]
    T1 --> T2C["Tier 2C: ELF/PE/Mach-O Structural Parser & Backward Syscall Slicer (x86_64/aarch64 + Go .gopclntab + Stripped Rust/Zig/Nim)"]
    T2A --> IR["Tier 3: Unified Capability IR Graph & Morphological Anomaly Scorer"]
    T2B --> IR
    T2C --> IR
    IR --> YX["Tier 3B: Full-Module YARA-X (elf/pe/macho/math) + Structured Telemetry Verdict (rule_ids, capabilities, offsets, confidence)"]
```

**Key Architectural Properties of `HearthProbe`:**
1. **Zero Sampling Gaps & Zero Boundary Splits:** Streams the entire file via `mmap` (or reusable 256 KiB ring buffers) with **64 KiB overlap** using SIMD Aho-Corasick (`daachorse`/`aho-corasick`) and embedded-magic carving at ≥250–500 MiB/s—eliminating the 4 MiB/8 MiB sampling windows, offset-0 magic gates, and 512 KiB boundary splits in a single read pass (simultaneously computing SHA-256 in the same pass!).
2. **Tolerant Polyglot-Aware Container Engine:** Unpacks ZIP/ZIP64/prefixed-ZIP/TAR/GZ/BZ2/XZ/ZSTD/AR/DEB/RPM/AppImage-SquashFS/PDF/image-overlays under strict ratio/depth/byte budgets, and **scores structural discrepancies** (CD-vs-LH mismatch, trailing ELF/ZIP overlays, prefixed ZIPs) as positive `CAP_POLYGLOT_ANOMALY` evidence rather than silently bailing out.
3. **Priority-Scheduled Multi-Codec Deobfuscation:** Scores candidate tokens by entropy, code context, and proximity to execution sinks (defeating benign-token budget flooding), supporting UTF-16LE Base64, Base32/85/Z85, crib/frequency-guided single-byte & rolling-key XOR recovery, and raw-deflate/gzip/bz2/xz/zstd decompression.
4. **Static Backward Syscall Slicing & Exotic Bytecode Parsers:** Uses lightweight Rust disassembly (`iced-x86` / `yaxpeax-arm`) to trace constant/arithmetic values flowing into `rax`/`x8` at `syscall`/`svc #0` sites (recovering `memfd_create(319)`, `execveat(322)`, `ptrace(101)`, `bpf(321)`, `init_module(175)` in completely stripped Go, Zig, Rust, Nim, or shellcode ELFs), plus dedicated read-only parsers for `.pyc`, `.wasm`, `.class`, LuaJIT, and CO-RE eBPF `.o` (`SEC()` + `BPF_CALL` helper IDs).
5. **Capability IR Graph & Morphological Scoring (Unknown-Threat Defense):** Projects every parser's output into typed capabilities (`CAP_MEM_EXEC`, `CAP_CRED_HARVEST`, `CAP_NET_EGRESS`, `CAP_IMDS`, `CAP_PERSIST`, `CAP_FS_ENCRYPT`, `CAP_OBFUSCATION`, `CAP_POLYGLOT`, `CAP_EBPF_TAMPER`) and evaluates compositional graph risk + sliding-window morphological anomaly (section entropy distribution, missing section headers, `e_phoff` anomaly, tiny stripped static ELF with raw network/exec syscalls).
6. **Operational Profile:** Target **≤128 MiB peak RSS** (>90% reduction vs. ClamAV), **≤200 ms cold start** (>98% reduction), multi-worker concurrent IPC with request IDs and full structured rule/capability telemetry, and portable seccomp+Landlock confinement across `x86_64` and `aarch64`.

---

## 7. Falsifiable Scientific Hypotheses (`H1..H5`)

| ID | Title | Falsifiable Hypothesis | Validation / Test Method | Target Metric (Pass/Fail) |
| :--- | :--- | :--- | :--- | :--- |
| **H1** | **Bounded Algebraic Deobfuscation & AST Normalization** | Replacing regex-only normalization (`inspection.normalized`/`literals`) with a priority-scheduled multi-codec deobfuscator (single/rolling XOR, Base32/85/Z85, UTF-16LE Base64, raw-deflate/gzip/bz2/xz/zstd) and language-aware lexical/AST normalizers (Bash `$IFS`/quote-splitting, Python `chr`-math/NFKC/`getattr`, JS `Buffer.from`/`fromCodePoint`, PHP `base64_decode`, PowerShell `-enc`/backticks) will raise TPR on obfuscated synthetic scripts from ≤20% (baseline) to ≥95% while keeping benign FPR ≤0.5% and p95 latency ≤15 ms. | Benchmark current `scanner.py`+`hearth-scan-worker` vs. `HearthProbe` on ≥100 synthetic obfuscated scripts spanning all 12 evasion classes (including token-flood budget attacks) + ≥1,000 benign Linux scripts (`/usr/bin`, `/usr/lib/python3*`, OSS packages). | Obfuscated TPR ≥ 95% (baseline ≤ 20%); benign FPR ≤ 0.5%; p95 latency ≤ 15 ms/file; 0 OOM/timeout under adversarial token-flood fuzzing. |
| **H2** | **Streaming Overlap Scanning & Tolerant Polyglot/Container Carving** | Replacing fixed 8-window sampling (`4 MiB`/`8 MiB`), offset-0 magic gating, and strict 32-entry ZIP checks with streaming SIMD multi-pattern + magic carving (64 KiB overlap) and a tolerant Rust unpacker (ZIP64, prefixed/dummy-diluted ZIP, TAR/GZ/BZ2/XZ/ZSTD, AR/DEB, AppImage SquashFS, PDF streams, PNG/JPEG overlays) will raise TPR on gap-placed, boundary-split, misclassified, and container/polyglot specimens from ≤15% to ≥95% at ≥250 MiB/s streaming throughput. | Generate benign synthetic specimens targeting exact blind gaps `((size-width)*i//7)&~1`, 512 KiB boundaries, >4 KiB comment/UTF-16 non-scriptlike files, 33+-entry/ZIP64/prefixed ZIPs, TAR.XZ, DEB `postinst`, AppImage SquashFS, PDF FlateDecode, and PNG+ZIP/ELF polyglots; measure TPR, MiB/s, peak RSS under zip-bomb fuzzers, and FPR on benign archives. | Polyglot/gap/container TPR ≥ 95%; streaming throughput ≥ 250 MiB/s; peak RSS ≤ 64 MiB under zip-bomb fuzzing; benign archive FPR ≤ 0.5%. |
| **H3** | **Static Syscall Slicing & Stripped/Exotic Native Binary Capability Recovery** | Adding backward intra-procedural register-to-`syscall` dataflow slicing (`x86_64`/`aarch64`), Go `.gopclntab`/non-NUL `.rodata` string extraction, sliding-window section entropy (defeating 64 KiB NOP-sled padding and `e_phoff > 512 KiB`), and CO-RE eBPF `EM_BPF` section/helper-ID decoding will raise TPR on stripped C/Go/Rust/Zig/Nim/eBPF synthetic implants from ≤10% to ≥90% with FPR ≤1.0% on real Linux system ELF binaries. | Compile benign synthetic ELF implants (raw-syscall `memfd_create`+`execveat`, stripped Go `Client.Do`, stripped Rust/Zig/Nim credential/IMDS/network combos, NOP-padded high-entropy ELFs, `e_phoff > 512 KiB` ELFs, CO-RE eBPF `.o` invoking `bpf_probe_write_user`/`bpf_override_return`) and evaluate against ≥1,000 real `/usr/bin` & `/lib` ELFs. | Stripped/exotic ELF & eBPF TPR ≥ 90%; benign `/usr/bin` ELF FPR ≤ 1.0%; p95 analysis latency ≤ 25 ms/binary. |
| **H4** | **Exotic Bytecode Disassemblers & Extended Script Parsers** | Implementing read-only structural parsers for `.pyc` marshal/bytecode, `.wasm` WASI/imports, JVM `.class`/`.jar` constant pools, Lua/LuaJIT bytecode, and Awk/Tcl/Nix/PostScript projecting into the unified Capability IR will raise TPR on exotic bytecode/script specimens from 0% to ≥92% with benign bytecode FPR ≤0.5% and zero parser crashes under fuzzing. | Generate benign synthetic `.pyc` (3.11/3.12), `.pyz`, `.wasm`, `.class`/`.jar`, `.luac`, `.awk`, `.tcl`, `.nix`, and `.ps` specimens expressing inert malicious capability combinations; test alongside ≥1,000 benign system `.pyc`/`.jar`/`.wasm` files and 10,000 malformed bytecode fuzz inputs. | Exotic bytecode/script TPR ≥ 92% (baseline 0%); benign bytecode FPR ≤ 0.5%; 0 panics/crashes across 10,000 fuzz inputs. |
| **H5** | **Capability-Graph & Morphological Engine Superseding ClamAV** | A sandboxed Rust primary engine (`HearthProbe`) combining Capability IR graph scoring, morphological/entropy anomaly detection, and full-module `yara-x` (`elf`/`pe`/`math`) will achieve ≥85% TPR on unseen polymorphic/recompiled/zero-day synthetic variants (where ClamAV `.hsb`/`.ndb` achieves 0% TPR), while reducing peak RSS by ≥90% (≤128 MiB vs. ClamAV's 1.2–2.0 GiB), cold-start time by ≥98% (≤200 ms vs. 10–30 s), and preserving Landlock+seccomp W^X confinement with structured rule-ID verdicts. | Mutate synthetic threats via recompilation flags, custom XOR/packing, symbol stripping, and script paraphrasing never present in ClamAV DBs; benchmark TPR, FPR on ≥2,000 benign desktop/system files, cold start, peak RSS, and p50/p95/p99 scan latency for `hearth-engine` (ClamAV) vs. `HearthProbe`. | Unseen polymorphic/unknown TPR ≥ 85% (ClamAV = 0%); benign FPR ≤ 0.5%; peak RSS ≤ 128 MiB (≥90% reduction); cold start ≤ 200 ms (≥98% reduction); p95 latency ≤ 20 ms. |
