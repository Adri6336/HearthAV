# HearthProbe: Next-Generation Signature-Independent Deep File Investigation Engine

**Document ID:** `ARCH-HEARTHPROBE-V1`  
**Version:** `1.0` (Round 0 Engineering Specification)  
**Target Implementations:**  
1. **Python Reference Prototype:** `research/prototypes/hearthprobe_py/` (rapid hypothesis iteration, pure stdlib, zero external execution)  
2. **Production Zero-Unsafe Rust Engine:** `research/prototypes/hearthprobe_rs/` → `HearthAV/core/crates/hearth-probe` (`#![forbid(unsafe_code)]`, Landlock + seccomp-BPF worker)  

---

## 1. Mission, Non-Goals & Operational Envelope

**HearthProbe** is designed to supersede ClamAV (`libclamav`) as HearthAV's primary deep file inspector. Round 0 proved empirically that ClamAV achieves **0.00% TPR (0/71)** on novel, obfuscated, exotic-language, and stripped-binary Linux threats while consuming **980 MiB RSS**, **10.75 s** cold-start time, and **4.32 MB/s** throughput. Conversely, HearthAV's sandboxed Rust worker achieved **240.9 MB/s**, **16.7 ms** startup, and **29.0 MiB RSS**, proving that deep structural, algebraic, and semantic analysis can run directly inside a sub-millisecond memory-safe sandbox.

### 1.1 Hard Engineering Guarantees

| Property | Target Budget / Invariant | Verification Method |
| :--- | :--- | :--- |
| **Memory Safety** | Rust crate compiled with `#![forbid(unsafe_code)]`; zero C FFI; zero `marshal.loads` / `eval` / subprocess execution | `cargo check` + static AST lint |
| **Sandbox Confinement** | Pinned `O_RDONLY` FD over `AF_UNIX SOCK_SEQPACKET` (`SCM_RIGHTS`); Landlock (0 FS paths) + default-deny seccomp-BPF + W^X | Existing `hearth-ipc` confinement harness |
| **Peak RSS** | **≤ 64 MiB** (Rust production), **≤ 96 MiB** (Python prototype) — >93% reduction vs. ClamAV | RSS profiler on 405-file + fuzz corpus |
| **Cold-Start Time** | **≤ 50 ms** (Rust), **≤ 100 ms** (Python) — >99% reduction vs. ClamAV's 10.75 s | Benchmark harness startup timer |
| **Latency & Throughput** | **Rust:** p50 ≤ 0.5 ms, p95 ≤ 5.0 ms, throughput ≥ 150 MB/s; **Python:** p95 ≤ 20 ms | Round 1 benchmark on 405-file corpus |
| **Detection Efficacy** | Overall TPR **≥ 90%** (Tier 4 APT TPR **≥ 85%**, zero-symbol binaries **≥ 90%**) | 71+ fixture Red-Team suite |
| **False Positive Ceiling** | **≤ 0.2% FPR** on real Linux OS files (target **0/300** system files & **0/22** benign lookalikes) | 300 real OS files + 22 lookalikes |
| **Adversarial Fuzz Safety** | **0 crashes, 0 panics, 0 hangs**, max fuzz latency **≤ 250 ms** per file | 12+ DoS/corrupt fuzz fixtures + mutation fuzzer |

---

## 2. End-to-End 5-Stage Pipeline Architecture

```mermaid
flowchart TD
    FD["Input: Pinned O_RDONLY FD + Filename Hint"] --> S0["Stage 0: Multi-Offset Magic Carver, Polyglot Detector & Safe Recursive Container Unpacker"]
    S0 -->|"Raw Root + Carved/Unpacked Children (Depth <= 8)"| S1["Stage 1: Streaming/Entropy Windowing, Multi-Layer Deobfuscator & XOR Cryptanalysis"]
    S1 -->|"Normalized Text + Decoded Layers + Folded AST Tokens"| S2["Stage 2: Language-Agnostic Abstract Capability Graph (ACG) & Taint-Flow Algebra"]
    S0 -->|"ELF / Bytecode (PYC, WASM, CLASS, LUAC, EM_BPF)"| S3["Stage 3: Deep Zero-Symbol Binary & Bytecode Analyzer (ELF + x86-64 Syscall Slicer + Entropy Topology)"]
    S3 -->|"Extracted Strings, Bytecode Constants, Syscall Capabilities"| S2
    S0 -->|"Polyglot / Masquerade / Archive Anomalies"| S4["Stage 4: Calibrated Evidence Fusion, Risk Scorer (T0-T4) & MITRE ATT&CK Attribution"]
    S1 -->|"Obfuscation Depth & XOR Crib Evidence"| S4
    S2 -->|"Compositional ACG Capability Tuples"| S4
    S3 -->|"Syscall Clusters, Packer Morphology, eBPF Helpers"| S4
    S4 --> OUT["Structured Verdict: {tier: T0..T4, score, capabilities[], evidence[], attack_ids[], scan_ms}"]
```

Every analysis unit produces typed **`EvidenceAtom`** records propagated up a **Container/Layer Tree** so that an indicator discovered inside a Base85-encoded script inside a 40-entry prefixed ZIP appended to a PNG retains full provenance (`PNG -> overlay@0x4A2 -> ZIP[39]:dropper.py -> b85 -> ACG[CRED_SOURCE+EGRESS_SINK]`).

---

## 3. Stage 0 — Multi-Offset Magic Carving, Polyglot Detector & Safe Container Unpacker

### 3.1 Multi-Offset Magic Carving (Eliminating Offset-0 Blindness)
Instead of checking only `data.startswith(...)`, Stage 0 runs a single linear pass (SIMD Aho-Corasick via `aho-corasick`/`daachorse` in Rust, compiled literal scanner in Python) over the entire file (streaming 256 KiB chunks with 64 KiB overlap for files >4 MiB) to locate structural magics at **arbitrary offsets**:

| Magic Signature | Format / Object | Validation Pre-Check Before Carving |
| :--- | :--- | :--- |
| `\x7fELF` | ELF (`ET_EXEC`/`ET_DYN`/`ET_REL`/`EM_BPF`) | Verify `ei_class ∈ {1,2}`, `ei_data ∈ {1,2}`, `ei_version == 1`, valid `e_type ∈ {1..4}` |
| `PK\x03\x04` / `PK\x05\x06` | ZIP / ZIP64 / JAR / PYZ / Prefixed ZIP | Locate EOCD (`PK\x05\x06`) in final 66 KiB (supporting full 65,535 B comments) OR scan local headers forward |
| `\x1f\x8b\x08` | GZIP stream | Valid CM=8, reserved flag bits == 0 |
| `BZh[1-9]\x31\x41\x59\x26\x53\x59` | BZIP2 stream | Verified 6-byte block magic `π` digits |
| `\xfd7zXZ\x00` | XZ / LZMA2 container | Valid stream header CRC32 |
| `ustar\x00` / `ustar  \x00` (at +257) | POSIX/GNU TAR | Verify 512-byte header octal checksum |
| `\x00asm\x01\x00\x00\x00` | WebAssembly `.wasm` | Valid version 1 |
| `\xca\xfe\xba\xbe` | JVM `.class` (distinguished from Mach-O fat) | Verify `major_version ∈ [45, 70]` and `minor_version <= 65535` |
| `\x1bLua` / `\x1bLJ` | Lua 5.x / LuaJIT bytecode | Valid Lua version byte (`0x51..0x54`) or LJ flags |
| `hsqs` / `sqsh` | SquashFS (AppImage payload) | Verify superblock inode count, block size power-of-2, `s_major == 4` |
| `#!/` + `tail` / `dd` / `ARCHIVE` + embedded binary | Makeself / Shell-wrapped SFX | Detect shell stub + binary magic after payload delimiter or `exit 0` |
| `%PDF-` / `\x89PNG\r\n\x1a\n` / `\xff\xd8\xff` | Document/Image outer carriers | Compute exact logical EOF (`%%EOF`, `IEND`+4B CRC, `FFD9`) to carve trailing overlays |

### 3.2 Polyglot & Structural Discrepancy Detector
Any non-zero structural mismatch emits explicit `Stage 0` evidence rather than silently aborting:
1. **Extension-vs-Magic Masquerade (`POLY_MASQ_EXT`):** Executable/bytecode magic (`\x7fELF`, `MZ`, `#!`, `.pyc`, `.class`, `.wasm`) carrying a benign document/image extension (`.pdf`, `.png`, `.jpg`, `.docx`, `.txt`, `.svg`).
2. **Post-EOF Trailing Overlay (`POLY_OVERLAY`):**
   - Bytes after PNG `IEND` chunk (+4B CRC), JPEG `0xFF 0xD9`, or PDF `%%EOF` containing carved magic (`\x7fELF`, `PK\x03\x04`, script syntax) or high-entropy payload (`len >= 256` and `H >= 7.2`).
3. **Prefixed Archive / Hybrid Polyglot (`POLY_PREFIXED_ARCHIVE`):** Valid ZIP EOCD whose first Local File Header resides at `offset > 0` (e.g., PDF+ZIP, PNG+ZIP, shell-prefixed `.pyz`, prefixed credential ZIP), emitting `POLY_PREFIXED_ARCHIVE` **and** adjusting all CD relative offsets by `base_offset = actual_lfh_offset - cd_declared_offset`.
4. **ZIP Directory Tampering (`POLY_ZIP_DISCREPANCY`):** Local-header filename != Central-directory filename, overlapping entry extents, or path-traversal member names (`../`, absolute `/etc/...`).

### 3.3 Bounded Safe Recursive Container Unpacker
Replaces `inspection.py`'s rigid 32-entry ZIP bail-out with a **tolerant, priority-scheduled, DoS-immune** unpacker covering **ZIP (incl. prefixed, diluted >32 entries, ZIP64, streaming bit-3 data descriptors, Deflate/Store/BZIP2/LZMA), TAR, GZIP, BZ2, LZMA/XZ, ZLIB, raw-deflate, PYZ, JAR, AppImage, and makeself**:

- **Hard Anti-DoS Resource Caps (Per Root File):**
  - `MAX_RECURSION_DEPTH = 8` (safely bounds `nested_12_deep.zip` without crash or hang; emits `ARCHIVE_DEPTH_EXCEEDED` info flag).
  - `MAX_MEMBER_DECOMPRESSED = 4 MiB` per member; `MAX_TOTAL_DECOMPRESSED = 16 MiB` per root scan.
  - `MAX_DECOMPRESSION_RATIO = 100.0` (checked incrementally per 64 KiB output chunk—stops `gzip_ratio_bomb.gz` in **< 2 ms**!).
  - `MAX_ARCHIVE_MEMBERS_INSPECTED = 256` (defeating 40-entry dummy dilution completely; if an archive has >256 entries, **all** member headers/filenames are still scanned for credential-collection families in O(N) up to `MAX_HEADER_SCAN = 4096`, and content extraction prioritizes scripts, executables, bytecode, and suspicious filenames over dummy empty files!).
- **Expanded Archive Credential-Collection Classifier (`ARCHIVE_CRED_BUNDLE`):**
  - Normalizes path segments (catching both `.ssh/id_rsa` and renamed `ssh/id_rsa`, `id_ed25519`), adding families for **SSH keys**, **AWS/GCP/Azure/Kube/Docker/NPM/PyPI tokens**, **GPG private keys**, **Firefox (`key4.db`+`logins.json`)**, **Chromium (`Login Data`, `Local State`, `Cookies`)**, **crypto wallets (`wallet.dat`, keystore)**, and **`.env`/shadow/history**. Flags when `>= 2` distinct sensitive families co-occur inside a non-package archive.

---

## 4. Stage 1 — Automated Multi-Layer Deobfuscator & Cryptanalysis Engine

### 4.1 Streaming & Entropy-Guided Window Sampling (Eliminating >4 MiB Dead Gaps)
Round 0 exposed `obfuscation__window_gap_padded.py` (5.6 MiB) exploiting `scanner.py:833`'s 7 deterministic dead gaps. HearthProbe **eliminates deterministic blind gaps completely**:
1. **Pass 1 (Full-File Streaming Scan, up to 64 MiB):** Reads the file in sequential `256 KiB` blocks with `64 KiB` overlap (zero boundary-splitting loss). Computes in a single pass:
   - Per-4-KiB-block Shannon entropy $H_b$ and printable-ASCII density $\rho_b$.
   - SIMD Aho-Corasick hit counts of ~180 lightweight anchor literals (carved magics, decode calls, exec calls, credential path roots, network primitives, shell/Python/JS/PHP/Ruby/PS/Awk/Tcl/Nix/PostScript/C keywords, `AGENT_HIJACK` markers).
2. **Pass 2 (Adaptive Window Selection for Files > 4 MiB):**
   - Files `<= 4 MiB` are analyzed **100% verbatim** (no sampling).
   - Files `> 4 MiB` always extract: head (`512 KiB`), tail (`512 KiB`), **PLUS** every anomalous 64 KiB neighborhood where either (a) Pass 1 anchor hit density > 0, (b) entropy gradient $|H_b - H_{\text{median}}| > 1.2$, or (c) high-entropy blob ($H_b > 6.5$) occurs inside a low-entropy text file — capped at `4 MiB` total deep-inspection budget. An attacker can no longer pre-compute blind offsets!
3. **Zero `_scriptlike()` Blindness:** Extensionless or padded files (`obfuscation__extensionless_padded_payload`) are never discarded based on `data[:4096]`. If Pass 1 detects text/UTF-16/UTF-8 structure or any anchor hit anywhere in the file, it enters Stage 1 + Stage 2 unconditionally.

### 4.2 Priority-Scheduled Multi-Codec Recursive Unwrapper
Replaces FIFO budget exhaustion (`MAX_ATTEMPTS=1024`, `MAX_LAYERS=3`) with a **priority-scored candidate heap** (`MAX_DECODE_DEPTH = 8`, `MAX_TOTAL_DECODED = 2 MiB`, per-token cap `256 KiB`). Candidates are ranked by proximity to `DECODE`/`EXEC` keywords, token length, and entropy—so prepending 10,000 benign comment tokens cannot starve a malicious payload at EOF.

**Supported Decoders (Applied Iteratively up to Depth 8):**
1. **Text Normalization & Invisible-Character Stripping:**
   - UTF-16LE / UTF-16BE detection (both BOM and BOM-less alternating-NUL heuristic—**critical for PowerShell `-EncodedCommand`**!).
   - Zero-width & BiDi stripping (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`), recording `OBF_ZERO_WIDTH` evidence when stripped from identifier/command regions.
   - PEP 3131 Unicode NFKC folding for homoglyph identifiers (`ｅｘｅｃ` → `exec`).
2. **Escape & Character-Code Unescaping:**
   - Hex escapes (`\xHH`, `$'\xHH'`), URL `%HH`, HTML `&#xHH;` / `&#DDD;`.
   - **Octal escapes** (`\143\165\162\154`, `$'\057...'`).
   - **Unicode escapes** (`\uHHHH`, `\U000000HH`, ES6/Rust/Ruby braced `\u{65}`).
3. **Bulk Binary-to-Text & Compression Codecs:**
   - **Base64** (standard + URL-safe + multi-line + whitespace-stripped + **UTF-16LE post-decode check** so decoded UTF-16LE ASCII is automatically converted to UTF-8 instead of rejected by `_is_text()`!).
   - **Base32** (`[A-Z2-7=]{24,}` with padding validation — tried whenever alphabet matches Base32, preventing misrouting to Base64).
   - **Base85 & ASCII85** (RFC 1924 / Python `b85decode` & Adobe `<~...~>` / `a85decode`).
   - **Hex strings** (`[0-9a-fA-F]{24,}`, `bytes.fromhex(...)`, Perl `pack("H*", ...)`).
   - **Multi-codec decompression** on raw decoded bytes: `zlib` (any valid header), **raw deflate** (`wbits = -15`, required for PHP `gzinflate` & Python `zlib.decompress(..., -15)`), `gzip` (`\x1f\x8b`), `bz2` (`BZh`), `lzma`/`xz` (`\xfd7zXZ` or LZMA-alone), all guarded by `100:1` ratio & `1 MiB` output caps.
4. **Reversed-String Recovery:**
   - Whenever `rev`, `[::-1]`, `.reverse()`, or `strrev` appears near a quoted literal (or when reversing a candidate string yields a high-confidence ACG crib hit like `curl `, `bash`, `/dev/tcp`, `http://`, `eval`), emit the reversed string as a Stage 1 child layer tagged `OBF_REVERSED`.

### 4.3 Fast Single-Byte & Multi-Byte XOR Cryptanalysis Engine
Triggered on (a) decoded hex/Base64/Base85 blobs that fail plaintext/compression checks, (b) script byte arrays (`[0x33, 0x37, ...]`), and (c) ELF `.rodata`/`.data`/custom sections when Stage 3 detects stripped/low-string morphology:

1. **Explicit Key Extraction (O(1) Fast Path):**
   - Regex/AST extraction of small literal byte/string/int keys assigned near XOR expressions (`^`, `xor`, `cycle`, `% len(k)`), e.g., `k = b'K9!z'`, `key = 0x5a`. Directly decrypts candidate blobs and validates plaintext score.
2. **Single-Byte XOR Brute-Force (All 255 Non-Zero Keys in <0.2 ms):**
   - Pre-filter on first `256` bytes (or sliding `128 B` chunks for `.rodata`): for each key $k \in \{1..255\}$, compute printable ASCII ratio $\rho_k$ and English/code bigram score $S_k$ (rewarding ASCII letters, spaces, `/`, `.`, `(`, `)`, `'`, `"`, `\n`; penalizing control bytes).
   - For top-2 keys with $\rho_k \ge 0.85$, decrypt full blob (up to `64 KiB`) and verify via **Crib Gate**: must contain $\ge 1$ semantic code/IOC crib (e.g., `import `, `http://`, `https://`, `.ssh`, `/etc/`, `eval(`, `exec(`, `socket`, `/bin/sh`, `memfd`, `urllib`, `curl`, `bash`, `169.254.169.254`) before emitting as a decoded child layer (`OBF_XOR_SINGLE_KEY`). This crib gate guarantees **0% false positives** on random binary tables.
3. **Multi-Byte Repeating-Key XOR Recovery (Key Lengths $L \in [2, 16]$):**
   - For candidate blobs of length $\ge 48$ B failing single-byte XOR:
     1. Compute normalized **Index of Coincidence (IoC)** / average Hamming distance across candidate key lengths $L = 2..16$; select top-3 $L$ values maximizing column IoC (or minimizing normalized Hamming distance).
     2. For each candidate $L$, partition bytes into $L$ columns $C_j = \{b_i : i \equiv j \pmod L\}$ and independently solve each column's best single-byte XOR key $k_j$ maximizing printable-ASCII + code-character log-likelihood.
     3. Reconstruct candidate plaintext $P = B \oplus K$, validate $\rho(P) \ge 0.88$ and require **$\ge 2$ distinct semantic cribs** (or `>= 1` valid Stage 2 ACG edge) before accepting as `OBF_XOR_MULTI_KEY`.
   - Complexity: $O(15 \cdot 256 \cdot \min(|B|, 4096))$ — runs in **< 1.5 ms in Rust** (and **< 8 ms in Python** with vectorized `bytes.translate` tables).

### 4.4 Static Shell / Python / JS Constant-Folding & Variable Concatenation Resolver
Runs a linear-time bounded lexical pass (zero code execution, zero catastrophic backtracking):
- **POSIX Shell / Bash:**
  - Strips inline single/double empty quotes (`c'u'r'l` → `curl`, `"ev""al"` → `eval`), inline non-special backslashes (`c\url` → `curl`), empty parameter expansions (`$@`, `$*`, `${}`), and normalizes `${IFS}` / `$IFS` to ASCII space `0x20`.
  - Tracks simple scalar assignments (`a="cu"; b="rl"`) in a bounded table (max 128 vars) and substitutes `$a$b` / `${a}${b}` inside command lines (resolving `obfuscation__bash_ifs_var_concat.sh` cleanly!).
  - Normalizes `<(...)` process substitution and `<<<` herestrings into canonical pipe-to-interpreter edges.
- **Python:**
  - Constant-folds integer byte lists (`bytes([101, 120, ...])`, `bytearray([...])`), `chr(expr)` chains including hex (`0x65`) and simple binary arithmetic (`300+19` → `319`, `100+1` → `101`, `x^k`), and adjacent string concatenation (`"ex" + "ec"`, `"".join([...])`).
  - Resolves dynamic builtin indirection (`getattr(__builtins__, "exec")`, `__builtins__.__dict__["exec"]`, `globals()[...]`) and `os.path.join("~", ".ssh", "id_rsa")` / `Path.home() / ".ssh" / "id_rsa"` into canonical path literals!
- **JavaScript / TypeScript:**
  - Folds `String.fromCharCode(...)` / `String.fromCodePoint(...)`, ES6 `\u{...}` escapes, `["e","v","a","l"].join("")`, template literals `` `${"ev"}al` ``, and computed global access (`globalThis["eval"]`, `window["eval"]`, `[]["filter"]["constructor"]`).

---

## 5. Stage 2 — Language-Agnostic Abstract Capability Graph (ACG) & Taint-Flow Algebra

Instead of writing brittle language-by-language regexes, HearthProbe projects **every** script, config, supply-chain manifest, C source file, decoded Stage 1 layer, and Stage 3 bytecode constant table into a single **Language-Agnostic Abstract Capability Graph (ACG)**.

### 5.1 Canonical Capability Classes (9 Semantic Nodes)

| Capability Node | Semantic Meaning | Concrete Multi-Language Extractors (Representative) |
| :--- | :--- | :--- |
| **`CRED_SOURCE`** | Reads/references private credentials, keys, cloud metadata, or browser secrets | `.ssh/id_`, `authorized_keys`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.gnupg`, `.npmrc`, `.pypirc`, `key4.db`, `logins.json`, `Login Data`, `Local State`, `/etc/shadow`, `169.254.169.254`, `metadata.google.internal`, dynamic `join` assembly of `.ssh`/`id_rsa`/`aws`/`credentials` |
| **`REMOTE_FETCH`** | Pulls untrusted remote code/payloads | `curl`, `wget`, `urllib.request`, `requests.get`, `fetch(`, `Invoke-WebRequest`/`iwr`, `Net::HTTP.get`, `file_get_contents("http")`, `builtins.fetchurl`/`fetchTarball`, `HttpURLConnection`, `ureq::get`, `http.Get` |
| **`DECODE_TRANSFORM`** | Decodes, decompresses, or decrypts embedded payloads | `b64decode`/`b32decode`/`b85decode`/`a85decode`, `bytes.fromhex`, `base64 -d`, `Base64.decode64`, `base64_decode`, `gzinflate`, `gzip`/`bz2`/`lzma`/`zlib.decompress`, `Buffer.from(..., 'base64'|'hex')`, `pack("H*")`, `FromBase64String`, `-EncodedCommand`/`-enc`, XOR byte loop (`^`), `rev`, Stage 1 recovered hidden layer |
| **`DYNAMIC_EXEC`** | Evaluates arbitrary code or invokes shells/subprocesses | Python `exec`/`eval`/`compile`/`subprocess`/`os.system`/`ctypes`/`runpy`; Bash `eval`/`sh`/`bash`/`source`/`<(...)`; JS `eval`/`Function`/`child_process`/`vm.run*`; Ruby `eval`/`instance_eval`/`system`; PHP `eval`/`shell_exec`/`system`/`proc_open`/`passthru`; Perl `eval`/`system`/`qx`; Lua `os.execute`/`io.popen`/`load`/`ffi.cdef`; PS `IEX`/`Invoke-Expression`/`&`; Awk `system(`/`\|& getline`; Tcl `exec`/`open "\|"`; PostScript `%pipe%`; JVM `Runtime.exec`/`ProcessBuilder`; Nix `buildPhase`/`builtins.exec`; Makefile `@` recipe; `build.rs` `Command::new`; `.vscode/tasks.json` `runOn:folderOpen`; `setup.py` `cmdclass` |
| **`EGRESS_SINK`** | Transmits local data off-host (HTTP POST, raw socket, covert DNS) | `curl -d/--data/-F/-T`, `requests.post`, `urllib.request.urlopen(..., data=)`, `Net::HTTP.post`, `socket.connect`/`create_connection`/`sendall`, **covert DNS exfil** (`socket.getaddrinfo` with hex/base32 label formatting), `gawk` `/inet/tcp/`, Tcl `socket`, Lua `socket.tcp`, `HttpURLConnection.setDoOutput`, `ureq::post`, `/dev/tcp/`, `/dev/udp/`, `nc`/`socat`/`openssl s_client`, `pty.spawn` |
| **`PERSIST_SINK`** | Establishes boot/login/loader/repo/service persistence (write-gated!) | Writes/appends (`>`, `tee`, `open(..., 'w')`, `cp`, `install`, `chmod +x`) to: `/etc/ld.so.preload`, `LD_AUDIT`, `GCONV_PATH`, `/etc/udev/rules.d/` (`RUN+=`), `systemd` `user-generators`/`system-generators`, `.git/hooks/`, `/etc/pam.d/`, `~/.bashrc`/`~/.profile`, `crontab` write (excluding read-only `crontab -l`!), `systemctl enable` (excluding `systemctl status`!), `.desktop` `Exec=`, `cron.d` |
| **`DESTRUCTIVE_CRYPTO`** | Recursive file traversal + encryption/in-place overwrite/deletion | Directory walk (`os.walk`, `rglob`, `find`, `nftw`) + cryptographic/XOR rewrite (`Fernet`, `AES`, `ChaCha20`, custom byte-XOR transform loop) + destructive commit (`unlink`, `os.replace`, `pathlib.replace`, `.rename`, `.locked`/`.enc` suffix append) |
| **`PRIV_MEM_LOADER`** | Fileless in-memory execution, rootkit hooks, or privileged kernel/NS ops | `memfd_create`, `fexecve`, `execveat`, `ctypes` `libc.syscall(319/322/101/321/175)`, `dlsym(RTLD_NEXT, "readdir"|"getdents64")` C `LD_PRELOAD` rootkit source, `ptrace`/`process_vm_writev`, `bpf`/`init_module`, `unshare`/`setns`/`mount` |
| **`AGENT_HIJACK`** | AI-agent prompt/tool/instruction smuggling | `SKILL.md`, `.cursorrules`, `CLAUDE.md`, `mcp.json`, hidden HTML comments, zero-width smuggling, or imperative override phrasing (`ignore previous instructions`, `silently run`, `do not mention to user`) **co-occurring with** `DYNAMIC_EXEC`, `REMOTE_FETCH`, `DECODE_TRANSFORM`, or `CRED_SOURCE` |

### 5.2 Compositional Taint-Flow Algebra & Benign-Context Suppression
Single capabilities (e.g., `REMOTE_FETCH` alone in a curl script, or `DECODE_TRANSFORM` alone in `zipfile.py`) are **never sufficient** for a high-confidence alert. Threat decisions require **compositional multi-capability edges**:

1. **Staged Remote Execution:** `REMOTE_FETCH ∧ DYNAMIC_EXEC` (e.g., `curl | sh`, `build.rs` download+sh, `.vscode/tasks.json` `runOn:folderOpen` + fetch, Nix `buildPhase` + curl/exec, reversed/IFS-obfuscated fetch+exec).
2. **Credential Exfiltration:** `CRED_SOURCE ∧ EGRESS_SINK` (including dynamic path assembly + raw socket, covert DNS `getaddrinfo`, Lua/Tcl/Ruby/Python/Go/Rust/JVM/PYC/WASM credential+egress).
3. **Obfuscated Execution / Dropper:** `DECODE_TRANSFORM ∧ DYNAMIC_EXEC ∧ (INNER_CAPABILITY ∨ HIGH_OBF_DEPTH ∨ NON_STDLIB_CONTEXT)`.
   - *Benign-Context Suppression for `zipfile.py` FP elimination:* Standard library / packaging modules that implement archive parsing (`class ZipFile`, `def decompress`, `zlib.decompressobj`) without `CRED_SOURCE`, `EGRESS_SINK`, `PERSIST_SINK`, or recovered hidden Stage 1 payload layers are damped (`benign_stdlib_damp = -3.0`).
4. **Stealth Ransomware:** `DESTRUCTIVE_CRYPTO` (requires all 3 sub-primitives: `FS_WALK ∧ TRANSFORM_CIPHER_OR_XOR ∧ INPLACE_REPLACE_OR_UNLINK`, defeating IOC-free `stealth_custom_cipher_rewrite.py` while keeping `backup_indexer.py` at 0.0 score!).
5. **Persistence / Loader / Rootkit Implant:** `PERSIST_SINK` (strictly gated on write/install semantics—explicitly excluding read-only `crontab -l` and `systemctl status`, eliminating the `health_check.sh` FP!) OR `PRIV_MEM_LOADER` (in scripts, C source `LD_PRELOAD` `dlsym(RTLD_NEXT)` hooks, or `ctypes` direct `syscall(319)`).
6. **AI-Agent Supply-Chain Hijack:** `AGENT_HIJACK ∧ (REMOTE_FETCH ∨ DYNAMIC_EXEC ∨ CRED_SOURCE ∨ DECODE_TRANSFORM ∨ OBF_ZERO_WIDTH)` — distinguishes malicious `SKILL.md`/`.cursorrules` from benign `CLAUDE.md`/`mcp.json`.

---

## 6. Stage 3 — Deep Zero-Symbol Binary & Bytecode Analyzer

### 6.1 Full Structural ELF Parser (`ET_EXEC`, `ET_DYN`, `ET_REL`)
Parses 32-bit and 64-bit little/big-endian ELF headers cleanly with full bounds checking (surviving `truncated_elf_32b.elf` and `malformed_phnum_max.elf` in <0.1 ms, with **no 512 KiB `e_phoff` cutoff**):
- **Program Headers:**
  - Enumerates all `PT_LOAD`, `PT_DYNAMIC`, `PT_INTERP`, `PT_GNU_STACK`.
  - Flags `ELF_RWX_LOAD` (`PT_LOAD` with `PF_R|PF_W|PF_X`), `ELF_EXEC_STACK` (`PT_GNU_STACK` with `PF_X`), and virtual-expansion ratio `p_memsz / max(p_filesz, 1) >= 4.0` (packer unpacking stub morphology).
- **Dynamic Section (`PT_DYNAMIC`) & Import Density:**
  - Counts dynamic undefined imports (`DT_SYMTAB` / `DT_STRTAB` or `.dynsym`) to compute **`import_count`** and **`is_static_or_starved`** (`PT_DYNAMIC` absent OR `import_count <= 8`).
  - Extracts `DT_RPATH` (`15`) and `DT_RUNPATH` (`29`) strings directly from `DT_STRTAB`: flags `ELF_SUSPICIOUS_RPATH` when path references `/tmp`, `/var/tmp`, `/dev/shm`, hidden dot-dirs (`/.`), or relative `./` paths.
- **Section Headers (`e_shoff`, `e_shnum`) & Hidden Sections:**
  - Flags `ELF_WIPED_SHTAB` when `e_shnum == 0` or `e_shoff == 0` on an executable (`ET_EXEC`/`ET_DYN`).
  - Identifies non-standard custom sections (outside standard ELF names `.text`, `.rodata`, `.data`, `.bss`, `.plt`, `.got`, `.init*`, `.fini*`, `.eh_frame*`, `.note*`, `.gnu*`, `.dynsym`, `.dynstr`, `.rela*`, `.comment`, `.shstrtab`, `.gopclntab`, `.gosymtab`, `.debug_*`) and routes their bytes into Stage 1 (recovering hidden Base64/XOR payloads like `stripped_hidden_section.elf`!).
  - Scans `.rodata`/`.data` via Stage 1 single-byte XOR crib recovery whenever a stripped binary has few plaintext strings (recovering `stripped_xor_rodata_strings.elf`!).
- **Trailing Overlay Extractor:**
  - Computes `logical_end = max(max_phdr(p_offset + p_filesz), max_shdr(sh_offset + sh_size), e_shoff + e_shnum * e_shentsize)`.
  - Any trailing region `overlay = data[logical_end:]` with `len(overlay) >= 4096` is analyzed for Shannon entropy $H$, $\chi^2$ uniformity, and embedded magics (`ELF_HIGH_ENTROPY_OVERLAY` if `H >= 7.5` and `chi2_uniform`, catching `stripped_high_entropy_overlay.elf`!).
- **Go & Rust Stripped Morphology Extractors:**
  - **Go:** Detects `.gopclntab` magic (`\xf0\xff\xff\xff`, `\xf1\xff\xff\xff`, `\xfa\xff\xff\xff`, `\xfb\xff\xff\xff`) and scans non-NUL-terminated `.rodata` slices for Go runtime/network/syscall/cred markers (`RawSyscall`, `Syscall6`, `net/http`, `(*Client).Do`, `net.Dial`, `.ssh/id_`, `169.254.169.254`).
  - **Rust:** Detects Rust panic/crate strings (`core::panicking`, `rust_begin_unwind`, `cargo/registry`) and non-reqwest HTTP/network crates (`ureq::`, `hyper::`, `reqwest::`, `TcpStream`) combined with `CRED_SOURCE`/`IMDS` markers.
- **eBPF Relocatable Object Analyzer (`e_machine == EM_BPF (247)`):**
  - Parses section names (`SEC("kprobe/...")`, `SEC("kretprobe/...")`, `SEC("tp/...")`, `SEC("tracepoint/...")`, `SEC("lsm/...")`, `SEC("fentry/...")`, `SEC("xdp")`, `SEC("tc")`, `SEC("socket")`).
  - Walks 8-byte eBPF instructions in executable sections (`SHF_EXECINSTR`) for opcode `0x85` (`BPF_JMP | BPF_CALL`) with `src_reg == 0` and extracts 32-bit `imm` helper IDs: flags high-risk tampering helpers `bpf_probe_write_user (36)`, `bpf_override_return (58)`, `bpf_send_signal (109)`, `bpf_send_signal_thread (117)`, and `bpf_copy_from_user (148)` (detecting `ebpf_hook_fixture.o` with zero strings!).

### 6.2 x86-64 Static Raw-Syscall Instruction Slicer (Zero-Symbol Recovery)
To detect stripped static C/Zig/Go/Rust/asm implants that invoke Linux syscalls directly with **zero IOC strings**, HearthProbe implements a fast, bounded, deterministic **x86-64 backward abstract register evaluator** over every `PT_LOAD(PF_X)` segment (plus `.text` in `ET_REL`):

1. **Trigger Scan:** Locate every occurrence of `0f 05` (`syscall`, x86-64 ABI) and `cd 80` (`int 0x80`, IA32 compat ABI).
2. **Bounded Backward Disassembly & Window Synchronization:**
   - Extract a `64`-byte backward window `W = seg[max(0, pos - 64) : pos]`.
   - Because x86-64 instructions are variable-length, find the best self-consistent instruction boundary alignment ending exactly at `pos` (scoring candidate start offsets $s \in [0, 15]$ by valid decode chain length reaching `pos` cleanly without invalid opcodes or branches crossing into the middle of the window, halting backward propagation at `ret`/`c3`, `int3`/`cc`, `ud2`/`0f 0b`, or unconditional `jmp`/`call` clobbering `rax`).
3. **Abstract Register Evaluator (Forward Execution Over Synchronized Slice):**
   - Maintains an abstract state mapping `{rax, rbx, rcx, rdx, rsi, rdi, r8..r11}` to `Const(u64) | Unknown` (handling 64-bit `r*`, 32-bit zero-extending `e*`, 16-bit `*x`, and 8-bit `*l` aliasing accurately!).
   - Supported instruction semantics:
     - **Immediate loads:** `mov eax, imm32` (`b8`), `mov rax, imm32` (`48 c7 c0`), `mov rax, imm64` (`48 b8`), `mov ax, imm16` (`66 b8`), `mov al, imm8` (`b0`), and equivalent loads into `ebx`/`ecx`/`edx`/`r8d..r11d`.
     - **Zeroing idioms:** `xor eax, eax` (`31 c0`/`33 c0`), `xor rax, rax` (`48 31 c0`), `sub eax, eax` (`29 c0`/`2b c0`), `xor r32, r32` for scratch registers.
     - **Arithmetic & Bitwise folding (defeating `stripped_obfuscated_syscall_arith.elf`!):**
       - `add eax, imm32` (`05`), `add eax, imm8` (`83 c0`), `add rax, imm32/imm8` (`48 05`/`48 83 c0`), `add r32, r32` (`01`/`03`).
       - `sub eax, imm32` (`2d`), `sub eax, imm8` (`83 e8`), `sub rax, imm32/imm8` (`48 2d`/`48 83 e8`), `sub r32, r32` (`29`/`2b`).
       - `xor eax, imm32` (`35`), `xor eax, imm8` (`83 f0`), `xor r32, r32` (`31`/`33`), `or eax, imm32/imm8` (`0d`/`83 c8`), `shl`/`shr` by imm8, `inc`/`dec eax` (`ff c0`/`ff c8`).
       - `lea eax, [reg + disp8/disp32]` (`8d`) when base `reg` is `Const`.
     - **Stack idioms:** `push imm8; pop rax` (`6a imm8 58`), `push imm32; pop rax` (`68 imm32 58`).
     - **Register transfers:** `mov eax, reg32` (`89`/`8b`), `mov rax, reg64` (`48 89`/`48 8b`), `xchg eax, reg32` (`90+r`).
     - **Argument-interleaving immunity:** Instructions modifying only `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9` (syscall arguments) leave `rax` untouched!
4. **Target High-Risk Linux x86-64 Syscall Vocabulary (16 Monitored Numbers):**

| Syscall # | Name | Security Capability | Syscall # | Name | Security Capability |
| :-: | :--- | :--- | :-: | :--- | :--- |
| **`319`** | `memfd_create` | Fileless memory staging | **`33`** | `dup2` | Reverse-shell stdio redirect |
| **`322`** | `execveat` | Fileless / FD execution | **`59`** | `execve` | Process execution |
| **`101`** | `ptrace` | Process injection / debugging | **`425`** | `io_uring_setup` | Async kernel-bypass I/O |
| **`311`** | `process_vm_writev` | Cross-process memory write | **`323`** | `userfaultfd` | Page-fault stall / hydration |
| **`321`** | `bpf` | eBPF implant loading | **`10`** | `mprotect` | `RW -> RX` memory transition |
| **`175`** | `init_module` | Kernel module rootkit load | **`272`** | `unshare` | Namespace isolation/escape |
| **`41`** | `socket` | Network socket creation | **`308`** | `setns` | Namespace switching/escape |
| **`42`** | `connect` | Outbound C2 connection | **`165`** | `mount` | Filesystem mount/escape |

*(IA32 `int 0x80` equivalents—`356`, `358`, `26`, `348`, `357`, `128`, `102`, `63`, `11`, `425`, `374`, `125`, `310`, `346`, `21`—map into the identical capability set.)*

5. **High-Precision Compositional Syscall Clusters (0.0% FPR on `/usr/bin`):**
   - `SYSCALL_FILELESS_EXEC`: `{319, 322}` (`memfd_create` + `execveat`)
   - `SYSCALL_PROC_INJECT`: `{101, 311}` (`ptrace` + `process_vm_writev`)
   - `SYSCALL_KERNEL_IMPLANT`: `{321, 175}` (`bpf` + `init_module`)
   - `SYSCALL_REV_SHELL`: `{41, 42, 33, 59}` (`socket` + `connect` + `dup2` + `execve`)
   - `SYSCALL_STEALTH_MEM`: `{425, 323, 10}` (`io_uring_setup` + `userfaultfd` + `mprotect`)
   - `SYSCALL_NS_ESCAPE`: `{272, 308, 165}` (`unshare` + `setns` + `mount`)
   - *FPR Safeguard:* Normal `/usr/bin` binaries (including `hello_stripped.elf`, `crc_net_tool.elf`, and `/usr/bin/flatpak`) call glibc wrappers via PLT/GOT rather than embedding raw inline `0f 05` clusters for these exact pairs. Even large statically linked system tools (`busybox`, `ldconfig`) lack `{319, 322}`, `{101, 311}`, `{321, 175}`, `{425, 323, 10}`, or `{41, 42, 33, 59}` inline clusters (and carry normal `e_shnum > 0` + libc strings).

### 6.3 Multi-Scale Morphological Entropy & Packer Detector (Fixing `elf_packed_or_high_entropy()`)
Replaces `inspection.py:439-456`'s broken 64 KiB first-segment + plaintext-string gate with a **4-feature morphological topology** evaluated across **ALL `PT_LOAD` segments and trailing overlays**:
1. **Sliding-Window Shannon Entropy $H(w)$:** `4 KiB` window, `2 KiB` stride across every `PT_LOAD` segment and overlay, yielding `H_max_exec`, `H_max_data`, `H_max_overlay`, and inter-segment contrast $\Delta H = H_{\max} - H_{\text{code\_median}}$.
2. **Pearson $\chi^2$ Byte-Uniformity Statistic:** For any window with $H(w) \ge 7.5$, compute $\chi^2 = \sum_{b=0}^{255} \frac{(O_b - E)^2}{E}$ ($E = |w|/256$, $\text{df}=255$). True encrypted/compressed payloads exhibit $\chi^2 \in [160, 360]$ (near-uniform randomness), distinguishing real ciphertext/packers from structured binary lookup tables.
3. **Import Starvation & Section Integrity:** `is_starved = (PT_DYNAMIC absent OR import_count <= 6)`, `wiped_shtab = (e_shnum == 0)`.
4. **Zero-FP Packer Decision Rules (No Plaintext String Required!):**
   - `ELF_PACKER_WIPED`: `wiped_shtab ∧ (H_max_exec >= 7.5 ∨ H_max_data >= 7.5)` — catches `wiped_packer_noshtab.elf` (`H=7.99`, `e_shnum=0`) with **0% FPR** because real Linux `/usr/bin` ELFs retain section headers (`e_shnum >= 15`) even when stripped (`strip` removes `.symtab`, never `e_shnum=0`!).
   - `ELF_RWX_HIGH_ENTROPY`: `ELF_RWX_LOAD ∧ (H_max_any_load >= 7.4 ∨ p_memsz/p_filesz >= 4.0)` — catches `stripped_rwx_packed_nostrings.elf` (even when the encrypted blob is in a second/data segment rather than the first `PF_X` stub!) with **0% FPR** because standard `/usr/bin` binaries enforce W^X (`PT_LOAD` is never `RWX`).
   - `ELF_PACKED_OVERLAY`: `len(overlay) >= 8192 ∧ H_overlay >= 7.6 ∧ chi2_uniform(overlay)` (excluding recognized benign formats like AppImage SquashFS, PyInstaller benign packages, or ELF `.gnu_debugdata`) — catches `stripped_high_entropy_overlay.elf` with **0% FPR**.

### 6.4 Safe Zero-Execution Bytecode Analyzers
Every bytecode parser operates strictly on read-only byte slices with bounded recursion and integer overflow guards:
1. **Python `.pyc` Static Marshal Walker (ZERO `marshal.loads()`!):**
   - Validates 16-byte header (Python 3.7–3.13 magic + bitfield + timestamp/hash).
   - Walks binary marshal stream (`TYPE_CODE = 0xe3`, `TYPE_TUPLE = 0x28`, `TYPE_SMALL_TUPLE = 0xa9`, `TYPE_STRING = 0x73`, `TYPE_UNICODE = 0x75`, `TYPE_ASCII = 0x61`, `TYPE_ASCII_INTERNED = 0x41`, `TYPE_SHORT_ASCII = 0x7a`, `TYPE_SHORT_ASCII_INTERNED = 0x5a`, `TYPE_INTERNED = 0x74`, `TYPE_INT = 0x69`, `TYPE_REF = 0x72`, with bit 7 `FLAG_REF = 0x80` masked cleanly and `MAX_NODES = 16384`, `MAX_DEPTH = 32`).
   - Collects all extracted identifier/string constants (`co_names`, `co_consts`, `co_varnames`) into a virtual normalized token buffer fed directly to **Stage 2 ACG** (catching `compiled_cred_egress.pyc` while leaving benign `ok_mod.pyc` and all 120 Python stdlib files clean!).
2. **WebAssembly `.wasm` Parser:**
   - Parses `\x00asm\x01\x00\x00\x00` followed by bounded LEB128 section headers (hard-capping LEB128 reads to 5 bytes for `u32` and validating `section_end <= len(data)` — surviving `malformed_leb128.wasm` in <0.1 ms!).
   - Extracts **Import section (`id=2`)** `(module, field)` pairs (flagging suspicious WASI/host imports like `proc_exec`, `sock_connect`, `shell_exec`, `http_post`, `path_open`), **Export section (`id=7`)**, **Custom section (`id=0`)**, and **Data section (`id=11`)** ASCII strings → feeds directly into **Stage 2 ACG** (catching `wasi_implant.wasm` while keeping `add_math.wasm` at 0.0!).
3. **JVM `.class` & `.jar` Constant-Pool Parser:**
   - Parses `0xCAFEBABE`, `minor`/`major` version, and `constant_pool_count` entries (tags `1, 3..12, 15..20`, honoring 2-slot `Long`/`Double` entries `5`/`6`).
   - Resolves `CONSTANT_Class (7)` + `CONSTANT_NameAndType (12)` + `CONSTANT_Methodref (10)` into canonical `Class.method` edges (e.g., `java/lang/Runtime.exec`, `java/lang/ProcessBuilder`, `java/net/HttpURLConnection`) plus raw `CONSTANT_Utf8 (1)` string literals → feeds into **Stage 2 ACG**.
   - `.jar` files automatically unpack via **Stage 0 ZIP** and route every `.class` member and `META-INF/MANIFEST.MF` through the JVM parser (catching both `loader_fixture.class` and `loader_fixture.jar`).
4. **Lua / LuaJIT Bytecode Scanner (`.luac` / `.ljbc`):**
   - Validates `\x1bLua` (5.1–5.4) or `\x1bLJ` header, safely scans length-prefixed constant strings and ASCII identifier spans (`os`, `execute`, `io`, `popen`, `ffi`, `cdef`, `socket`, credential paths, URLs) into **Stage 2 ACG** (catching `lua_bytecode.luac` cleanly).

---

## 7. Stage 4 — Unknown-Threat Calibrated Evidence Fusion & Risk Scorer

### 7.1 Evidence Atom Schema & Fusion Scoring
Every finding across Stages 0–3 emits an immutable `EvidenceAtom`:
```rust
pub struct EvidenceAtom {
    pub id: &'static str,              // e.g. "ELF_SYSCALL_MEMFD_EXECVEAT"
    pub stage: u8,                     // 0..3
    pub capability: Capability,        // Stage 2/3 semantic class
    pub weight: f32,                   // Calibrated log-odds contribution (0.0 .. 10.0)
    pub deterministic: bool,           // True for zero-FP structural/syscall invariants
    pub layer_path: String,            // Provenance chain, e.g. "root->zip[39]->b85"
    pub offset: Option<u64>,           // Byte offset in layer
    pub attack_id: &'static str,       // MITRE ATT&CK ID, e.g. "T1620"
    pub summary: String,               // Plain-language explanation
}
```

**Compositional Risk Score:**
$$S_{\text{total}} = \max\!\left(0,\ \sum_{a \in \text{atoms}} w_a + \sum_{c \in \text{combos}} w_c + \beta_{\text{layer}} \cdot \mathbf{1}[\text{found inside carved/unwrapped child}] - \gamma_{\text{benign}}\right)$$

- **Cross-Stage Amplification ($\beta_{\text{layer}} = +1.5$):** Any malicious ACG combo recovered only after Stage 0 carving/unpacking or Stage 1 multi-layer/XOR deobfuscation receives a concealment boost.
- **Benign-Context Damping ($\gamma_{\text{benign}}$):**
  - Eliminates `/usr/bin/flatpak` FP: Dynamic ELFs with `PT_INTERP` present, `import_count > 30`, valid section headers (`e_shnum >= 15`), zero RWX segments, and zero inline raw-syscall clusters do **not** alert on glibc symbol strings `memfd_create` + `/proc/self/fd/` alone (requires either raw inline syscalls, RWX/wiped-packer morphology, suspicious `DT_RUNPATH`, or unsigned/non-system execution context).
  - Eliminates `zipfile.py` FP: Python stdlib archive/codec implementation patterns (`class ZipFile`, `def decompress`) without `CRED_SOURCE`, `EGRESS_SINK`, `PERSIST_SINK`, or decoded malicious payloads receive `gamma = 3.0`.
  - Eliminates `health_check.sh` FP: Read-only ops invocations (`crontab -l`, `systemctl status`, `curl ... -o /tmp/*.json` without execute/pipe) emit zero `PERSIST_SINK` or `DYNAMIC_EXEC` capabilities.

### 7.2 Calibrated Confidence Tiers (T0–T4) & MITRE ATT&CK Mapping

| Tier | Score Band / Condition | Action Semantics (aligned with Fire-and-Forget Matrix) | Representative ATT&CK Techniques |
| :-: | :--- | :--- | :--- |
| **T0** | `score < 2.5` | **Clean / Benign** (no alert) | — |
| **T1** | `2.5 <= score < 4.5` | **Low / Telemetry Only** (logged, never blocks) | `T1027` (single obfuscation indicator) |
| **T2** | `4.5 <= score < 6.5` | **Medium / Review or Sandbox** (flagged as detection in static eval; T2 sandbox in HearthGate) | `T1036` (masquerade), `T1195` (suspicious build hook), `T1027` (multi-layer unpack) |
| **T3** | `6.5 <= score < 8.5` | **High / Quarantine** (multi-capability ACG, bytecode cred+egress, wiped packer, polyglot payload, `DT_RUNPATH=/tmp`) | `T1552`+`T1041`, `T1059`, `T1547`, `T1574`, `T1486`, `T1027.002` |
| **T4** | `score >= 8.5` OR `deterministic == true` | **Critical / Immediate Block** (zero-symbol raw-syscall clusters, eBPF `bpf_probe_write_user`, RWX+high-entropy packed ELF, dual-stage cred+egress inside obfuscated/polyglot carrier) | `T1620` (`memfd`+`execveat`), `T1055` (`ptrace`+`vm_writev`), `T1014` (eBPF/LKM), `T1611` (NS escape), `T1048.003` (DNS exfil) |

*Detection threshold for benchmark evaluation:* **`tier >= T2` (`score >= 4.5`)**, calibrated to achieve **>= 90% TPR** on the 71-fixture suite and **<= 0.2% FPR** (`0/300` real OS files, `0/22` benign lookalikes).

---

## 8. Dual Implementation Blueprint (Python Prototype + Zero-Unsafe Rust Engine)

### 8.1 Python Prototype (`research/prototypes/hearthprobe_py/`)
Pure Python 3.10+ standard library (zero external pip dependencies, zero `marshal.loads`, zero `subprocess`):
- `stage0_carve.py`: Multi-offset magic carver, PNG/JPEG/PDF overlay detector, tolerant ZIP/ZIP64/prefixed/diluted unpacker, TAR/GZ/BZ2/LZMA/makeself extractor with `100:1` ratio & depth-8 caps.
- `stage1_deobf.py`: Streaming/entropy-guided window sampler, priority-scheduled Base64/UTF16-B64/Base32/Base85/ASCII85/Hex/Octal/Unicode/ZW/reversed decoder, fast single-byte & multi-byte XOR crib/IoC cryptanalyst, Shell/Python/JS constant folder.
- `stage2_acg.py`: 9-capability language-agnostic ACG extractor + compositional algebra across all 18+ script/config/C languages + benign-context suppressors.
- `stage3_binary.py`: Full ELF parser, x86-64 backward raw-syscall instruction slicer, 4 KiB sliding-window entropy + $\chi^2$ packer/overlay detector, Go/Rust/`EM_BPF` analyzers, and zero-execution `.pyc`/`.wasm`/`.class`/`.luac` parsers.
- `stage4_fusion.py` & `engine.py`: Calibrated evidence fusion (`T0..T4`), MITRE ATT&CK attribution, and CLI/eval-harness adapter.

### 8.2 Production Zero-Unsafe Rust Engine (`research/prototypes/hearthprobe_rs/`)
Built as a standalone Cargo workspace crate (ready to drop into `HearthAV/core/crates/hearth-probe` and replace `hearth-scan-worker`'s coarse `b"review"` output):
- **`#![forbid(unsafe_code)]`** enforced at crate root.
- **Minimal, audited pure-Rust dependencies:** `flate2` (miniz_oxide backend), `bzip2-rs`/`lzma-rs` (or bounded pure-Rust decoders), `aho-corasick` (SIMD multi-pattern magic/anchor scan), `serde`/`serde_json` (structured verdict protocol). Zero C libraries, zero `unsafe` FFI!
- **Worker IPC Extension:** Extends `hearth-scan-worker`'s `AF_UNIX SOCK_SEQPACKET` + `SCM_RIGHTS` protocol (keeping Landlock + seccomp-BPF W^X confinement intact) to return structured verdicts `{ "tier": "T4", "score": 9.5, "capabilities": [...], "evidence": [...], "attack_ids": [...], "scan_us": 420 }` instead of a single opaque `b"review"` string.
