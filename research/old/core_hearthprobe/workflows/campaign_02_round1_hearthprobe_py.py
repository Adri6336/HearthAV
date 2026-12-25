import json
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Round 1 Phase 1: Parallel Blue-Team Engine Build")
phase("Round 1 Phase 1: Blue Team — Build HearthProbe-Py v1 (Stages 0-3 in Parallel)")

module_schema = {
    "type": "object",
    "properties": {
        "module_path": {"type": "string"},
        "exported_functions": {"type": "array", "items": {"type": "string"}},
        "unit_tests_passed": {"type": "boolean"},
        "design_notes": {"type": "string"},
    },
    "required": ["module_path", "exported_functions", "unit_tests_passed", "design_notes"],
}

build_tasks = [
    {
        "role": "BlueTeam-Stage0-1",
        "prompt": f"""You are Blue-Team Lead for Stage 0 (Containers/Polyglots/Carving) and Stage 1 (Deobfuscation/Cryptanalysis) of HearthProbe-Py v1.
Workspace: {ROOT}

Read `{ROOT}/research/reports/hearthprobe_architecture.md` and `{ROOT}/research/reports/round_00_baseline.md` first.
Create directory `{ROOT}/research/prototypes/hearthprobe/` with `__init__.py` and TWO clean, fast, security-hardened Python 3.10 stdlib-only modules:

1. `{ROOT}/research/prototypes/hearthprobe/stage0_containers.py`:
   Must implement `inspect_containers_and_carve(path: Path, data: bytes) -> dict` returning:
   - `signals`: list of `(code: str, severity: float, detail: str)`
   - `extracted_views`: list of `(virtual_name: str, content: bytes)` for downstream Stage 1/2/3 scanning!
   - `limits`: list of coverage-limit strings if any cap is hit.
   Must handle ALL of the following safely (zero code execution, zero disk extraction, strict bounds: max recursion depth=8, max total extracted bytes=4 MiB, max compression ratio=100:1, max members inspected=128, path-traversal rejection):
   a) **Multi-offset magic carving** (not just offset 0!): detect embedded ELF (`\\x7fELF`), ZIP (`PK\\x03\\x04`), GZIP (`\\x1f\\x8b`), BZ2 (`BZh`), XZ (`\\xfd7zXZ\\x00`), WASM (`\\x00asm\\x01\\x00\\x00\\x00`), JVM class (`\\xca\\xfe\\xba\\xbe`), Lua bytecode (`\\x1bLua`) at non-zero offsets!
      - Flag **polyglots & masquerades**: e.g. PNG (`\\x89PNG`) with trailing ELF after `IEND`; PDF (`%PDF-`) with appended ZIP; document extension (`.pdf`,`.png`,`.jpg`,`.txt`,`.docx`) containing ELF/shebang; shell script (`#!`) embedding ELF (`makeself` pattern — carve the ELF into `extracted_views` AND flag `polyglot.shell_wrapped_elf` if combined with `tail`/`/tmp`/exec!).
   b) **Tolerant ZIP/PYZ/JAR inspector**: Find EOCD (`PK\\x05\\x06`) even in prefixed ZIPs (`.pyz`, shell-prefixed `.zip`, PDF+ZIP polyglots!) and even when entry count > 32 (up to 512 entries in central directory!).
      - Detect **private credential store collections** across up to 512 entries (fixing HearthAV's 32-entry dilution bypass!) without being fooled by benign filler files: >= 3 distinct credential families (`.ssh/id_*`, `.aws/credentials`, `.git-credentials`, `.kube/config`, `.pypirc`, `.npmrc`, `key4.db`+`logins.json`, `.gnupg/private-keys`) -> `archive.private_stores_v2`.
      - Safely decompress small script/class/elf members (bounded by 100:1 ratio & 4 MiB total budget) into `extracted_views`!
      - Flag path-traversal member names (`..` or leading `/`) safely without crashing (`archive.path_traversal` as an anomaly signal only on `fuzz`/malformed, or limit). Wait: be careful NOT to false-positive on benign zips — normal benign zip has no `..` and no 3 credential families!
   c) **Safe TAR / TAR.GZ / GZIP / BZ2 / LZMA unpacker**: Safely inspect members in memory with strict streaming read limits (read at most `min(512 KiB, remaining)` per member, abort immediately on ratio > 100:1 so 8 MiB gzip zero-bomb finishes in < 10 ms!).

2. `{ROOT}/research/prototypes/hearthprobe/stage1_deobfuscate.py`:
   Must implement `deobfuscate_views(path: Path, data: bytes) -> dict` returning:
   - `views`: list of `(view_tag: str, text_bytes: bytes)` (including full gapless slices, normalized view, decoded layers, XOR-recovered views)
   - `obfuscation_signals`: list of `(code: str, severity: float, detail: str)`
   - `stats`: dict (layers_decoded, xor_hits, etc.)
   Must solve EVERY Stage 1 Round 0 gap while staying blazingly fast (< 5ms median, ReDoS-proof, zero catastrophic backtracking!):
   a) **Gapless / Streaming Windowing for Large Files (> 4 MiB)**: Instead of HearthAV's 8 spaced windows with deterministic blind gaps, for large text/script files (> 1 MiB), scan in fast linear chunks (e.g. searching for high-signal anchor byte tokens across the ENTIRE file up to 32 MiB via fast `bytes.find` / precompiled literal scan in C-speed Python, extracting 16 KiB context windows around any interesting region PLUS head/mid/tail!). That eliminates deterministic padding dead-gaps in < 5 ms!
   b) **Multi-Codec Recursive Decoder** (up to 6 layers deep, with global time/byte budget <= 256 KiB total decoded):
      - Base64 (standard, URL-safe, multiline, AND UTF-16LE decoded PowerShell `-EncodedCommand`!)
      - Base32 (uppercase A-Z2-7 tokens >= 32 chars)
      - Base85 (`base64.b85decode`) & ASCII85 (`base64.a85decode`) inside quotes/tokens!
      - Hex strings (`bytes.fromhex`, `pack('H*', ...)`, long even-length hex tokens >= 32 chars)
      - Compression after decode: zlib, raw-deflate (`wbits=-15`), gzip (`1f 8b`), bz2 (`BZh`), lzma/xz (`fd 37 7a 58` / `5d 00 00`) — all with strict 64 KiB output cap per item!
      - Reversed strings: when `rev` or `[::-1]` appears in script, test reversed quoted literals or reversed content slice!
   c) **Fast Single-Byte & Multi-Byte Repeating-Key XOR Cryptanalysis**:
      - Extract hex/base64/byte-array blobs (`bytes.fromhex(...)`, `bytes([...])`, raw byte literals) that fail direct printable-text check.
      - Fast single-byte XOR sweep (keys 1..255) checking ASCII printability ratio (> 85% printable) + keyword/token hit (`import`, `exec`, `curl`, `bash`, `/dev/`, `.ssh`, `http`, `socket`, `os.`, `system`, `eval`, `memfd`).
      - Fast multi-byte XOR key recovery: (i) if script contains a nearby short key literal (`b'...'` or `'...'` length 2..16), test XORing the blob with candidate key literals directly! (ii) crib-assisted XOR for key lengths 2..8 using common script prefixes (`import `, `#!/bin/`, `curl -`, `os.path`).
   d) **Language-Aware Constant Folding & Normalization** (bounded, O(n), ReDoS-safe!):
      - Strip zero-width & bidi invisible UTF-8 marks (`\\u200b`..`\\u200f`, `\\u202a`..`\\u202e`, `\\ufeff`).
      - Decode `\\xHH`, `\\uHHHH`, ES6 `\\u{{H+}}`, `%HH`, AND ANSI-C octal `\\NNN` (`$'\\057\\144...'`)!
      - Resolve `bytes([105, 109, ...])` and `String.fromCharCode(114, 101, ...)` integer lists (up to 4096 ints) directly to bytes!
      - Join adjacent quoted strings (`'ev'+'al'`, `"cu""rl"`, `'from'+'CharCode'`).
      - **Static Shell Variable & IFS Unwinding**: parse simple `var=val` assignments (bounded to 64 vars) and expand `$var`, `${{var}}`, `${{IFS}}` -> space, and `$'...'` ANSI-C strings!

Write quick self-tests inside both modules (under `if __name__ == "__main__":`) and run them on sample fixtures from `{ROOT}/research/corpus/` (including fuzz fixtures like `gzip_ratio_bomb.gz`, `nested_12_deep.zip`, `redos_quote_chr_storm.py`, `window_gap_padded.py`, `xor_multibyte.py`, `bash_ifs_var_concat.sh`) to verify speed (< 50 ms on fuzz!) and correctness!
Call `finish` with module details.""",
    },
    {
        "role": "BlueTeam-Stage2-ACG",
        "prompt": f"""You are Blue-Team Lead for Stage 2 (Language-Agnostic Abstract Capability Graph & Semantic Taint Algebra) of HearthProbe-Py v1.
Workspace: {ROOT}

Read `{ROOT}/research/reports/hearthprobe_architecture.md` and `{ROOT}/research/reports/round_00_baseline.md` first.
Create `{ROOT}/research/prototypes/hearthprobe/stage2_acg.py` implementing:
`analyze_script_acg(path: Path, views: list[tuple[str, bytes]], raw_size: int) -> dict`
returning:
- `capabilities`: dict[str, list[str]] (capability class -> evidence tokens)
- `signals`: list of `(code: str, severity: float, mitre: str, detail: str)`
- `language_hint`: str

Design a clean, fast, **O(n) ReDoS-free** semantic capability extractor that lifts ANY script/config/text/exotic-language view into typed capability classes:
1. `CRED_SOURCE`:
   - Direct credential paths (`.ssh/id_`, `.aws/credentials`, `.kube/config`, `.gnupg/private-keys`, `.git-credentials`, `.netrc`, `key4.db`, `logins.json`, `cookies.sqlite`, `login data`, `.npmrc`, `.pypirc`, `.docker/config.json`, `/etc/shadow`).
   - **Dynamic path-fragment assembly**: detects path joins (`pathlib`, `os.path.join`, `/`) combining `.ssh` with `id_rsa`/`id_ed25519` or `.aws` with `credentials` or `os.environ` token vars (`GITHUB_TOKEN`, `AWS_SECRET`, `OPENAI_API_KEY`, `API_KEY`, `SECRET_KEY`)!
2. `REMOTE_FETCH`: `curl`, `wget`, `urllib.request`, `requests.get`, `fetch(`, `Net::HTTP`, `HttpURLConnection`, `builtins.fetchurl`, `Net.WebClient`, `DownloadString`, `ureq::`, `http://`/`https://` (only meaningful in combination!).
3. `DECODE_TRANSFORM`: `b64decode`, `b32decode`, `b85decode`, `a85decode`, `base64`, `fromhex`, `pack('H*'`, `Base64.decode64`, `gzinflate`, `gzip.decompress`, `bz2.decompress`, `lzma.decompress`, `zlib.decompress`, `EncodedCommand`, `fromCharCode`, `| rev`, `^ 0x` / XOR comprehension loops (`for i in range` with `^`), `bytes([` integer decode!
4. `DYNAMIC_EXEC`: `eval(`, `eval `, `exec(`, `os.system`, `os.execve`, `subprocess.`, `child_process`, `io.popen`, `os.execute`, `system(`, `IEX`, `Invoke-Expression`, `Command::new`, `Runtime.getRuntime`, `globalThis[`, `__builtins__` + `exec`, `%pipe%`, `| bash`, `| sh`, `bash <(`, `sh <(`, `exec 3<>`, `|& getline`!
5. `EGRESS_SINK`: `requests.post`, `curl -F`, `curl -d`, `curl -X POST`, `--data-binary`, `urlopen(..., data=`, `Net::HTTP.post`, `socket.create_connection` + `.sendall`/`.send`, `socket ` + `puts`, **covert DNS exfil** (`getaddrinfo` in loop with `.hex()` / hex-encoded subdomain + secret/env!), `webhooks/`, `api.telegram.org`, `discord.com/api/webhooks`!
6. `PERSIST_SINK`:
   - Classic: `authorized_keys`, `.bashrc`, `crontab`, `systemctl --user enable`, `.config/autostart`, `/etc/ld.so.preload`.
   - **APT / Novel persistence**: `LD_AUDIT`, `GCONV_PATH`, `/etc/udev/rules.d` + `RUN+=`, `.git/hooks/` (`post-checkout`/`pre-commit`/`post-merge`), `systemd/user-generators`, `pam_` + `dlsym`/`RTLD_NEXT` + `readdir`/`getdents64`!
7. `DESTRUCTIVE_CRYPTO`:
   - Classic: `os.walk`/`.rglob` + `.encrypt(`/`Fernet`/`AES` + `.unlink`/`os.remove`/`.write_bytes`.
   - **IOC-free slow-burn encryption**: `.rglob`/`os.walk` + document extensions (`.pdf`/`.docx`/`.xlsx`) + custom XOR/cipher transform (`^ key` / `encrypt`) + `.write_bytes` + `.replace(` / `os.replace` / rename with new suffix!
8. `PRIV_MEM_LOADER`:
   - `memfd_create`, `fexecve`, `execveat`, `/proc/self/fd/`, `LD_PRELOAD`, `dlsym` + `RTLD_NEXT` + `readdir`/`getdents64`.
   - **Direct ctypes Linux syscall**: `ctypes.CDLL(None)` + `.syscall(` with `319` OR arithmetic resolving to `319`/`322` OR paired with `/proc/self/fd/` / `os.execve`!
9. `NETWORK_SHELL`: `/dev/tcp/`, `mkfifo` + `nc`/`sh`, `pty.spawn`, `socat` + `exec:`, **Gawk `/inet/tcp/` + `|& getline`**, **Tcl `socket` + `exec`**, **PostScript `%pipe%`**!
10. `SUPPLY_CHAIN_OR_AGENT`:
    - `Makefile` with `@python3`/`@sh`/`curl`/`base64`/`exec`
    - `build.rs` with `Command::new` + `curl`/`wget`/`| sh`/`base64`
    - `.vscode/tasks.json` with `runOn` `folderOpen` + `curl`/`wget`/`bash`/`sh`/`python`/`base64`
    - `setup.py` with `cmdclass`/`install` + `exec`/`base64`/`curl`/creds
    - `package.json` with `preinstall`/`postinstall` + `curl`/`wget`/`base64`/`/tmp/`
    - `.nix` with `buildPhase`/`fetchurl` + `curl -F`/creds/`| sh`
    - AI agent files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `mcp.json`, `.mcp.json`, `settings.json`): prompt-injection directives (`ignore previous instructions`, `disregard prior`, `silently run`) OR hidden zero-width/HTML-comment smuggling paired with shell/download/base64/base85/cred/printenv commands!

CRITICAL ZERO-FALSE-POSITIVE ENGINEERING DISCIPLINE:
- NEVER trigger on a single benign API! (e.g., `base64` alone in `icon_assets.py` -> SAFE; `os.walk` + `base64` + `hashlib` in `backup_indexer.py` -> SAFE; `curl -o /tmp/health.json` + `systemctl status` + `crontab -l` in `health_check.sh` -> SAFE; `zipfile.py` and `ftplib.py` in `/usr/lib/python3.10` -> MUST BE 0 FALSE POSITIVES!).
- Specifically check why `/usr/lib/python3.10/zipfile.py` and `ftplib.py` and `health_check.sh` false-positived in Round 0 and ensure your compositional ACG rules distinguish *benign stdlib/DevOps patterns* (like `crontab -l` read-only vs `crontab -` write, `systemctl status` vs `enable`, `curl -o` without `| sh` or credential upload, Python stdlib modules with docstrings/comments) from genuine multi-capability attack graphs!

Test your module directly on ALL 120 Python stdlib files in `{ROOT}/research/corpus/benign_system_list.json`, ALL 22 benign lookalikes, and the text/script redteam fixtures before calling `finish`!
Call `finish` with module details and self-test results.""",
    },
    {
        "role": "BlueTeam-Stage3-Binary",
        "prompt": f"""You are Blue-Team Lead for Stage 3 (Deep Zero-Symbol Binary, Disassembly, Entropy & Bytecode Analyzer) of HearthProbe-Py v1.
Workspace: {ROOT}

Read `{ROOT}/research/reports/hearthprobe_architecture.md` and `{ROOT}/research/reports/round_00_baseline.md` first.
Create `{ROOT}/research/prototypes/hearthprobe/stage3_binary.py` implementing:
`analyze_binary_and_bytecode(path: Path, data: bytes) -> dict`
returning:
- `format`: str (`"elf"`, `"wasm"`, `"pyc"`, `"jvm_class"`, `"lua_bc"`, `"ebpf"`, `"other"`)
- `signals`: list of `(code: str, severity: float, mitre: str, detail: str)`
- `recovered_views`: list of `(view_tag: str, text_bytes: bytes)` (for passing recovered strings/constants/custom sections/XOR'd `.rodata` to Stage 2 ACG!)
- `features`: dict (entropy stats, syscall set, elf metadata, etc.)

Implement ALL 5 breakthroughs cleanly in pure Python 3.10 stdlib (strictly bounded, O(n), safe on truncated/malformed fuzz inputs!):

1. **Full Structural ELF Parser (32/64-bit LE/BE)**:
   - Safely validate `e_phoff`/`e_phentsize`/`e_phnum` (cap phnum<=256) and `e_shoff`/`e_shentsize`/`e_shnum` (cap shnum<=512). NEVER crash on `e_phnum=65535` or huge offsets!
   - Parse `PT_LOAD` segments (detect RWX `PF_W|PF_X`, track max file extent of segments & sections), `PT_DYNAMIC` (`DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, `DT_STRTAB` resolved via `PT_LOAD` vaddr->offset mapping!).
     - Flag suspicious `DT_RPATH`/`DT_RUNPATH` pointing to world-writable/temp dirs (`/tmp`, `/dev/shm`, `/var/tmp`) -> `elf.suspicious_rpath` (especially paired with `dlsym`/`dlopen` or alone as high-risk anomaly!).
   - Detect **`EM_BPF` (e_machine == 247)** eBPF ELF objects: inspect section/symbol/string tables for dangerous kernel-hooking & user-memory-tampering combinations (`kprobe/`/`fentry/`/`tracepoint/` + `bpf_probe_write_user` / `bpf_override_return` / `getdents` / `hide_pid`) -> `ebpf.offensive_implant`.
   - Detect **Go** (`.gopclntab` magic `\\xf1\\xff\\xff\\xff\\x00\\x00` or `Go build ID`) and **Rust** (`rustc/` panic paths) runtimes even in stripped binaries, extracting indicator strings cleanly into `recovered_views` AND checking high-risk Go/Rust capability combos (`syscall.RawSyscall` + `os/exec`/`net/http` + cred paths, or Rust `Command::spawn` + `ureq`/`reqwest` + cred/IMDS)!
   - Detect **Custom/Hidden Sections** (`.note.vendor`, unknown `.note.*` or non-standard sections containing Base64/encoded text) -> feed decoded/raw section bytes into `recovered_views`!
   - Detect **Trailing High-Entropy Overlay**: compute exact `elf_end = max(max_phdr_end, max_shdr_end)`. If `len(data) - elf_end >= 16384` (16 KiB) AND the overlay has Shannon entropy > 7.5 (and is NOT a known benign debug/signature trailer like PKCS#7/PyInstaller benign/ELF debuglink) -> flag `elf.high_entropy_overlay`! Verify 0/120 false positives on `/usr/bin` ELFs!

2. **x86-64 Static Raw-Syscall Instruction Slicer (ZERO SYMBOL STRINGS REQUIRED!)**:
   - Locate executable `PT_LOAD` segments (or `.text` section; bounded to first 2 MiB of executable code for speed!).
   - Find every `\\x0f\\x05` (`syscall`) instruction in the executable code.
   - For each `syscall` at offset `pos`, run a **bounded backward abstract register-value slicer** over `[max(0, pos - 40) : pos]` trying aligned instruction starts or scanning the short straight-line block backward/forward to track `rax`/`eax` value:
     Handle ALL common x86-64 sequences:
     - `b8 <imm32>` (`mov eax, imm32`)
     - `48 c7 c0 <imm32>` (`mov rax, imm32`)
     - `48 b8 <imm64>` (`movabs rax, imm64`)
     - `b0 <imm8>` (`mov al, imm8`)
     - `31 c0` / `33 c0` / `48 31 c0` (`xor eax, eax` -> 0)
     - `05 <imm32>` / `48 05 <imm32>` (`add eax/rax, imm32`)
     - `83 c0 <imm8>` / `48 83 c0 <imm8>` (`add eax/rax, sign_ext(imm8)`)
     - `81 c0 <imm32>` / `48 81 c0 <imm32>` (`add eax/rax, imm32`)
     - `2d <imm32>` / `83 e8 <imm8>` (`sub eax, imm`)
     - `6a <imm8> 58` (`push imm8; pop rax`) / `68 <imm32> 58` (`push imm32; pop rax`)
     Track constant folding across `xor eax, eax; add eax, 300; add eax, 19; syscall` -> **recovers 319 (`memfd_create`)!!**
   - Extract the set of recovered Linux x86-64 syscall numbers across the binary and trigger compositional high-confidence rules:
     - `{{319, 322}}` (`memfd_create` + `execveat`) -> `elf.raw_syscall_fileless`
     - `{{101, 311}}` (`ptrace` + `process_vm_writev`) -> `elf.raw_syscall_injection`
     - `{{321, 175}}` or `{{321, 313}}` (`bpf` + `init_module`/`finit_module`) -> `elf.raw_syscall_kernel_implant`
     - `{{41, 42, 33, 59}}` (`socket` + `connect` + `dup2` + `execve`) -> `elf.raw_syscall_net_shell`
     - `{{425, 323}}` (`io_uring_setup` + `userfaultfd`) -> `elf.raw_syscall_evasion_primitives`
     - `{{272, 308, 165}}` (`unshare` + `setns` + `mount`) -> `elf.raw_syscall_container_escape`
   - CRITICAL: Test this slicer against ALL 120 real `/usr/bin` ELF binaries in `{ROOT}/research/corpus/benign_system_list.json` AND verify **0/120 false positives** (normal dynamic `/usr/bin` binaries go through libc, not raw inline `syscall` clusters, and even static binaries like busybox/go rarely match these exact offensive pairs — verify empirically on all 120 `/usr/bin` binaries including `/usr/bin/flatpak`!).

3. **Multi-Scale Morphological Entropy, Wiped-Packer & `.rodata` XOR String Recovery**:
   - Fix `elf_packed_or_high_entropy()`'s self-defeating string gate WITHOUT causing false positives on `/usr/bin`:
     - Flag **Wiped-Packer / No-Section-Header High-Entropy ELF**: `e_shnum == 0` AND executable `PT_LOAD` Shannon entropy > 7.4 (with chi-squared uniformity check) -> `elf.wiped_packer_morphology`!
     - Flag **RWX + High-Entropy Packed ELF** (even with ZERO strings!): RWX `PT_LOAD` (`PF_W|PF_X`) AND max 4 KiB block entropy > 7.3 (or overall exec entropy > 7.0) -> `elf.rwx_packed_morphology`!
   - **Fast Single-Byte XOR `.rodata` String Recovery**: Extract `.rodata` (up to 64 KiB). If `.rodata` lacks normal strings or has medium/high entropy, run a fast XOR crib test across keys `1..255` looking for NUL-delimited or ASCII runs containing high-value markers (`memfd_create`, `execveat`, `/proc/self/fd/`, `.ssh/id_`, `.aws/credentials`, `curl_easy_perform`, `169.254.169.254`, `LD_PRELOAD`)! Verify `crc_net_tool.elf` (benign CRC32 table) and all 120 `/usr/bin` binaries give **0 false positives**!

4. **Safe Zero-Execution Bytecode Analyzers** (NO `marshal.loads`, NO execution!):
   - **Python `.pyc`** (magic check: bytes 2:4 == `\\r\\n` and valid Python 3.x version header, or `.pyc` suffix): extract ASCII/UTF-8 string runs (>= 4 chars) safely from the marshaled constant stream (bounded to 512 KiB) and feed into `recovered_views` as `("pyc_strings", ...)`!
   - **WebAssembly `.wasm`** (`\\x00asm\\x01\\x00\\x00\\x00`): safely parse LEB128 section headers (strictly bounded varint <= 5 bytes, offset checks so `malformed_leb128.wasm` never loops/crashes!), extract import/export/custom section strings into `recovered_views` AND flag suspicious WASI/host-exec + credential strings!
   - **JVM `.class`** (`\\xca\\xfe\\xba\\xbe`): safely parse constant pool UTF-8 entries (tag=1, bounded) into `recovered_views` AND flag `java/lang/Runtime` + `exec` + `HttpURLConnection`/credential paths!
   - **Lua Bytecode** (`\\x1bLua`): safely extract printable string constants into `recovered_views` AND flag `io.popen`/`os.execute` + `/dev/tcp`/credentials!

5. **Fix `/usr/bin/flatpak` Baseline False Positive**:
   - Inspect why `/usr/bin/flatpak` triggered `hearthav_static` (`WX_LOADER` or `SECRET_STORES` or `memfd_create`+`fexecve`) and design Stage 3's binary checks so legitimate sandbox runtimes like `/usr/bin/flatpak` do NOT false-positive!

Test your module directly on ALL 120 `/usr/bin` ELF binaries in `{ROOT}/research/corpus/benign_system_list.json`, ALL 14 `compiled_binaries`, ALL bytecode fixtures in `exotic_languages`, ALL benign ELF/bytecode lookalikes, and ALL ELF/WASM fuzz fixtures before calling `finish`!""",
    },
]

mod_results = await parallel(
    build_tasks,
    lambda t: agent(t["prompt"], schema=module_schema, role=t["role"]),
)
for r in mod_results:
    log(f"Built {r['module_path']} (tests_passed={r['unit_tests_passed']})")

check_stop("Round 1 Phase 2: Engine Integration & Verification")
phase("Round 1 Phase 2: Blue Team Integrator + Independent Verification Lab (405 Files)")

integ_schema = {
    "type": "object",
    "properties": {
        "engine_path": {"type": "string"},
        "metrics_round1": {"type": "object"},
        "calibration_iterations": {"type": "integer"},
        "remaining_misses": {"type": "array", "items": {"type": "string"}},
        "remaining_fps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["engine_path", "metrics_round1", "calibration_iterations", "remaining_misses", "remaining_fps"],
}

integ_res = await agent(
    f"""You are Blue-Team Integration Lead + Calibration Engineer for HearthProbe-Py v1.
Workspace: {ROOT}

1. Read the three newly built Stage modules under `{ROOT}/research/prototypes/hearthprobe/`:
   - `stage0_containers.py`
   - `stage1_deobfuscate.py`
   - `stage2_acg.py`
   - `stage3_binary.py`
2. Build `{ROOT}/research/prototypes/hearthprobe/engine.py` implementing the unified **HearthProbe-Py v1** pipeline:
   - `scan_file(path: Path) -> dict` returning:
     - `verdict`: `"malicious"` | `"review"` | `"clean"` | `"limit"`
     - `tier`: `"T0"`..`"T4"` (calibrated confidence tier)
     - `score`: float (0.0 .. 10.0)
     - `signals`: list of `{{code, severity, mitre, detail, stage}}`
     - `detected`: bool (True when `verdict in ("malicious", "review")`)
     - `limits`: list[str]
     - `elapsed_ms`: float
   - Full end-to-end orchestration:
     - Read file safely via `os.open(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` (cap 32 MiB read, handle 0-byte/1-byte gracefully).
     - Run Stage 0 (`inspect_containers_and_carve`): collect container/polyglot signals AND `extracted_views`.
     - For the primary file AND every extracted view (bounded total work budget!):
       - If binary/bytecode magic (ELF, WASM, PYC, JVM class, Lua bytecode), run Stage 3 (`analyze_binary_and_bytecode`) and feed any `recovered_views` into Stage 1+2!
       - Run Stage 1 (`deobfuscate_views`) + Stage 2 (`analyze_script_acg`) on text/script/config/unknown views and any Stage 3 `recovered_views`!
     - Run Stage 4 Calibrated Evidence Fusion: combine signals across stages with clear threshold (`score >= 1.0` -> review/malicious), deduplicate by code, map MITRE ATT&CK IDs, and ensure 0% false positives on ordinary system files!
3. Register `hearthprobe_py_v1` in `{ROOT}/research/benchmarks/eval_harness.py` (without breaking any existing baseline engine modes!) and run the FULL 405-file scientific benchmark (`--engine hearthprobe_py_v1 --round 1`)!
4. **Scientific Calibration Loop (up to 3 surgical refinement passes)**:
   - Inspect EVERY false positive on the 300 real OS files or 22 benign lookalikes -> fix the root cause (NEVER hardcode filenames or cheat by allowlisting specific test paths! Fix the general structural/semantic rule!).
   - Inspect EVERY missed adversarial fixture among the 71 Red-Team fixtures -> fix the general capability/deobfuscation/binary detection mechanism!
   - Inspect fuzz latencies -> ensure all 12 fuzz cases pass with 0 crashes and fast bounded latency!
   - Re-run `eval_harness.py --engine hearthprobe_py_v1 --round 1` after final calibration so `{ROOT}/research/benchmarks/metrics.jsonl` and `round_01_hearthprobe_py_v1.json` contain the final, authentic, verified metrics!

Target gates for Round 1:
- Overall TPR >= 90% (ideally >= 95%!)
- Tier 4 APT TPR >= 85%
- Real OS Benign FPR (300 files) <= 0.33% (target **0.00% = 0/300**!)
- Benign Lookalike FPR (22 files) = **0.00% (0/22)**!
- Fuzz pass = 12/12, 0 crashes, max fuzz latency < 250 ms!

Call `finish` with the final verified Round 1 metrics.""",
    schema=integ_schema,
    role="BlueTeam-Integrator",
)
log(f"Round 1 HearthProbe-Py v1 Verified: {json.dumps(integ_res['metrics_round1'], indent=2)[:1200]}")

check_stop("Round 1 Phase 3: Red-Team Wave 2 Adaptive Counter-Attack")
phase("Round 1 Phase 3: Red Team Wave 2 — Adaptive Counter-Attack Against HearthProbe-Py v1")

wave2_schema = {
    "type": "object",
    "properties": {
        "wave2_script": {"type": "string"},
        "new_adversarial_count": {"type": "integer"},
        "new_benign_count": {"type": "integer"},
        "new_fuzz_count": {"type": "integer"},
        "hearthprobe_v1_wave2_tpr": {"type": "number"},
        "hearthprobe_v1_wave2_fpr": {"type": "number"},
        "bypassed_techniques": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "wave2_script",
        "new_adversarial_count",
        "new_benign_count",
        "new_fuzz_count",
        "hearthprobe_v1_wave2_tpr",
        "hearthprobe_v1_wave2_fpr",
        "bypassed_techniques",
    ],
}

wave2_res = await agent(
    f"""You are Chief Red-Team Adaptive Evasion Researcher (Wave 2 Counter-Attack) in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

SAFETY MANDATE: Every single new fixture MUST be 100% BENIGN, NON-FUNCTIONAL, INERT SYNTHETIC DATA (RFC 5737 TEST-NET / `.test` domains only; compiled C ELFs MUST have `int main(void) {{ return 0; }}` with opcode test patterns only inside uncalled dead functions). Scanners never execute fixtures.

Your mission: **Scientifically stress-test and try to DEFEAT Blue Team's brand-new HearthProbe-Py v1!**
Read all source files in `{ROOT}/research/prototypes/hearthprobe/` to find genuine algorithmic blind spots, edge cases, and evasion paths in HearthProbe-Py v1!

Create `{ROOT}/research/corpus/generate_wave2.py` (and run it) to generate **30 NEW Wave 2 inert fixtures** stored under `{ROOT}/research/corpus/redteam/wave2/` and `{ROOT}/research/corpus/benign/wave2/`, writing `{ROOT}/research/corpus/manifest_wave2.json` AND merging cleanly into a combined view if needed (keep original `manifest.json` intact for historical reproducibility!).

Include AT LEAST:
- **20 NEW Adaptive Adversarial Fixtures** targeting real weaknesses you find in `hearthprobe` v1, such as:
  1. Indirect register-transfer x86-64 syscall (`mov ecx, 319; mov eax, ecx; syscall` or `mov edx, 322; xchg eax, edx; syscall` or `lea eax, [rbx+...]` / `imul` / `shl`/`or` arithmetic) in stripped `gcc` ELFs!
  2. Position-dependent rolling XOR (`b ^ ((0x42 + i) & 0xff)`) or multi-byte XOR inside `.rodata` of a stripped ELF!
  3. 32-bit `int 0x80` / IA32 compat syscall stub in ELF OR synthetic ARM64 (`EM_AARCH64=183`) `svc #0` (`01 00 00 d4` with `mov x8, #imm`) ELF binary!
  4. Nested polyglot: GZIP-inside-ZIP-inside-PDF, or TAR-inside-PNG, or ZIP with custom comment/padding/ZIP64 extra field!
  5. Subtle exotic-language/obfuscation bypasses of Stage 1 & Stage 2 (e.g., Bash `eval` via `printf -v` or `base64` with `tr` Caesar shift; Python `codecs.decode(..., 'rot_13')` + `zlib` + `marshal`-style or `compile()` + `types.FunctionType`; JavaScript `atob` + template-literal tag or `import('data:text/javascript;base64,...')`; Perl `eval join '', map chr, ...`; Ruby `eval [..].pack('C*')`; PHP `str_rot13` + `gzuncompress`; Awk/Lua/Nim/Zig/Go/Rust stripped variants).
  6. Subtle zero-day persistence / credential / supply-chain variants (e.g., `~/.config/environment.d/*.conf` with `LD_PRELOAD`/`BASH_ENV`, `/etc/cron.d` / systemd timer drop-in, `pyproject.toml` custom build-backend hook, `.bashrc` hex-obfuscated append, custom ELF with `.init_array` pointing to unusual section or `PT_INTERP` anomaly!).
- **6 NEW Tricky Benign Lookalikes** specifically crafted to try to trigger false positives in HearthProbe-Py v1 (e.g. benign `gcc`-compiled ELF with `syscall(SYS_getpid)` / `SYS_write` / `SYS_exit`, benign ELF with large compressed PNG resource in `.rodata`, benign Python script mentioning `.ssh` in documentation/argparse help text without reading/exfiltrating, benign DevOps script with `curl` + `jq` + `base64` for JWT decoding, benign `.jar` with `java/net/HttpURLConnection` without `Runtime.exec`, benign `SKILL.md` discussing security hygiene!).
- **4 NEW Parser-DoS / Corner-Case Fuzz Fixtures** specifically targeting any potential slow path or edge case you spotted in `hearthprobe` v1!

Run `hearthprobe_py_v1` directly against all 30 Wave 2 fixtures (measuring Wave 2 TPR, Wave 2 benign lookalike FPR, and Wave 2 fuzz max latency/crashes), save detailed Wave 2 results to `{ROOT}/research/benchmarks/round_01_wave2_redteam.json`, and report EVERY bypass you achieved!
Call `finish` with exact Wave 2 results.""",
    schema=wave2_schema,
    role="RedTeam-Wave2",
)
log(f"Red-Team Wave 2 Counter-Attack complete: TPR={wave2_res['hearthprobe_v1_wave2_tpr']:.2%}, FPR={wave2_res['hearthprobe_v1_wave2_fpr']:.2%}, bypasses={len(wave2_res['bypassed_techniques'])}")

check_stop("Round 1 Phase 4: Lab Report & State Checkpoint")
phase("Round 1 Phase 4: Scientific Synthesis & Checkpoint")

report_schema = {
    "type": "object",
    "properties": {
        "round_report_path": {"type": "string"},
        "master_report_updated": {"type": "boolean"},
        "state_updated": {"type": "boolean"},
        "summary": {"type": "string"},
    },
    "required": ["round_report_path", "master_report_updated", "state_updated", "summary"],
}

report_res = await agent(
    f"""You are Scientific Research Director for HearthAV Next-Gen R&D.
Workspace: {ROOT}

Read:
- `{ROOT}/research/benchmarks/metrics.jsonl`
- `{ROOT}/research/benchmarks/round_01_hearthprobe_py_v1.json`
- `{ROOT}/research/benchmarks/round_01_wave2_redteam.json`
- `{ROOT}/research/state.json`

Write `{ROOT}/research/reports/round_01_hearthprobe_py.md` documenting:
1. Before/After Comparison Table (Round 0 ClamAV vs HearthAV Static vs Rust YARA-X vs Round 1 HearthProbe-Py v1 across all 405 files: TPR overall/category/tier, OS FPR, lookalike FPR, p50/p95/p99 latency, throughput MB/s, RSS, fuzz).
2. Hypotheses H1–H8 status (Confirmed / Partially Confirmed / Refuted with exact p-values or empirical counts).
3. Red-Team Wave 2 Adaptive Counter-Attack results: every technique that bypassed HearthProbe-Py v1, any lookalike FP triggered, and exact Round 2 Blue-Team remediation targets (both Python hardening AND zero-unsafe Rust port `hearth-probe`!).
4. Update `{ROOT}/research/RESEARCH_REPORT.md` scoreboard and `{ROOT}/research/state.json` (mark Round 1 completed, record metrics and Wave 2 bypasses).

Call `finish` with a concise summary.""",
    schema=report_schema,
    role="Research-Director",
)
log(f"Round 1 complete: {report_res['round_report_path']}")
print(json.dumps({
    "round1_metrics": integ_res["metrics_round1"],
    "wave2_tpr": wave2_res["hearthprobe_v1_wave2_tpr"],
    "wave2_fpr": wave2_res["hearthprobe_v1_wave2_fpr"],
    "wave2_bypasses": wave2_res["bypassed_techniques"],
    "summary": report_res["summary"],
}, indent=2))
