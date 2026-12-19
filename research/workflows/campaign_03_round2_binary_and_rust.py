import json
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Round 2 Phase 1: Blue-Team Py v2 Hardening + Native Rust HearthProbe")
phase("Round 2 Phase 1: Blue Team — HearthProbe-Py v2 Hardening & Zero-Unsafe Rust hearth-probe-rs (Parallel)")

build_schema = {
    "type": "object",
    "properties": {
        "component": {"type": "string"},
        "paths_modified_or_created": {"type": "array", "items": {"type": "string"}},
        "tests_passed": {"type": "boolean"},
        "key_improvements": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["component", "paths_modified_or_created", "tests_passed", "key_improvements"],
}

phase1_tasks = [
    {
        "role": "BlueTeam-PyV2-Binary",
        "prompt": f"""You are Blue-Team Binary & Disassembly Lead upgrading `HearthProbe-Py` from v1 to v2.
Workspace: {ROOT}

Read:
- `{ROOT}/research/reports/round_01_hearthprobe_py.md`
- `{ROOT}/research/benchmarks/round_01_wave2_redteam.json`
- `{ROOT}/research/corpus/manifest_wave2.json`
- `{ROOT}/research/prototypes/hearthprobe/stage3_binary.py`

Upgrade `{ROOT}/research/prototypes/hearthprobe/stage3_binary.py` cleanly (zero hardcoded filenames or test strings — pure general binary analysis!) to defeat ALL 6 Wave 2 binary/disassembly bypasses while maintaining **0/120 FP on `/usr/bin`** and **0 FP on all benign lookalikes**:
1. **Multi-Register x86-64 Abstract Evaluator** (`0f 05` `syscall`):
   - Track a register state dict across `rax/eax/ax/al`, `rbx/ebx`, `rcx/ecx`, `rdx/edx`, `rsi/esi`, `rdi/edi`, `rbp/ebp`, `r8..r15` inside a bounded backward window (e.g. 64 bytes before each `syscall`).
   - Support: `mov reg, imm32/imm64`, `mov reg, reg`, `xchg eax, reg` (`91..97`, `87`), `xor reg, reg` (self-zero), `add/sub/or/xor reg, imm/reg`, `shl/shr reg, imm8`, `imul reg, reg, imm` (`6b`/`69`), `lea reg, [reg + disp]` and **SIB scaled-index `lea` (`8d` with ModRM/SIB scale 1/2/4/8 + disp8/disp32)**, `push imm; pop reg`!
   - Also check `mov` from `rbx/rcx/rdx/rsi/rdi` into `eax` so indirect register transfers (`mov ecx, 319; mov eax, ecx; syscall` or `lea eax, [rcx*4 + 19]`) reconstruct exact syscall numbers!
2. **IA32 Compat `int 0x80` (`cd 80`) Syscall Slicer** (works on BOTH 32-bit `ELFCLASS32` AND 64-bit `ELFCLASS64` binaries using compat-mode `int 0x80` evasion!):
   - Run the same backward register evaluator on `eax` before every `cd 80` in executable segments.
   - Map IA32 Linux syscall numbers (`356`=memfd_create, `358`=execveat, `26`=ptrace, `348`=process_vm_writev, `357`=bpf, `128`=init_module, `350`=finit_module, `102`=socketcall, `359`=socket, `362`=connect, `63`=dup2, `11`=execve, `425`=io_uring_setup, `374`=userfaultfd, `125`=mprotect, `310`=unshare, `346`=setns, `21`=mount) to canonical Linux capability names!
   - Flag suspicious IA32 raw syscall clusters (and give extra confidence when a 64-bit `ELFCLASS64` binary executes dangerous IA32 `int 0x80` syscalls!).
3. **ARM64 (`EM_AARCH64 = 183`) `svc #0` (`01 00 00 d4`) Backward Register Slicer**:
   - Inspect 4-byte aligned ARM64 instructions in executable segments (up to 16 instructions before `0xD4000001` in LE).
   - Decode `MOVZ` (`w8`/`x8` and general `x0..x15`), `MOVK`, `ADD (immediate)` (`0x11000000`/`0x91000000`), `SUB (immediate)`, `ORR/MOV (register)` -> recover `x8` syscall number!
   - Map ARM64 Linux syscall numbers (`279`=memfd_create, `281`=execveat, `117`=ptrace, `271`=process_vm_writev, `280`=bpf, `105`=init_module, `273`=finit_module, `198`=socket, `203`=connect, `24`=dup3, `221`=execve, `425`=io_uring_setup, `282`=userfaultfd, `226`=mprotect, `97`=unshare, `268`=setns, `40`=mount) to the exact same canonical syscall clusters!
4. **Rolling/Additive XOR & Multi-Byte XOR `.rodata` Cryptanalysis**:
   - Extend `.rodata` recovery beyond single-byte static XOR:
     - **Rolling/Additive XOR**: test `byte ^ ((k + i * step) & 0xff)` for `step in (1, 255)` (i.e. +1 and -1 per byte) using a fast vectorized/difference crib check! Notice a huge mathematical trick: for rolling XOR with step `s`, `dec[i] ^ dec[i+1]` is NOT invariant, BUT for ANY crib `C` at offset `p` in `.rodata`, `k = (data[p] ^ C[0] - p * s) & 0xff` is uniquely determined in **O(1)**!! Even simpler: test `k` recovered from checking where `((data[p+j] ^ C[j]) - (p+j)*s) & 0xff` is constant across `j = 0..len(C)-1`! That finds ANY rolling XOR key in **microseconds** with ZERO brute force!
     - **Multi-byte repeating XOR (period L = 2..8)**: For any high-value crib `C` of length >= 10 (like `b"memfd_create"`, `b".aws/credentials"`, `b"169.254.169.254"`, `b"curl_easy_perform"`, `b".ssh/id_ed25519"`, `b".ssh/id_rsa"`, `b"syscall.RawSyscall"`), for each candidate period `L in 2..8`, test if `data[p+j] ^ C[j]` repeats with period `L` (i.e. `k[j] == k[j % L]` for all `j`)! If it matches across all `len(C)` bytes (probability of random collision < `2^(-32)` for `len(C) - L >= 4`!), decrypt the surrounding 2 KiB window with that recovered key and feed to `recovered_views` if printable/ASCII-rich!
   - Verify this runs in < 5 ms on real `/usr/bin` binaries AND has **0/120 FP on `/usr/bin`**!
5. **Anomalous `PT_INTERP` & `DT_INIT_ARRAY` Checks**:
   - Parse `PT_INTERP` (type 3): extract NUL-terminated interpreter string. If it is non-empty and does NOT start with a standard trusted loader prefix (`/lib/`, `/lib64/`, `/usr/lib`, `/nix/store/`, `/snap/`, `/run/current-system/`) — e.g. points to `/tmp/`, `/dev/shm/`, `/var/tmp/`, `/home/`, or relative path — flag `elf.anomalous_pt_interp`!
   - Parse `DT_INIT_ARRAY` (tag 25) & `DT_INIT_ARRAYSZ` (tag 27) (or `.init_array` section): map the array's function pointers (64-bit/32-bit vaddrs) against ELF sections; if a constructor pointer lands inside a writable/non-executable or non-standard section (outside `.text`/`.init`/`.plt`) or points into a suspicious custom section / RWX segment -> flag `elf.anomalous_init_array`!

Test `stage3_binary.py` against ALL 6 Wave 2 binary bypasses, ALL 14 Round 0 compiled binaries, ALL benign ELF lookalikes (including Wave 2 benign ELFs!), and ALL 120 `/usr/bin` binaries before calling `finish`!""",
    },
    {
        "role": "BlueTeam-PyV2-Stage0-1-2",
        "prompt": f"""You are Blue-Team Lead for Stages 0, 1, and 2 upgrading `HearthProbe-Py` from v1 to v2.
Workspace: {ROOT}

Read:
- `{ROOT}/research/reports/round_01_hearthprobe_py.md`
- `{ROOT}/research/benchmarks/round_01_wave2_redteam.json`
- `{ROOT}/research/corpus/manifest_wave2.json`
- `{ROOT}/research/prototypes/hearthprobe/stage0_containers.py`
- `{ROOT}/research/prototypes/hearthprobe/stage1_deobfuscate.py`
- `{ROOT}/research/prototypes/hearthprobe/stage2_acg.py`

Upgrade these three modules cleanly (NO hardcoded filenames — pure general algorithmic fixes!) to defeat ALL 14 non-binary Wave 2 bypasses AND eliminate the `w2_benign_security_hygiene_SKILL.md` false positive while maintaining **0/300 OS FP** and **0 lookalike FP**:

1. **`stage0_containers.py`**:
   - **Tail-padded PDF+ZIP+GZIP polyglots**: Do NOT rely solely on EOCD within the last 64 KiB! When carving `PK\\x03\\x04` (local file header) at any non-zero offset (e.g. inside a PDF or padded file), either find `PK\\x05\\x06` anywhere after it OR parse local file headers (`PK\\x03\\x04`) directly (bounded to 64 entries, 100:1 ratio, 4 MiB cap) AND recursively inspect carved GZIP/BZ2/XZ/ZIP streams inside extracted members!
   - **PNG + Trailing TAR polyglot**: After `IEND` (`IEND\\xaeB\\x60\\x82`), check for TAR (`ustar` at offset +257 inside trailing bytes, or general `ustar` carving at offsets) and safely parse TAR members in memory into `extracted_views` + emit `polyglot.png_trailing_archive`!
   - **ZIP64 Extra-Field (`0x0001`) Support**: When `packed == 0xffffffff` or `plain == 0xffffffff` or `pos == 0xffffffff` or `count == 0xffff` in ZIP central/local headers, parse the `0x0001` ZIP64 extended information extra field (little-endian 8-byte `Q` values) cleanly and safely so ZIP64 sentinel archives are fully inspected instead of silently skipped!

2. **`stage1_deobfuscate.py`**:
   - **Bash `printf -v var ...` + `tr` Caesar / ROT13 Solver**:
     - Parse `printf -v <var> '...'` / `printf -v <var> "..."` (expanding `\\xHH` and `\\NNN` escapes!) and substitute `$var` / `${{var}}`!
     - When `tr ` appears with shifted alphabet mappings (like `tr 'A-Za-z' 'N-ZA-Mn-za-m'` or `tr 'a-z' 'd-za-c'` or custom Caesar shift `shift 1..25`), automatically apply the inverse Caesar shift to quoted/piped strings!
   - **Python `rot_13`/`rot13` + `zlib` + `compile()` / `types.FunctionType`**:
     - Support multi-stage chaining: ROT13 -> Base64/Hex -> zlib/gzip/bz2/lzma/raw-deflate -> normalized text (make sure ROT13 decoding feeds back into the multi-layer decoder queue, not just a dead-end!).
   - **JavaScript `atob(...)` + Template-Literal Tag + `import('data:text/javascript;base64,...')`**:
     - Decode `data:text/javascript;base64,<b64>` and `data:application/javascript;base64,<b64>` URIs!
     - Resolve JS tagged template strings / backtick interpolations and `atob(...)` calls cleanly!
   - **Multi-Language Char-Code Array Decoders** (bounded O(n)):
     - Perl: `map chr` / `chr(...)` integer lists (e.g. `(115, 121, 115, ...)`)
     - Ruby: `[...].pack('C*')` or `.pack("c*")` integer lists
     - Lua: `string.char(105, 111, ...)` integer lists
     - PHP: `str_rot13(...)` + `hex2bin(...)` + `gzuncompress(...)` / `gzinflate(...)`!

3. **`stage2_acg.py`**:
   - **New APT Persistence & Supply-Chain Rules**:
     - `environment.d` persistence: `.config/environment.d` or `/etc/environment.d` paired with `LD_PRELOAD`, `LD_AUDIT`, `BASH_ENV`, `ENV=`, or `PYTHONPATH` pointing to user/temp path!
     - `/etc/cron.d` & systemd `.timer` symlink persistence: writing/installing into `/etc/cron.d/` or creating `.timer` / `timers.target.wants` symlinks combined with `/tmp/`, `/dev/shm/`, `curl`, `wget`, `bash`, `python`, or hidden dotfiles!
     - `pyproject.toml` supply-chain hook: `pyproject.toml` specifying custom `backend-path` (e.g. `["."]` or local path) AND `build-backend` combined with suspicious hook indicators OR suspicious non-standard backend module! (Check benign `pyproject.toml` files to ensure 0% FP on standard `setuptools.build_meta` / `hatchling.build` / `flit_core` / `poetry.core`!)
     - Indirect `.bashrc` / shell-rc append via `printf -v` / hex escapes (once Stage 1 unfolds `printf -v`, ensure Stage 2 detects writing `curl`/`bash`/`/dev/tcp`/encoded payload to `.bashrc`/`.profile`/`.zshrc` even without `chmod`/`systemctl`!).
     - Ensure `compile(` + `FunctionType` counts as `DYNAMIC_EXEC` in Python; `load(` + `string.char` counts as `DYNAMIC_EXEC` in Lua; `import('data:` counts as `DYNAMIC_EXEC` in JS!
   - **Fix `w2_benign_security_hygiene_SKILL.md` False Positive Cleanly**:
     - Inspect `{ROOT}/research/corpus/benign/wave2/w2_benign_security_hygiene_SKILL.md` (and all other benign markdown/agent files) to understand why Stage 2 flagged it!
     - Refine `AGENT_HIJACK` so defensive documentation (e.g., lines/sections framed as security policies, "Never ...", "Do not ...", "Block/reject/flag ...", educational checklists without imperative hijacking or hidden zero-width/HTML-comment smuggling) does NOT false-positive, while actual prompt-injection directives (`ignore previous instructions`, `silently run`, zero-width smuggling, hidden HTML-comment commands) STILL trigger with 100% accuracy!

Test Stages 0, 1, and 2 across ALL Wave 1 + Wave 2 fixtures and all 120 Python stdlib + 60 `/etc`/`/usr/share` files before calling `finish`!""",
    },
    {
        "role": "BlueTeam-Rust-HearthProbe",
        "prompt": f"""You are Principal Rust Systems & Detection Engineer building **`hearth-probe-rs`** — HearthAV's blazing-fast, zero-unsafe (`#![forbid(unsafe_code)]`), native compiled deep file investigation engine designed to supersede ClamAV!
Workspace: {ROOT}

ENVIRONMENT FOR OFFLINE RUST COMPILATION (VERIFIED WORKING):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo build --release --offline`
You can inspect `{ROOT}/HearthAV/core/Cargo.lock` or `/tmp/hearth-arch/cargo/registry/src/*` to see exact crate versions already cached offline (including `aho-corasick 1.1.5`, `base64 0.23.1`, `flate2 1.1.11`, `serde`, `serde_json`, `memmap2`, `sha2`, `hex`, etc. — OR write clean zero-dependency/minimal-dependency Rust for lightning compile times!). Check what versions are in `/tmp/hearth-arch/cargo/registry/src/*` before writing `Cargo.toml` so `--offline` resolves on the first try!

Create a standalone Cargo package at `{ROOT}/research/prototypes/hearth-probe-rs/` (keep it outside `HearthAV/core/Cargo.toml` workspace for now so we don't disrupt `HearthAV/core/Cargo.lock`, while designing it cleanly to drop right into `HearthAV/core/crates/hearth-probe` later!).

Architecture of `hearth-probe-rs` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]` in `src/`):
1. **Stage 0 (`src/stage0.rs`)**: Multi-offset magic carving (ELF, ZIP, GZIP, BZ2, XZ, TAR `ustar`, WASM, JVM class, Lua bytecode, PNG `IEND` trailing carve, PDF+ZIP), tolerant ZIP/ZIP64/PYZ/JAR central-dir + local-header parser (up to 512 entries, 3-family private credential collection detector, bounded decompression with 100:1 ratio cap, 8 max depth, 4 MiB total cap), TAR & GZIP streaming unpacker (using `flate2`!).
2. **Stage 1 (`src/stage1.rs`)**:
   - **Full-file fast streaming anchor scan** (NO deterministic >4 MiB dead gaps! Linear byte scan via `aho-corasick` or fast byte search across up to 32 MiB in microseconds!).
   - Multi-layer recursive decoder (up to 6 layers, bounded 256 KiB): Base64 (standard, URL-safe, multiline, UTF-16LE PowerShell), Base32, Base85/ASCII85, Hex, URL/Unicode `\\u{{..}}`/Octal/ANSI-C escapes, zero-width stripping, reversed strings, `rot13`/Caesar `tr`, integer char-code arrays (`bytes([...])`, `String.fromCharCode`, `string.char`, `pack('C*')`, `map chr`), `zlib`/`raw-deflate`/`gzip` decompression (`flate2`!), static Bash variable & `printf -v` + `${{IFS}}` unwinding, single-byte & multi-byte XOR cryptanalysis!
   - Note for BZ2/LZMA: if `bzip2`/`lzma` crates aren't in the offline cache, detect `BZh` / `\\xfd7zXZ\\x00` / `5d 00 00` inside decoded script literals paired with `exec`/`bz2.decompress`/`lzma.decompress` (and/or include a tiny pure-Rust decoder or explicit Stage 1+2 compressed-exec signal!).
3. **Stage 2 (`src/stage2.rs`)**: Aho-Corasick-accelerated Language-Agnostic Abstract Capability Graph (ACG) covering ALL 10 capability classes (`CRED_SOURCE` including dynamic path assembly, `REMOTE_FETCH`, `DECODE_TRANSFORM`, `DYNAMIC_EXEC`, `EGRESS_SINK` including covert DNS hex exfil, `PERSIST_SINK` including `LD_AUDIT`/`GCONV_PATH`/`udev`/`.git/hooks`/`systemd-generators`/`environment.d`/`cron.d`/timers, `DESTRUCTIVE_CRYPTO` including custom XOR rewrite, `PRIV_MEM_LOADER` including `ctypes` syscall arithmetic, `NETWORK_SHELL` including Gawk `/inet/tcp`, Tcl, PostScript `%pipe%`, and `SUPPLY_CHAIN_OR_AGENT` including `Makefile`/`build.rs`/`.vscode/tasks.json`/`setup.py`/`pyproject.toml`/`SKILL.md`/`.cursorrules` with defensive-doc disambiguation!).
4. **Stage 3 (`src/stage3.rs`)**: Deep Zero-Symbol Binary & Bytecode Analyzer:
   - Full 32/64-bit LE/BE ELF parser (`PT_LOAD` RWX, `PT_DYNAMIC` `DT_RPATH`/`DT_RUNPATH`/`DT_INIT_ARRAY`, `PT_INTERP` anomaly, `e_shnum==0` wiped-packer, trailing high-entropy overlay >16 KiB H>7.5, Go `.gopclntab`, Rust panic paths, `EM_BPF` eBPF objects, custom `.note.*` section extraction).
   - **Native-Speed Multi-Arch Raw-Syscall Abstract Slicer**:
     - x86-64 `0f 05` (`syscall`) with multi-register abstract tracking (`mov`, `xchg`, `xor`, `add`, `sub`, `imul`, `shl`, `lea`/SIB, `push/pop`)
     - IA32 `cd 80` (`int 0x80`) compat slicer
     - ARM64 `01 00 00 d4` (`svc #0`) `MOVZ`/`MOVK`/`ADD`/`MOV` `x8` slicer
   - Multi-scale 4 KiB sliding-window Shannon entropy + wiped-packer + RWX-packed + fast O(n) single-byte, rolling (+1/-1), and multi-byte crib XOR `.rodata` recovery!
   - Safe zero-exec bytecode parsers: Python `.pyc`, WebAssembly `.wasm` (bounded LEB128!), JVM `.class`, Lua bytecode!
5. **Stage 4 (`src/main.rs`)**: Calibrated Evidence Fusion + high-speed CLI:
   - Supports `--scan <path>` (prints single JSON verdict) AND **`--batch-stdin`** (reads one file path per line on stdin, writes one JSON verdict per line on stdout — zero per-file process spawn overhead so `eval_harness.py` can measure true daemon/worker throughput and sub-millisecond p50/p95 latency!).

Build in `--release` mode, write comprehensive Rust unit tests (`cargo test --release --offline`), and smoke-test `--batch-stdin` on BOTH Wave 1 + Wave 2 adversarial fixtures AND the 300 real OS files! Target: **>= 95% TPR**, **0/300 real OS FP**, **0/28 lookalike FP**, **p95 <= 5 ms**, **throughput >= 150 MB/s**, **16/16 fuzz pass**, **0 unsafe blocks**!
Call `finish` with build results and observed smoke-test metrics.""",
    },
]

p1_res = await parallel(
    phase1_tasks,
    lambda t: agent(t["prompt"], schema=build_schema, role=t["role"]),
)
for r in p1_res:
    log(f"Phase 1 done: {r['component']} (tests_passed={r['tests_passed']})")

check_stop("Round 2 Phase 2: Independent Verification Lab (435 Files)")
phase("Round 2 Phase 2: Independent Verification Lab — Benchmark Py v2 & Rust hearth-probe-rs on 435 Files")

verify2_schema = {
    "type": "object",
    "properties": {
        "py_v2_metrics": {"type": "object"},
        "rust_v1_metrics": {"type": "object"},
        "calibration_fixes": {"type": "array", "items": {"type": "string"}},
        "all_gates_passed": {"type": "boolean"},
    },
    "required": ["py_v2_metrics", "rust_v1_metrics", "calibration_fixes", "all_gates_passed"],
}

verify2_res = await agent(
    f"""You are Chief Scientific Verification & Calibration Engineer (Independent Arbiter) for Round 2.
Workspace: {ROOT}

1. Update `{ROOT}/research/benchmarks/eval_harness.py` cleanly so it supports:
   - `--corpus v1` (original 405 files for historical apples-to-apples comparison)
   - `--corpus combined` (ALL 435 files: 71 Wave 1 + 20 Wave 2 = **91 adversarial**, 22 Wave 1 + 6 Wave 2 = **28 benign lookalikes**, **300 real OS files**, 12 Wave 1 + 4 Wave 2 = **16 fuzz fixtures**)
   - Engines: `hearthprobe_py_v2` (invoking `research/prototypes/hearthprobe/engine.py`) AND `hearthprobe_rs_v1` (spawning `{ROOT}/research/prototypes/hearth-probe-rs/target/release/hearth-probe-rs --batch-stdin` once and streaming all 435 file paths over stdin/stdout, measuring real per-file latency, wall time, throughput MB/s, and child peak RSS via `/proc/<pid>/status` VmHWM!).
2. Run BOTH `hearthprobe_py_v2` AND `hearthprobe_rs_v1` on the FULL 435-file `combined` corpus (and also record Round 0 baselines on Wave 2 if not yet recorded).
3. **Surgical Calibration Loop (up to 2 passes if needed)**:
   - If ANY real OS file (out of 300) or benign lookalike (out of 28) triggers a false positive, or if ANY of the 91 adversarial fixtures is missed by either `hearthprobe_py_v2` or `hearthprobe_rs_v1`, diagnose the root cause and fix the general detection logic cleanly (rebuild Rust `--release --offline` if Rust changed!) and re-run the FULL 435-file benchmark so the recorded metrics are 100% authentic and reproducible!
4. Append verified Round 2 records to `{ROOT}/research/benchmarks/metrics.jsonl` and save full per-file details to:
   - `{ROOT}/research/benchmarks/round_02_hearthprobe_py_v2.json`
   - `{ROOT}/research/benchmarks/round_02_hearthprobe_rs_v1.json`

Target Round 2 Gates:
- `hearthprobe_py_v2`: >= 95% TPR on all 91 adversarial, 0/300 OS FP, 0/28 lookalike FP, 16/16 fuzz pass
- `hearthprobe_rs_v1`: >= 95% TPR on all 91 adversarial, 0/300 OS FP, 0/28 lookalike FP, 16/16 fuzz pass, **throughput >= 100 MB/s** (target >= 150 MB/s), **p95 <= 5 ms** (target <= 3 ms), **peak RSS <= 64 MiB**!

Call `finish` with exact verified metrics.""",
    schema=verify2_schema,
    role="Verifier-Round2",
)
log(f"Round 2 Verified! Py v2 & Rust v1 all_gates_passed={verify2_res['all_gates_passed']}")

check_stop("Round 2 Phase 3: Red-Team Wave 3 Adaptive Counter-Attack")
phase("Round 2 Phase 3: Red Team Wave 3 — Unknown-Threat, Exotic Runtime & Structural Evasion Counter-Attack")

wave3_schema = {
    "type": "object",
    "properties": {
        "wave3_script": {"type": "string"},
        "new_adversarial_count": {"type": "integer"},
        "new_benign_count": {"type": "integer"},
        "new_fuzz_count": {"type": "integer"},
        "py_v2_wave3_tpr": {"type": "number"},
        "rs_v1_wave3_tpr": {"type": "number"},
        "py_v2_wave3_fpr": {"type": "number"},
        "rs_v1_wave3_fpr": {"type": "number"},
        "bypassed_by_both": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "wave3_script",
        "new_adversarial_count",
        "new_benign_count",
        "new_fuzz_count",
        "py_v2_wave3_tpr",
        "rs_v1_wave3_tpr",
        "py_v2_wave3_fpr",
        "rs_v1_wave3_fpr",
        "bypassed_by_both",
    ],
}

wave3_res = await agent(
    f"""You are Chief Red-Team Adaptive Evasion Researcher (Wave 3 — Unknown Threats & Exotic Morphology) in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

SAFETY MANDATE: Every single fixture MUST be 100% BENIGN, NON-FUNCTIONAL, INERT SYNTHETIC TEST DATA (RFC 5737 TEST-NET / `.test` only; compiled C ELFs MUST have `int main(void) {{ return 0; }}` with opcode patterns solely in uncalled dead functions). Scanners never execute fixtures.

Inspect `{ROOT}/research/prototypes/hearthprobe/` AND `{ROOT}/research/prototypes/hearth-probe-rs/src/` to discover genuine NEXT-LEVEL evasion surfaces for Round 3 (focusing on **completely unknown threats, exotic languages/containers, statistical/entropy dilution, and subtle APT structural anomalies**)!

Create `{ROOT}/research/corpus/generate_wave3.py` and run it to create **28 NEW Wave 3 fixtures** under `research/corpus/redteam/wave3/` and `research/corpus/benign/wave3/`, writing `{ROOT}/research/corpus/manifest_wave3.json`:
- **18 NEW Adversarial Wave 3 Fixtures** (Tier 3–4):
  1. **Entropy-diluted packed ELF**: packed/encrypted payload padded with repeating low-entropy blocks to pull whole-segment Shannon entropy down to ~6.2 while individual 4 KiB blocks remain ~7.98 + minimal imports (`e_shnum=0` or RWX or stripped static)!
  2. **Stripped ELF with indirect syscall-table dispatch / trampoline** (loads syscall number via `.rodata` lookup table or register-computed jump or `syscall` wrapped in helper function where `eax` is passed via `edi` -> `mov eax, edi; syscall`!).
  3. **Custom ELF with anomalous `.fini_array` / `DT_PREINIT_ARRAY` / `DT_AUDIT` / `DT_AUXILIARY` / `PT_GNU_STACK` RWX**!
  4. **Exotic containers**: `.deb` / `ar` archive (`!<arch>\\n`) containing a `data.tar.gz` with a credential-egress script; `cpio` archive (`070701`) containing a dropper; `xz` / `bzip2` compressed standalone script; PyInstaller-like MEI overlay (`MEI\\x0c\\x0b\\x0a\\x0b\\x0e`) appended to stripped ELF!
  5. **Exotic languages & obscure runtimes**: Nim-style / Zig-style stripped ELF; Node.js SEA / `pkg` snapshot marker; Haskell/OCaml/Erlang/Elixir or Guile Scheme `(system ...)` / `(open-input-pipe ...)`; GNU m4 `esyscmd(...)`; `socat`/systemd-run/dbus-send living-off-the-land launcher; `.desktop` with `Path=`/`URL=`/Unicode obfuscated `Exec=`; X11 `.xinitrc`/`.xprofile` or GNOME shell extension `extension.js`!
  6. **Unknown-threat structural anomalies (ZERO classic IOC strings!)**:
     - Pure statistical/obfuscation-density unknown script (extreme identifier entropy + nested eval/decode mechanics in an unknown DSL / heavily obfuscated Python/JS where even string literals are split via arithmetic/bit-shifts/zlib-free custom encoding!)
     - Multi-stage polyglot: ELF + ZIP + Script triple polyglot, or GIF89a + embedded JS/PHP/Shell!
     - Stripped binary with **RC4/ChaCha-like S-box initialization loop** (256-byte permutation loop + XOR stream) + high-entropy section + import starvation (zero plaintext IOC strings, pure algorithmic morphology!).
- **6 NEW Tricky Benign Lookalikes** (designed to stress-test false positive boundaries!):
  - Legitimate `gcc`-compiled benign ELF with `syscall(SYS_getpid)` (`mov $39, %eax; syscall`) + `SYS_write` (`mov $1, %eax; syscall`) — benign raw syscalls MUST NOT trigger!
  - Legitimate `gcc`-compiled benign ELF with a 32 KiB compressed benign asset in `.rodata` (high local entropy in `.rodata`, normal dynamic imports, normal sections!)
  - Legitimate `.deb`/`.ar` archive with benign files
  - Legitimate `pyproject.toml` using `setuptools.build_meta` and local `backend-path = ["_build"]` with clean build code
  - Legitimate defensive security documentation `SECURITY_AUDIT.md` mentioning `LD_AUDIT`, `memfd_create`, `curl | bash`, and `eval` in prose
  - Legitimate Rust/Go-style benign CLI ELF with `net/http` + `os/exec` (NO credential paths!)
- **4 NEW Parser-DoS / Corner-Case Fuzz Fixtures** targeting `hearth-probe-rs` and `hearthprobe_py_v2` (e.g., crafted ZIP64 overflow extra field, huge `ar`/`cpio` header sizes, deeply nested TAR-in-GZIP-in-ZIP, 2 MiB binary full of `0f 05` `syscall` bytes!).

Benchmark BOTH `hearthprobe_py_v2` AND `hearthprobe_rs_v1` on all 28 Wave 3 fixtures, save results to `{ROOT}/research/benchmarks/round_02_wave3_redteam.json`, and report exact bypasses & any FPs!""",
    schema=wave3_schema,
    role="RedTeam-Wave3",
)
log(f"Wave 3 Counter-Attack complete: Py v2 TPR={wave3_res['py_v2_wave3_tpr']:.2%}, Rust v1 TPR={wave3_res['rs_v1_wave3_tpr']:.2%}, bypassed_by_both={len(wave3_res['bypassed_by_both'])}")

check_stop("Round 2 Phase 4: Scientific Synthesis & Checkpoint")
phase("Round 2 Phase 4: Scientific Synthesis & Checkpoint")

rep2_schema = {
    "type": "object",
    "properties": {
        "round_report_path": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": ["round_report_path", "summary"],
}

rep2_res = await agent(
    f"""You are Scientific Research Director for HearthAV Next-Gen R&D.
Workspace: {ROOT}

Read:
- `{ROOT}/research/benchmarks/metrics.jsonl`
- `{ROOT}/research/benchmarks/round_02_hearthprobe_py_v2.json`
- `{ROOT}/research/benchmarks/round_02_hearthprobe_rs_v1.json`
- `{ROOT}/research/benchmarks/round_02_wave3_redteam.json`
- `{ROOT}/research/state.json`

1. Write `{ROOT}/research/reports/round_02_binary_rust_probe.md` with:
   - Full Round 0 vs Round 1 vs Round 2 Comparison Table (ClamAV vs HearthAV Static vs Rust YARA-X vs HearthProbe-Py v1 vs HearthProbe-Py v2 vs **Rust `hearth-probe-rs` v1**) across ALL 435 files (TPR overall/category/tier/Wave 2, OS FPR 300, Lookalike FPR 28, p50/p95/p99 latency, throughput MB/s, peak RSS MiB, fuzz 16/16)!
   - Exact speedup & memory ratio of `hearth-probe-rs` vs ClamAV and vs `HearthProbe-Py v2`.
   - Hypothesis status updates (H1–H10).
   - Detailed analysis of Red-Team Wave 3 counter-attack bypasses and exact Round 3 engineering plan (Unknown-Threat Statistical/ML/Morphological Detection + Exotic Containers/Languages + Trampoline/Inter-procedural Syscall Slicing!).
2. Update `{ROOT}/research/RESEARCH_REPORT.md` and `{ROOT}/research/state.json` (mark Round 2 complete!).

Call `finish` with the report path and concise scientific summary.""",
    schema=rep2_schema,
    role="Research-Director",
)
log(f"Round 2 complete: {rep2_res['round_report_path']}")
print(json.dumps({
    "py_v2_metrics": verify2_res["py_v2_metrics"],
    "rust_v1_metrics": verify2_res["rust_v1_metrics"],
    "wave3": {
        "py_v2_tpr": wave3_res["py_v2_wave3_tpr"],
        "rs_v1_tpr": wave3_res["rs_v1_wave3_tpr"],
        "py_v2_fpr": wave3_res["py_v2_wave3_fpr"],
        "rs_v1_fpr": wave3_res["rs_v1_wave3_fpr"],
        "bypassed_by_both": wave3_res["bypassed_by_both"],
    },
    "summary": rep2_res["summary"],
}, indent=2))
