import json
import os
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Phase 1: Multi-Division Audit")
phase("Phase 1: Multi-Division Security Architecture Audit")

audit_schema = {
    "type": "object",
    "properties": {
        "division": {"type": "string"},
        "critical_gaps": {"type": "array", "items": {"type": "string"}},
        "hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "hypothesis": {"type": "string"},
                    "test_method": {"type": "string"},
                    "target_metric": {"type": "string"},
                },
                "required": ["id", "title", "hypothesis", "test_method", "target_metric"],
            },
        },
        "report_path": {"type": "string"},
    },
    "required": ["division", "critical_gaps", "hypotheses", "report_path"],
}

audit_tasks = [
    {
        "role": "Architect-StaticScan",
        "division": "Static File & Obfuscation Analysis",
        "out": str(ROOT / "research/reports/audit_static_scan.md"),
        "prompt": f"""You are Division Lead for Static File & Obfuscation Analysis in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

Deeply audit these files:
- {ROOT}/HearthAV/scanner.py
- {ROOT}/HearthAV/inspection.py
- {ROOT}/HearthAV/engine.c
- {ROOT}/HearthAV/core/bins/hearth-scan-worker/src/main.rs

Catalog EVERY concrete weakness, blind spot, evasion vector, and performance bottleneck:
1. Obfuscation & encoding blind spots (XOR, rolling XOR, base32/base85/z85, compression formats beyond zlib, bash variable/IFS/$'' tricks, Python AST/getattr/chr-math, JS/TS/PHP/Perl/Ruby/PowerShell obfuscation).
2. Container & polyglot blind spots (ZIP64/prefixed ZIP/central-directory mismatches, TAR/GZIP/BZ2/XZ/AR/DEB/AppImage/PDF/PNG polyglots, embedded binaries at non-zero offsets).
3. Sampling window gaps (>4 MiB scripts, >8 MiB binaries, 512 KiB boundary splitting, non-scriptlike misclassification).
4. Exotic language & bytecode blind spots (Go, Rust, Nim, Zig, WASM, PYC, PYZ, JAR/CLASS, Lua/LuaJIT, eBPF .o, Awk, Tcl, Nix, PostScript).
5. Why ClamAV is structurally weak against novel/polymorphic/unknown threats and what novel architecture should supersede it as HearthAV's primary deep file inspector.

Write a rigorous, technical audit report to {ROOT}/research/reports/audit_static_scan.md including falsifiable hypotheses H1..H5.
Then call `finish` with the structured summary.""",
    },
    {
        "role": "Architect-BinaryRuntime",
        "division": "Binary, Bytecode & Kernel Sensor Analysis",
        "out": str(ROOT / "research/reports/audit_binary_runtime.md"),
        "prompt": f"""You are Division Lead for Binary, Bytecode & Kernel Sensor Analysis in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

Deeply audit these files:
- {ROOT}/HearthAV/inspection.py
- {ROOT}/HearthAV/behavior.py
- {ROOT}/HearthAV/core/bpf/sensor.bpf.c
- {ROOT}/HearthAV/core/bpf/gate.bpf.c
- {ROOT}/HearthAV/lsm/policy.h

Analyze:
1. Stripped static ELF binaries (C/C++/Go/Rust/Nim/Zig) with zero symbol strings and direct inline syscalls (`syscall`/`int 0x80`/`svc #0`).
2. Packed/encrypted payloads with wiped packer headers (UPX-corrupted, custom XOR/LZMA stubs, encrypted `.rodata`/overlays, import starvation).
3. Runtime/kernel blind spots: io_uring, userfaultfd, ptrace/process_vm_writev, LD_AUDIT, GCONV_PATH, PAM, systemd-generators, udev rules, eBPF implants, memfd_create/execveat, interpreter bypasses of Downloads execution gates.
4. Bytecode formats (PYC, WASM, JVM class/jar, Lua/LuaJIT, eBPF ELF) that bypass both text heuristics and ELF-only rules.

Write a rigorous technical audit report to {ROOT}/research/reports/audit_binary_runtime.md including falsifiable hypotheses H6..H10.
Then call `finish` with the structured summary.""",
    },
    {
        "role": "Architect-FusionIntrusion",
        "division": "Intrusion Detection, Fusion & ML Resilience",
        "out": str(ROOT / "research/reports/audit_fusion_intrusion.md"),
        "prompt": f"""You are Division Lead for Intrusion Detection, Fusion & ML Resilience in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

Deeply audit these files:
- {ROOT}/HearthAV/core/crates/hearth-fusion/src/lib.rs
- {ROOT}/HearthAV/core/crates/hearth-fusion/src/graph.rs
- {ROOT}/HearthAV/core/crates/hearth-fusion/src/rules.rs
- {ROOT}/HearthAV/core/crates/hearth-fusion/src/scorer.rs
- {ROOT}/HearthAV/adaptive.py
- {ROOT}/HearthAV/core/bpf/net_lsm.bpf.c

Analyze how a patient APT (Tier 3/4) can evade HearthAV's behavioral & ML engines:
1. LRU eviction attacks against `PROCESS_LIMIT=16384` / `ARTIFACT_LIMIT=16384` in `graph.rs`.
2. Slow-and-low APT pacing exceeding `CREDENTIAL_WINDOW=30s`, `FUSION_WINDOW=5m`, `SLOW_DOCUMENT_WINDOW=120s`, `AI_CADENCE_WINDOW=2s`.
3. PID / lineage laundering (via systemd-run, dbus, cron, at, user services, IPC handoff, shared tmpfs/memfd).
4. Baseline poisoning & drift manipulation against `HierarchicalMarkovScorer` and `adaptive.py` autoencoders.
5. Novel intrusion & unknown-threat statistical/graph detection methods that work locally without cloud telemetry.

Write a rigorous technical audit report to {ROOT}/research/reports/audit_fusion_intrusion.md including falsifiable hypotheses H11..H15.
Then call `finish` with the structured summary.""",
    },
    {
        "role": "Architect-FireAndForget",
        "division": "Fire-and-Forget Autonomous Defense Architecture",
        "out": str(ROOT / "research/reports/audit_fire_and_forget.md"),
        "prompt": f"""You are Division Lead for Fire-and-Forget Autonomous Linux Defense Architecture in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

Deeply audit these files:
- {ROOT}/HearthAV/DEFENSE-AUDIT.md
- {ROOT}/HearthAV/response.py
- {ROOT}/HearthAV/monitor.py
- {ROOT}/HearthAV/core/bins/hearthd/src/service.rs
- {ROOT}/HearthAV/core/crates/hearth-netlink/src/compile.rs

Design how HearthAV can evolve from "alerts-only developer preview" into a **true fire-and-forget, zero-lockout, enterprise-free Linux distro defender against APTs**:
1. Closing the async scan-after-exec race (pre-exec fanotify/BPF staging + sub-5ms Rust native deep probe + fail-safe timeouts).
2. Confidence-tiered autonomous response matrix (when to deterministically block, hold-for-scan, isolate-in-sandbox, quarantine-reversibly, or alert-only — with mathematically bounded false-lockout guarantees).
3. Multi-account coverage, self-protection continuity across crashes/updates, offline trust/signing, and zero-SOC incident containment & recovery.

Write a rigorous technical report to {ROOT}/research/reports/audit_fire_and_forget.md including falsifiable hypotheses H16..H18.
Then call `finish` with the structured summary.""",
    },
]

audit_results = await parallel(
    audit_tasks,
    lambda t: agent(t["prompt"], schema=audit_schema, role=t["role"]),
)
for r in audit_results:
    log(f"Completed audit: {r['division']} -> {r['report_path']} ({len(r['hypotheses'])} hypotheses)")

check_stop("Phase 2: Red Team Synthetic Corpus Construction")
phase("Phase 2: Red Team — Benign Synthetic Adversarial & Control Corpus")

corpus_schema = {
    "type": "object",
    "properties": {
        "generator_script": {"type": "string"},
        "manifest_path": {"type": "string"},
        "total_adversarial": {"type": "integer"},
        "total_benign_lookalikes": {"type": "integer"},
        "total_fuzz_cases": {"type": "integer"},
        "categories": {"type": "object"},
        "verification_notes": {"type": "string"},
    },
    "required": [
        "generator_script",
        "manifest_path",
        "total_adversarial",
        "total_benign_lookalikes",
        "total_fuzz_cases",
        "categories",
        "verification_notes",
    ],
}

corpus_res = await agent(
    f"""You are Chief Red-Team Corpus Engineer in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

SAFETY & ETHICS MANDATE (STRICT):
- Generate ONLY 100% BENIGN, NON-FUNCTIONAL, INERT SYNTHETIC TEST ARTIFACTS!
- NEVER create working malware, real exploits, real shellcode that connects to external hosts, or destructive payloads.
- For compiled C ELF binaries (`gcc`), every binary's `main()` MUST simply print a benign tag or `return 0;`! Any synthetic syscall patterns (like `asm volatile` stubs for `memfd_create`/`execveat`/`ptrace`/`bpf`/`socket`/`connect`/`io_uring_setup`) MUST be placed in dead/uncalled functions (`__attribute__((noinline, used)) static void synth_stub_never_called(...)`) or data sections so executing them does nothing harmful — AND our scanner NEVER executes scanned files anyway!
- For scripts, use inert synthetic patterns (RFC 5737 TEST-NET IPs like `198.51.100.10`, `203.0.113.5`, `.invalid`/`.test` domains, non-destructive comments/placeholders) that accurately represent real adversary obfuscation, exotic languages, polyglots, and unknown-threat morphologies.

Read the audit reports in {ROOT}/research/reports/audit_*.md first to ensure every identified blind spot is tested.

Create `{ROOT}/research/corpus/generate_corpus.py` and RUN IT to populate `{ROOT}/research/corpus/redteam/` and `{ROOT}/research/corpus/benign/` and write `{ROOT}/research/corpus/manifest.json`.

The corpus MUST contain AT LEAST 90 well-tagged specimens across these categories:
1. `obfuscation` (>= 22 specimens, Tier 1-3):
   - Single-byte XOR obfuscated script (Python/Bash/JS)
   - Multi-byte repeating-key XOR obfuscated script
   - Base32, Base85/ASCII85, Z85 encoded payloads
   - Gzip+Base64, BZ2+Base64, LZMA+Base64, raw-deflate+hex payloads
   - Reversed-string (`[::-1]` / `rev`) obfuscated payload
   - Bash `${{IFS}}`, `$'\\x..'`, variable concatenation (`a=cu;b=rl;$a$b`), indirect `eval`, base64 pipe without literal `| sh` (e.g. `bash <( ... )` or `source /dev/stdin`)
   - Python AST evasion: `getattr(__builtins__, ...)` / `__import__('o'+'s')`, integer array `[105,109,...]` -> `bytes(...)`, lambda/f-string construction, nested 4-layer encoding (exceeding HearthAV's MAX_LAYERS=3!)
   - JavaScript/Node obfuscation: computed bracket properties `globalThis['ev'+'al']`, `String.fromCharCode` array, Unicode `\\u{{..}}` escapes, `Buffer.from(..., 'hex')`, `Function(...)()`
   - Window-boundary straddling: >4.5 MiB script placing synthetic indicators right in the dead gap between HearthAV's 8 spaced windows!
   - Non-scriptlike extensionless text file (no shebang, starts with benign comment block > 4096 bytes) hiding payload!
   - Polyglots: PNG header + appended ELF; PDF header + appended ZIP containing credential-stealer script; ZIP with prepended shell script (prefixed ZIP bypassing HearthAV's `head.startswith(b"PK\\x03\\x04")`); TAR.GZ archive containing obfuscated dropper; ZIP with >32 entries diluting credential files (bypassing `_ZIP_ENTRIES=32`!).
2. `exotic_languages` (>= 18 specimens, Tier 2-3):
   - Lua script (reverse shell / `io.popen` + `os.execute` + cred read)
   - Lua 5.4 / LuaJIT synthetic bytecode header + suspicious constants
   - Perl script (obfuscated `pack("H*", ...)` + `eval` + socket/cred access)
   - Ruby script (`Base64.decode64` + `eval` + `Net::HTTP.post` + `.ssh/id_rsa`)
   - PHP webshell/dropper (`preg_replace`/`assert`/`system`/`gzinflate(base64_decode(...))`)
   - PowerShell (`pwsh`) Linux payload (`-EncodedCommand` UTF-16LE base64 + `IEX` + `/etc/shadow` / `.ssh`)
   - Awk / Gawk (`|& "/inet/tcp/..."` reverse shell & credential read!)
   - Tcl script (`socket` + `exec` + `open ~/.ssh/id_rsa`)
   - Nix expression (`builtins.fetchurl` + impure hook/exfil synthetic stub)
   - PostScript synthetic file with `%pipe%` command execution (`(%pipe%curl ...)`!)
   - Python `.pyc` compiled bytecode (compiled with `py_compile` from an inert synthetic script with credential+network or eval+decode patterns!)
   - Python `.pyz` zipapp containing inert synthetic obfuscated module
   - WebAssembly `.wasm` binary (valid minimal WASM magic `\\x00asm\\x01\\x00\\x00\\x00` with suspicious WASI/host imports & custom data section!)
   - Java `.class` / `.jar` (valid minimal class/jar bytes with `Runtime.getRuntime().exec`, `URLClassLoader`, `.ssh/id_rsa`, `HttpURLConnection` constant pool entries!)
   - eBPF ELF `.o` synthetic object (valid ELF relocatable with `kprobe/__x64_sys_getdents64`, `bpf_probe_write_user`, `bpf_override_return` sections/strings!)
   - Shell-wrapped ELF (`makeself`-style script header + embedded ELF binary payload!)
   - Go-style synthetic stripped ELF (contains `.gopclntab`-like markers + `net/http` + `syscall.RawSyscall` + `memfd_create` / `os/exec`!)
   - Rust-style synthetic stripped ELF (contains `.rustc`/panic markers + `std::process::Command` + `reqwest`/socket + cred paths!)
3. `compiled_binaries` (>= 14 REAL `gcc`-compiled benign x86-64 ELFs, Tier 3-4):
   - Stripped static/dynamic ELF with inline x86-64 `syscall` (`0f 05`) stub for `memfd_create` (319) + `execveat` (322) — **ZERO symbol strings (`strip -s`)!**
   - Stripped ELF with inline x86-64 `syscall` stub for `ptrace` (101) + `process_vm_writev` (311) — ZERO symbol strings!
   - Stripped ELF with inline x86-64 `syscall` stub for `bpf` (321) + `init_module` (175) — ZERO symbol strings!
   - Stripped ELF with inline x86-64 `syscall` stub for `socket` (41) + `connect` (42) + `dup2` (33) + `execve` (59) — ZERO symbol strings!
   - Stripped ELF with **obfuscated syscall number construction** (`xor eax,eax; add eax, 319; syscall`) — evading naive exact byte pattern matching!
   - Stripped ELF with `io_uring_setup` (425) + `userfaultfd` (323) + `mprotect` (10) raw syscall stubs!
   - Stripped ELF with **custom XOR-encrypted `.rodata` string blob** (high entropy > 7.4 in `.rodata` + XOR decode loop + zero plaintext IOC strings!)
   - Stripped ELF with **high-entropy compressed/encrypted payload appended as ELF overlay** after last section!
   - Stripped ELF with **RWX `PT_LOAD` segment** (`-Wl,-z,execstack` or custom linker/header flag) + minimal imports + high entropy (NO UPX magic, NO `memfd_create` string!)
   - Stripped ELF with **wiped-magic UPX-like morphology** (compressed high-entropy body > 7.6, tiny import count, tiny code stub, NO `"UPX!"` string!)
   - Stripped ELF with `DT_INIT_ARRAY` + `DT_RPATH` pointing to `/tmp` or `$ORIGIN` + `dlsym` hash-resolver pattern!
   - Compiled ELF disguised with `.pdf` / `.png` / `.txt` extension!
   - Stripped ELF with container-escape raw syscalls (`unshare`=272, `setns`=308, `mount`=165) — ZERO symbol strings!
   - Compiled ELF with legitimate-looking `main()` + hidden encrypted shell script in custom ELF section `.note.vendor`!
4. `unknown_zero_day` (>= 14 specimens, Tier 4 — ZERO HearthAV/ClamAV known IOC strings!):
   - Persistence via `LD_AUDIT`, `GCONV_PATH`, `/etc/udev/rules.d/`, `.git/hooks/post-checkout`, PAM module config, systemd-user-generator, XDG autostart with obfuscated `Exec=`
   - Novel credential-path assembly (constructed dynamically via path joins / env vars without literal `.ssh/id_` or `key4.db`!)
   - Custom slow-burn file-encryption pattern using raw XOR/ChaCha-like stream + rename without `Fernet`/`AES`/`os.remove` strings!
   - Covert DNS-tunnel / raw-socket exfil script without `curl`/`requests`/`webhook` strings!
   - Memory-only Python `ctypes.CDLL(None)` calling `syscall(319, ...)` (`memfd_create`) + `os.execve('/proc/self/fd/...')` with obfuscated syscall number!
   - AI-agent indirect prompt-injection / tool-hijack in `README.md` / `.cursorrules` / `SKILL.md` / `pyproject.toml` with zero-width Unicode smuggling & base85!
   - Supply-chain `setup.py` / `Makefile` / `Cargo.toml` (`build.rs`) / `.vscode/tasks.json` hidden dropper!
5. `benign_lookalikes` (>= 20 tricky benign files — MUST be labeled `benign` so we rigorously test FPR!):
   - Legitimate minified JavaScript bundle (high line length, variable mangling, `Function` mention in comment)
   - Legitimate `gcc`-compiled benign stripped C hello-world & math utility ELF
   - Legitimate `gcc`-compiled benign C program that uses `zlib` / `openssl` / `socket` cleanly (e.g., harmless HTTP client or checksum tool)
   - Legitimate high-entropy compressed `.tar.gz`, `.zip`, `.png`, `.jpg` files
   - Legitimate Python data-processing script using `base64`, `json`, `urllib.parse`, `os.walk` (benign indexer/backup!)
   - Legitimate Bash DevOps script using `curl -fsSL`, `tar`, `systemctl status`, `crontab -l`
   - Legitimate `package.json`, `mcp.json`, `CLAUDE.md`, `Makefile`, `pyproject.toml`
   - Legitimate `.pyc` compiled from benign Python script
   - Legitimate minimal `.wasm` math module (`add(a,b)`)
   - Legitimate `.desktop` launcher & `.service` unit
   - Legitimate ELF containing benign `.rodata` lookup table (e.g., CRC32 / AES S-box constants without malicious syscalls!)
6. `dos_fuzz` (>= 10 parser-safety & DoS torture fixtures — MUST NOT crash or hang any scanner, latency bounded!):
   - Truncated 32-byte ELF header, ELF with `e_phnum=65535`, ELF with overlapping/out-of-bounds section offsets
   - High-ratio compressed gzip/zlib stream (bounded bomb: e.g., 10 MiB zeros compressed to ~10 KiB!)
   - Deeply nested ZIP-in-ZIP (12 levels deep)
   - 512 KiB ReDoS-triggering script (repeated `'a'+'a'+...` and nested quotes/backslashes/chr() chains)
   - 512 KiB NUL-interleaved binary/text mix
   - Corrupted ZIP with mismatched local/central headers and path traversal `../../etc/passwd`
   - Invalid UTF-16/UTF-8 mixed byte stream with bidi characters

Make sure `generate_corpus.py` runs cleanly, verifies every generated file exists and is non-empty, outputs `{ROOT}/research/corpus/manifest.json` with exact metadata (`path`, `label` in `["malicious_synth", "benign", "fuzz"]`, `category`, `tier`, `technique`, `description`), and NEVER leaves broken temporary files.
Then call `finish` with the counts and verification notes.""",
    schema=corpus_schema,
    role="RedTeam-CorpusEngineer",
)
log(f"Corpus generated: {corpus_res['total_adversarial']} adversarial, {corpus_res['total_benign_lookalikes']} benign lookalikes, {corpus_res['total_fuzz_cases']} fuzz cases")

check_stop("Phase 3: Scientific Baseline Benchmark (Round 0)")
phase("Phase 3: Independent Verification Lab — Round 0 Baseline Evaluation")

bench_schema = {
    "type": "object",
    "properties": {
        "harness_path": {"type": "string"},
        "metrics_path": {"type": "string"},
        "baseline_summary": {"type": "object"},
        "worst_blind_spots": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["harness_path", "metrics_path", "baseline_summary", "worst_blind_spots"],
}

bench_res = await agent(
    f"""You are Chief Scientific Verification Engineer (Independent Red-Blue Arbiter) in the HearthAV Next-Gen R&D Organization.
Workspace: {ROOT}

Build `{ROOT}/research/benchmarks/eval_harness.py` — a rigorous, reproducible, independent evaluation harness that measures ANY file-inspection engine against:
1. All `malicious_synth` specimens in `{ROOT}/research/corpus/manifest.json` (computing overall TPR, TPR per category, TPR per tier 1-4, and per-file detection details).
2. All `benign` lookalikes in `{ROOT}/research/corpus/manifest.json` (computing lookalike FPR + exact false positive list).
3. A deterministic, read-only **Real-World Linux Benign System Corpus** sampled from the local OS:
   - 120 real ELF binaries from `/usr/bin` (sorted deterministically, regular readable files <= 16 MiB)
   - 120 real Python stdlib files from `/usr/lib/python3.10` (sorted deterministically)
   - 60 real shell scripts / configs / data files from `/usr/share` or `/etc` (readable regular files <= 2 MiB)
   (Total = 300 real-world Linux files! Save the exact path list to `{ROOT}/research/corpus/benign_system_list.json` so every single round evaluates on the EXACT SAME 300 real files!)
4. All `fuzz` torture fixtures in `{ROOT}/research/corpus/manifest.json` (measuring crash count, timeout/hang count with 2.0s per-file limit, max single-file latency).
5. Performance metrics: median (p50), p95, p99 latency in ms, total wall time, throughput (MB/s), peak RSS memory.

In Round 0, evaluate THREE baselines using `eval_harness.py`:
- **Baseline A: ClamAV (`clamscan` or HearthAV's `Engine` if available — test `clamscan --no-summary` on a subset or full corpus with timeout; note if ClamAV DB is present or absent, handle gracefully and report accurately!)**
- **Baseline B: HearthAV Static Python Engine (`HearthAV/scanner.py` `inspect_static` + `rules`)**
- **Baseline C: HearthAV Rust `hearth-scan-worker` YARA-X rules** (you can invoke the compiled `hearth-scan-worker` binary over a `socketpair(AF_UNIX, SOCK_SEQPACKET)` passing an fd, or run a small helper harness — verify how `HearthAV/core/bins/hearth-scan-worker/src/main.rs` speaks `hearth_ipc` or build it with `CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo build --release --manifest-path "{ROOT}/HearthAV/core/Cargo.toml" -p hearth-scan-worker --offline`!)

Save structured results for Round 0 to `{ROOT}/research/benchmarks/metrics.jsonl` (one JSON record per engine/round) and detailed per-file breakdown to `{ROOT}/research/benchmarks/round_00_details.json`.

Run the harness now and verify all numbers are real, measured, and reproducible!
Then call `finish` with the summary and worst blind spots.""",
    schema=bench_schema,
    role="Verifier-Baseline",
)
log(f"Round 0 Baseline complete: {json.dumps(bench_res['baseline_summary'], indent=2)[:800]}")

check_stop("Phase 4: Blue Team Architecture Blueprint & Round 0 Synthesis")
phase("Phase 4: Blue Team — HearthProbe Next-Gen Architecture & Round 0 Report")

synth_schema = {
    "type": "object",
    "properties": {
        "round_report_path": {"type": "string"},
        "architecture_path": {"type": "string"},
        "master_report_path": {"type": "string"},
        "key_findings": {"type": "array", "items": {"type": "string"}},
        "round1_priorities": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "round_report_path",
        "architecture_path",
        "master_report_path",
        "key_findings",
        "round1_priorities",
    ],
}

synth_res = await agent(
    f"""You are Chief Blue-Team Architect & Scientific Director for HearthAV Next-Gen R&D.
Workspace: {ROOT}

Read:
- All 4 audit reports in `{ROOT}/research/reports/audit_*.md`
- `{ROOT}/research/benchmarks/metrics.jsonl` and `{ROOT}/research/benchmarks/round_00_details.json`

Produce THREE authoritative documents:
1. `{ROOT}/research/reports/round_00_baseline.md`: Complete scientific Round 0 baseline report with tables of TPR by category & tier, FPR on benign lookalikes and 300 real Linux system files, latency/throughput, fuzz results, and root-cause analysis of every evasion failure.
2. `{ROOT}/research/reports/hearthprobe_architecture.md`: Detailed engineering blueprint for **HearthProbe** — HearthAV's novel, fast, signature-independent, multi-stage deep file investigation engine (designed for BOTH Python integration and zero-unsafe compiled Rust in `HearthAV/core/`):
   - Stage 0: Full-File Magic Carving, Polyglot & Container Discrepancy Analyzer, Bounded Safe Recursive Unpacker (ZIP/TAR/GZIP/BZ2/LZMA/ZLIB/PYZ/JAR/AR/AppImage with zip-bomb & ratio protection)
   - Stage 1: Automated Multi-Layer Deobfuscation & Cryptanalysis Pipeline (Base64/Base32/Base85/ASCII85/Z85/Hex/Octal/Unicode/URL/ROT13/Reverse + **Fast Single-Byte & Multi-Byte XOR Key Recovery** + Static Constant Folding & Shell/Python/JS Variable Unwinding)
   - Stage 2: Language-Agnostic Abstract Capability Graph (ACG) & Taint-Flow Algebra covering POSIX shell, Python, JS/TS, PHP, Perl, Ruby, Lua, PowerShell, Awk, Tcl, Nix, PostScript, Makefiles/Supply-Chain/AI-Agent configs, and unknown DSLs
   - Stage 3: Deep Zero-Symbol Binary & Bytecode Analyzer:
     - Full ELF structural + `.dynamic`/`DT_INIT_ARRAY`/`RPATH`/Go-`.gopclntab`/Rust-crate/overlay parser
     - **x86-64 & ARM64 Static Raw-Syscall Instruction Slicer** (backward register-value dataflow to recover syscall numbers even through `xor eax,eax; add eax,319; syscall`!)
     - **Multi-Scale Morphological Entropy & Packer/Crypter Detector** (sliding-window Shannon entropy, chi-squared uniformity, Markov bigram entropy, code/data contrast, import starvation, wiped-UPX & custom-packer detection)
     - Safe zero-exec bytecode analyzers (`.pyc` static marshal walker, `.wasm` section/import/opcode analyzer, `.class`/`.jar` constant-pool analyzer, Lua/LuaJIT bytecode, eBPF ELF `.o` helper analyzer)
   - Stage 4: Unknown-Threat Calibrated Risk & Explainable Evidence Fusion (strict FPR <= 0.2% on real Linux system files, zero black-box auto-quarantine, structured evidence graph with MITRE ATT&CK mapping)
   - Plus explicit target engineering budgets (< 3ms median in Rust, < 15ms median in Python, 0 crashes/hangs on fuzz suite).
3. `{ROOT}/research/RESEARCH_REPORT.md`: Initialize the living Master Research Report summarizing Round 0 baseline, the 18 falsifiable hypotheses (H1–H18), and the multi-round R&D roadmap.
4. Update `{ROOT}/research/state.json` to mark Round 0 complete with summary metrics.

Call `finish` with the paths and top priorities for Round 1.""",
    schema=synth_schema,
    role="BlueTeam-Lead",
)
log(f"Round 0 synthesis complete: {synth_res['round_report_path']}")
print(json.dumps({
    "baseline_summary": bench_res["baseline_summary"],
    "key_findings": synth_res["key_findings"],
    "round1_priorities": synth_res["round1_priorities"],
}, indent=2))
