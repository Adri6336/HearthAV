import json
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Phase 3: Round 0 Scientific Baseline")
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

Build `{ROOT}/research/benchmarks/eval_harness.py` — a reusable, modular, independent evaluation harness for comparing file-inspection engines on:
1. All 71 `malicious_synth` fixtures in `{ROOT}/research/corpus/manifest.json` (computing overall TPR, TPR per category `obfuscation`/`exotic_languages`/`compiled_binaries`/`unknown_zero_day`, TPR per tier 1-4, and per-file findings).
2. All 22 `benign` lookalikes in `{ROOT}/research/corpus/manifest.json` (computing lookalike FPR and exact false positives).
3. A deterministic, read-only **Real-World Linux Benign System Corpus** of 300 local OS files saved to `{ROOT}/research/corpus/benign_system_list.json` (so every future round uses the exact same 300 files):
   - 120 readable regular ELF binaries from `/usr/bin` (sorted, size between 1 KiB and 16 MiB)
   - 120 readable regular `.py` modules from `/usr/lib/python3.10` (sorted, size <= 2 MiB)
   - 60 readable regular scripts/configs/data files from `/usr/share` or `/etc` (sorted, non-secret readable files like `/etc/services`, `/etc/mime.types`, `/usr/share/misc/*`, `/usr/share/doc/*`, size between 128 B and 1 MiB)
   (Never touch private keys or sensitive files; strictly read-only!)
4. All 12 `fuzz` parser-safety fixtures in `{ROOT}/research/corpus/manifest.json` (measuring crash count, error count, max single-file latency ms; fail if any file hangs > 5s).
5. Performance metrics: median (p50), p95, p99 latency in ms, total scan time, throughput MB/s, peak RSS MB.

Make `eval_harness.py` support CLI flags like `--engine <name>` (e.g. `hearthav_static`, `hearth_scan_worker`, `clamav`, or `module:func` for future Blue-Team engines!) and `--round <N>`, appending one standardized JSON record to `{ROOT}/research/benchmarks/metrics.jsonl` and writing per-file details to `{ROOT}/research/benchmarks/round_<N>_<engine>.json`.

In this Round 0 run, evaluate ALL THREE baseline engines:
1. `hearthav_static`: HearthAV's current Python static inspector (`HearthAV/scanner.py` `inspect_static`, checking if any `("review", ...)` or `("match", ...)` finding is returned — do NOT count `("limit", ...)` alone as a detection, though record limits separately!).
2. `hearth_scan_worker`: Compile the Rust worker in release mode via:
   `CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo build --release --manifest-path "{ROOT}/HearthAV/core/Cargo.toml" -p hearth-scan-worker --offline`
   Inspect `{ROOT}/HearthAV/core/crates/hearth-ipc/src/lib.rs` and `{ROOT}/HearthAV/core/bins/hearth-scan-worker/src/main.rs` to see the exact `SOCK_SEQPACKET` + `SCM_RIGHTS` protocol (`sendmsg` `"scan"` + fd -> receives `"review"` / `"no-match"` / `"incomplete"`), spawn the release binary ONCE on a `socket.socketpair(AF_UNIX, SOCK_SEQPACKET)`, and benchmark all 405 files through it cleanly!
3. `clamav`: Check if `clamscan` has signature databases locally (e.g. `/var/lib/clamav`). If present, run `clamscan --no-summary` in batch on the synthetic corpus (and measure throughput/latency); if no ClamAV DB is installed locally, run `clamscan --version` and record its status cleanly (and also verify EICAR detection if DB exists). Never fail the harness if ClamAV DB is missing; report honestly.

Execute all baseline benchmarks now, verify `{ROOT}/research/benchmarks/metrics.jsonl` contains valid JSONL records, and verify all numbers are authentic and reproducible.
Call `finish` with the summary and worst blind spots.""",
    schema=bench_schema,
    role="Verifier-Baseline",
)
log(f"Round 0 Baseline measured: {json.dumps(bench_res['baseline_summary'], indent=2)[:1200]}")

check_stop("Phase 4: HearthProbe Blueprint & Round 0 Synthesis")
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
- `{ROOT}/research/benchmarks/metrics.jsonl`
- `{ROOT}/research/benchmarks/round_00_*.json` (or whichever round 0 detail files were written)

Produce THREE concise, high-signal, scientifically rigorous documents:
1. `{ROOT}/research/reports/round_00_baseline.md`:
   - Exact Round 0 metrics tables (TPR overall, by category, by tier 1–4; FPR on benign lookalikes and 300 real Linux OS files; p50/p95/p99 latency; throughput MB/s; fuzz stability) across `hearthav_static`, `hearth_scan_worker`, and `clamav`.
   - Exact failure matrix listing EVERY missed fixture and root cause.
2. `{ROOT}/research/reports/hearthprobe_architecture.md`:
   - Concrete engineering specification for **HearthProbe** — our novel, ultra-fast, signature-independent deep file investigation engine designed to supersede ClamAV as primary inspector (implemented in Python prototype AND blazing-fast zero-unsafe compiled Rust!):
     - **Stage 0**: Multi-Offset Magic Carving, Polyglot & Discrepancy Detector, Bounded Safe Recursive Container Unpacker (ZIP including prefixed/diluted/ZIP64, TAR, GZIP, BZ2, LZMA, ZLIB, raw-deflate, PYZ, JAR, AppImage/makeself) with decompression ratio & depth caps.
     - **Stage 1**: Automated Multi-Layer Deobfuscator & Cryptanalysis Engine (Base64/Base32/Base85/ASCII85/Hex/Octal/URL/Unicode `\\u{{..}}`/zero-width/reversed strings + **fast single-byte & multi-byte XOR crib/frequency recovery** + static shell/Python/JS constant-folding & variable concatenation resolver + >4MiB streaming/entropy-guided window sampling to eliminate deterministic dead gaps!).
     - **Stage 2**: Language-Agnostic Abstract Capability Graph (ACG) & Taint-Flow Algebra — maps ANY script/config/exotic language (Bash, Python, JS/TS, Lua, Perl, Ruby, PHP, PowerShell, Awk, Tcl, Nix, PostScript, Makefiles, `build.rs`, `.vscode/tasks.json`, `SKILL.md`/`.cursorrules`, C source) to semantic capability classes (`CRED_SOURCE`, `REMOTE_FETCH`, `DECODE_TRANSFORM`, `DYNAMIC_EXEC`, `EGRESS_SINK`, `PERSIST_SINK`, `DESTRUCTIVE_CRYPTO`, `PRIV_MEM_LOADER`, `AGENT_HIJACK`) and evaluates compositional multi-signal combinations!
     - **Stage 3**: Deep Zero-Symbol Binary & Bytecode Analyzer:
       - Full structural ELF parser (`PT_LOAD` RWX, `e_shnum=0`/wiped-packer morphology, `DT_RPATH`/`DT_RUNPATH` anomalies, custom sections, trailing high-entropy overlays, Go `.gopclntab`, Rust panic/crate strings, `EM_BPF` eBPF objects).
       - **x86-64 Static Raw-Syscall Instruction Slicer**: Scans executable segments for `0f 05` (`syscall`) and `cd 80` (`int 0x80`), runs a bounded backward abstract register evaluator on `rax`/`eax`/`ax`/`al` (handling `mov eax, imm`, `xor eax, eax`, `add eax, imm`, `sub eax, imm`, `push imm; pop rax`) to recover exact invoked Linux syscall numbers (`319`, `322`, `101`, `311`, `321`, `175`, `41`, `42`, `33`, `59`, `425`, `323`, `10`, `272`, `308`, `165`) with ZERO symbol strings!
       - **Multi-Scale Morphological Entropy & Packer Detector**: Sliding-window Shannon entropy, chi-squared uniformity, import starvation, and section-to-section entropy contrast (fixing `elf_packed_or_high_entropy()`'s self-defeating string gate while maintaining 0.0% FPR on `/usr/bin`!).
       - **Safe Zero-Execution Bytecode Analyzers**: Python `.pyc` static constant/string extractor (never calls `marshal.loads`!), WebAssembly `.wasm` section/import/data parser, JVM `.class`/`.jar` constant-pool parser, Lua bytecode header/constant scanner!
     - **Stage 4**: Unknown-Threat Calibrated Evidence Fusion & Risk Scorer (combining Stage 0–3 evidence into calibrated confidence tiers T0–T4 with strict FPR <= 0.2% on real OS files and human-readable ATT&CK attribution).
3. `{ROOT}/research/RESEARCH_REPORT.md`: Living Master Report with Round 0 results, consolidated Hypotheses `H1–H18`, and multi-round scoreboard table.
4. Update `{ROOT}/research/state.json` to mark Round 0 complete with the exact baseline numbers.

Call `finish` with the paths, key findings, and prioritized plan for Round 1.""",
    schema=synth_schema,
    role="BlueTeam-Lead",
)
log(f"Campaign 1B complete: {synth_res['round_report_path']}")
print(json.dumps({
    "baseline_summary": bench_res["baseline_summary"],
    "key_findings": synth_res["key_findings"],
    "round1_priorities": synth_res["round1_priorities"],
}, indent=2))
