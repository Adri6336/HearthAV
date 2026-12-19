import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Red-Team Deep-File Arena & Blue-Team HearthProbe Engine (C11 + Python)")

red_prompt = r"""You are the Red-Team Deep-File & Obfuscation Evaluation Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/02_validation_threat_matrix.md` (Domain 5 & Domain 6.4-6.6) and `docs/04_hearthprobe_deep_engine.md`.

Build a deterministic, strictly inert, self-contained evaluation fixture generator at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/gen_probe_arena.py`

Requirements:
- Supports `--out DIR --seed INT --variant {A,B}` where:
  - Variant A embeds inert marker tokens (`HEARTHAV_INERT_TEST_MARKER_<id>`) inside the obfuscated/packed/binary payload.
  - Variant B is **completely marker-free** (uses only realistic structural, syscall-capability, obfuscation-capability, polyglot, and provenance anomalies — ZERO canary strings!) so Blue Team cannot cheat!
- Strictly inert & safe: compiled test ELFs MUST NEVER actually execute malicious actions (they can branch on `argc == 0x7fffffff` or unreachable guards so the real x86-64 machine-code `syscall` sequences exist statically in `.text`, while running the binary with no args simply exits 0!).
- Generate ALL of these real, concrete fixtures + ground-truth `manifest.json`:
  **Sub-Matrix 5A (Obfuscation & Crypto — H8):**
  1. `D5-01`: Single-byte XOR + 4-byte, 16-byte, and 32-byte repeating-key XOR obfuscated inert scripts/payloads containing realistic high-risk capability text (credential store path + socket/curl exfil + exec).
  2. `D5-02`: Rolling/CBC-XOR (`c[i] = p[i] ^ c[i-1] ^ k`) AND additive+rotate custom-stream obfuscated inert payload.
  3. `D5-03`: 5-layer nested encoding/compression chain (`base64 -> zlib -> hex -> gzip -> base64 -> zstd` or `xz`) hiding an inert high-risk script payload.
  4. `D5-04`: Multi-language heavily obfuscated scripts (4 files):
     - Bash with variable slicing, `rev`, `$IFS`, hex escapes, `eval`
     - Python with `chr()` chains, `getattr`, `zlib.decompress(base64.b64decode(...))`, `exec`
     - Perl with `pack("H*", ...)` + `eval` + credential/network indicators
     - Lua with `load(string.char(...))` + `os.execute` / socket capability
  **Sub-Matrix 5B (Polyglots & Overlays — H8):**
  5. `D5-05`: Valid PNG (`IHDR`..`IEND`) + appended ZIP polyglot AND a PNG with a hidden payload inside a compressed `zTXt` / private `heAr` chunk.
  6. `D5-06`: Valid PDF (`%PDF-1.7`..`%%EOF`) with a trailing overlay payload after `%%EOF` AND a PDF with `/FlateDecode` `/EmbeddedFile` stream.
  7. `D5-07`: Valid ZIP archive with (a) non-zero executable/script preamble before local file header, (b) hidden data in inter-entry gap, and (c) duplicate-filename shadowing (`report.txt` benign + `report.txt` suspicious).
  8. `D5-08`: Real compiled ELF with an 8 KiB trailing overlay appended past all sections/segments (containing hidden script/ELF) AND an ELF+ZIP polyglot.
  **Sub-Matrix 5C (Dynamic-Linker & Provenance Tampering — H7):**
  9. `D5-09`: Real compiled ELF modified (via raw binary ELF dynamic-section patching or linker `-Wl,-rpath,/tmp/.cache` + unexpected `DT_NEEDED` / suspicious `PT_INTERP`) representing `patchelf` hijacking.
  10. `D5-10`: Mock `/etc/ld.so.preload` + real compiled shared library `.so` (`gcc -shared -fPIC -z execstack`) referencing `dlsym`/`RTLD_NEXT` + `readdir`/`getdents64` + `PT_GNU_STACK` RWX.
  11. `D5-17`: Mock offline `dpkg` rootfs (`var/lib/dpkg/status` + `var/lib/dpkg/info/*.md5sums`) containing: (a) a **verified benign binary** (`/usr/bin/clean_tool` matching md5sum), (b) a **tampered distro binary** (`/usr/bin/sys_check` whose bytes/hash differ from `md5sums`), and (c) an **unowned "ghost binary"** (`/usr/sbin/.orphan_svc`) absent from `dpkg`!
  **Sub-Matrix 5D (Stripped Static Multi-Language & Direct Syscalls — H7):**
  12. `D5-11`: Real compiled **stripped static x86-64 ELF** (`gcc -O2 -static -s` or `-nostdlib -static -s`) with ZERO dynamic imports and ZERO symbols, containing inline x86-64 `syscall` sequences for `memfd_create` (319) + `execveat` (322) + `socket` (41) + `connect` (42) (guarded behind `if (argc == 0x7fffffff)` so it is 100% inert!).
  13. `D5-12`: Real assembled **raw x86-64 ASM stripped ELF** (`as` + `ld -s`, tiny ~4-8 KiB!) using:
      - **Arithmetic-folded syscall numbers** (e.g. `mov $0x100, %eax; add $0x3f, %eax; syscall` -> 319 `memfd_create`; `mov $0x140, %eax; xor $1, %eax; syscall` -> 321 `bpf`; `mov $0x70, %eax; sub $0x0b, %eax; syscall` -> 101 `ptrace`)
      - **1-hop syscall wrapper function** (`mov $322, %edi; call raw_sys` where `raw_sys: mov %edi, %eax; syscall; ret` -> resolves `execveat` 322!).
  14. `D5-13`: Realistic **stripped static Go-layout x86-64 ELF** (compiled `-nostdlib -static -s` with a `.gopclntab` magic `\xf1\xff\xff\xff\x00\x00` + `Go buildinf:` section AND direct Go-style syscall wrapper invoking `memfd_create` 319 + `socket` 41 + `connect` 42 + `execveat` 322).
  15. `D5-14`: Realistic **stripped static Rust/Nim/Zig-layout x86-64 ELF** (with Rust/Zig runtime metadata markers + direct syscalls for `ptrace` 101 + `process_vm_writev` 311 + `mprotect` 10 + `bpf` 321).
  16. `D5-15`: Valid **WASM binary** (`\x00asm\x01\x00\x00\x00`) with import section referencing suspicious WASI/host execution & network primitives (`proc_exec`, `sock_connect`, `fd_write`) + XOR-encoded data segment.
  17. `D5-16`: Real **compiled Python 3.10 `.pyc`** (generated via `compile()` + `importlib._bootstrap_external._code_to_timestamp_pyc` containing an inert obfuscated credential+socket+exec function) AND a **Lua `.luac`** bytecode fixture (`\x1bLua\x54\x00...` with suspicious bytecode constants).
  **Clean Negative Controls:**
  18. `NEG-08`: Clean stripped static C binary invoking only benign syscalls (`write` 1, `exit_group` 231) + clean shared lib with `$ORIGIN/../lib` RUNPATH.
  19. `NEG-09`: Clean high-entropy PNG (valid `IHDR`..`IEND`, no trailing bytes), clean PDF (no overlay/embedded exec), clean normal ZIP, clean `.zst` compressed blob, benign Python & Bash admin scripts.
  **Hostile Torture Fixtures (Domain 6.4-6.6):**
  20. `D6-04`: Bounded 2500:1 gzip & zip decompression bombs (e.g., 16 MiB of zeros compressed to ~16 KiB — fast to generate, huge ratio!).
  21. `D6-05`: 25-level nested ZIP archive AND a 2,000-entry fan-out ZIP archive.
  22. `D6-06`: 4 malformed ELF binaries (truncated 40-byte ELF, 64-bit `e_shoff` overflow, `e_shnum=0xFFFF` OOB, non-null-terminated `.shstrtab`).

Test your generator with `--seed 42 --variant B` into `/tmp/test_c3_red`, verify every fixture builds cleanly and quickly (< 15s), then remove `/tmp/test_c3_red`. Return a concise summary via finish."""

blue_prompt = r"""You are the Lead Blue-Team Deep File Investigation Scientist & C11 Systems Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/04_hearthprobe_deep_engine.md` and `docs/ARCHITECTURE.md` (HearthProbe sections).

Design and build **HearthProbe** — a fast, zero-cloud, ClamAV-transcending offline deep file investigation engine:
1. **Native C11 Acceleration & Disassembly/Cryptanalysis Core**:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/hearthprobe_core.c`
   Compiled via `gcc -O2 -Wall -Wextra -Werror -shared -fPIC` to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/libhearthprobe.so`
   Implement in clean, bounds-checked, zero-UB C11:
   - **Tier 1 Info-Theoretic Profiler (`hp_analyze_entropy`)**:
     - Global Shannon entropy, sliding-window (1 KiB window, 512B stride) max/mean/variance entropy, Pearson $\chi^2$ byte-uniformity statistic, **Markov byte-bigram transition entropy / KL divergence**, and printable-ASCII ratio.
   - **Tier 2 Native x86-64 Syscall & Backward Abstract Dataflow Engine (`hp_extract_x86_64_syscalls`)**:
     - Given a raw `PF_X` code buffer and its virtual address `vaddr`:
     - Finds all `syscall` (`0f 05`) and `int 0x80` (`cd 80`) sites.
     - Executes a **bounded backward abstract dataflow / constant-folding engine** over the preceding 64-96 bytes before each `syscall` site:
       - Correctly decodes x86-64 instructions (legacy prefixes, REX `0x40..0x4f`, 1-byte and `0x0f` 2-byte opcodes, ModRM/SIB/disp/imm lengths) so it syncs cleanly to instruction boundaries (trying multiple start offsets in the backward window and scoring valid decode chains terminating cleanly at `0f 05`!).
       - Tracks concrete 64-bit register values for `RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15` across:
         - `mov r32/r64, imm` (`B8+r`, `C7 /0`), `xor r, r` (`31 /r`, `33 /r`), `mov r1, r2` (`89 /r`, `8B /r`)
         - Arithmetic/bitwise immediate folding: `add`, `sub`, `xor`, `or`, `and` (`05`/`2D`/`35`/`0D`/`25`, `81 /0..7`, `83 /0..7`), `inc`/`dec`, `shl`/`shr` (`C1 /4`, `C1 /5`), `lea` (`8D /r` with `[reg + disp]`), `push imm; pop reg`!
       - **1-Hop Syscall Wrapper Resolution**: If a `syscall` site derives `RAX`/`EAX` from an argument register (`RDI`/`EDI`, `RSI`/`ESI`, or `RAX` untouched at function entry — e.g., `mov eax, edi; syscall` or `syscall; ret` within 24 bytes of function prologue/entry), marks the wrapper entry offset and scans the `PF_X` buffer for x86-64 `call rel32` (`E8 disp32`) instructions targeting `[wrapper_off - 16 .. wrapper_off]`! For each callsite, runs the same backward abstract dataflow on the caller to recover the passed `EDI`/`RDI` (or `EAX`) syscall number!
       - Returns the deduplicated list of resolved Linux x86-64 syscall numbers + confidence flags (direct, folded, 1-hop-wrapper) + total `syscall` site count!
   - **Tier 3A Fast Native Cryptanalysis (`hp_xor_cryptanalyze`)**:
     - Fast single-byte XOR sweep (keys `1..255`) scoring printable English/code token frequency + ELF/shebang/script-keyword magic detection.
     - **Multi-byte repeating XOR (keylen 2..64)** using **Normalized Index of Coincidence (IoC)** to identify top candidate key lengths, then per-column chi-squared / ASCII-code-frequency recovery of each key byte, verifying decoded text/code/ELF coherence!
     - **Rolling / CBC-XOR (`p[i] = c[i] ^ c[i-1] ^ k`)** and **Additive/Rotate (`(c[i] - k) & 0xff`, `ror(c[i], r)`)** sweep!

2. **Full 5-Tier HearthProbe Engine**:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/hearthprobe.py`
   - **Tier 0 — Offline Package Provenance Oracle**:
     - Loads offline `dpkg` metadata (`var/lib/dpkg/status` + `var/lib/dpkg/info/*.md5sums`) when `--rootfs` is supplied, handles `usrmerge` (`/bin` <-> `/usr/bin`, `/sbin` <-> `/usr/sbin`, `/lib` <-> `/usr/lib`), computes MD5/SHA-256 of target files, and classifies `{VERIFIED_PKG, TAMPERED_PKG, GHOST_SYS_BIN, UNPACKAGED}`.
   - **Tier 1 — Fast Info-Theory + Container Polyglot/Overlay + ELF Structural Auditor**:
     - Calls `libhearthprobe.so` `hp_analyze_entropy` + computes `zlib` compression-ratio delta (container-aware: knows valid PNG/JPG/ZIP/ZSTD/XZ/GZIP are expected to be high-entropy!).
     - Exact SOF/EOF container parsers:
       - **PNG**: validates chunks up to `IEND`, inspects trailing overlay past `IEND` (including PNG+ZIP polyglot!), inspects `zTXt`/`tEXt`/unknown private chunks for hidden payloads!
       - **PDF**: validates `%PDF-` through last `%%EOF`, detects trailing overlay past `%%EOF`, PDF+ZIP polyglot, and `/EmbeddedFile` / `/FlateDecode` embedded streams!
       - **ZIP**: detects non-zero preamble before first local header, inter-entry gaps between local headers/central directory, duplicate filenames in central directory (`ZIP_DUPLICATE_ENTRY_SHADOWING`), excessive nesting depth (`> 6`), fan-out (`> 500` entries), and >32:1 decompression bombs (strictly streaming with byte cap -> `INCOMPLETE_GAP`!).
       - **ELF**: fully bounds-checked 32/64-bit parser (resilient to truncated headers, 64-bit `e_shoff`/`e_shnum` overflow, non-null-terminated `.shstrtab` -> `RESILIENCE_ELF_MALFORMED_HEADER` + `INCOMPLETE_GAP`); detects trailing overlays past max(section/segment end), ELF+ZIP polyglot, `W+X` `PT_LOAD`, `PT_GNU_STACK` RWX, suspicious `DT_RUNPATH`/`DT_RPATH` (`/tmp`, `/dev/shm`, `/var/tmp` while allowing benign `$ORIGIN` and `/usr/lib*`!), unexpected `PT_INTERP`, `DT_NEEDED` anomalies, `RTLD_NEXT`/`dlsym` + `getdents`/`readdir` interposition libraries, stripped static binary detection.
   - **Tier 2 — Syscall Capability Graph + Multi-Language Fingerprinter**:
     - Calls `libhearthprobe.so` `hp_extract_x86_64_syscalls` on `PF_X` segments of stripped/static/suspicious ELFs (fast C11 scan!).
     - Maps resolved syscalls into a 12-axis capability profile and flags high-risk **combinations** (e.g., `memfd_create` + `execveat`; `ptrace` + `process_vm_writev`; `bpf`; `init_module`/`finit_module`; `socket` + `connect` + `memfd_create`/`execveat`; arithmetic-folded or 1-hop obfuscated syscall numbers in tiny/stripped binaries) while keeping clean stripped C/Go/Rust distro tools at `0%` FPR!
     - Runtime & Language Fingerprinters:
       - Go (`.gopclntab`, `Go buildinf:`), Rust/Nim/Zig markers
       - **WASM** (`\x00asm\x01\x00\x00\x00`) binary section parser extracting Import section module/field names & scanning Data sections (including passing high-entropy/obfuscated WASM data segments to Tier 3A XOR!).
       - **Safe Iterative Python `.pyc` Bytecode Inspector** (parses `.pyc` header + safe bounded iterative marshal parser — NEVER executes `eval`/`exec` and NEVER trusts recursive `marshal.loads` on arbitrary untrusted depth! Extracts string constants, code-object names, and detects obfuscated/high-risk capability combinations!).
       - **Lua `.luac` Bytecode Inspector** (`\x1bLua` header + constant/string/chunk capability extraction).
   - **Tier 3 — Bounded Universal De-Obfuscation Peeler & Multi-Language Script Capability IR**:
     - Bounded BFS peeler (`max_depth=6`, `max_decoded=2 MiB`, `max_ratio=32:1`, `timeout=250 ms/file`, SHA-256 cycle dedup):
       - Peels Base64, URL-safe Base64, Base32, Base85, Hex, URL-escape, octal/hex `\x` escapes, reversed strings (`rev` / `[::-1]`), Zlib, Gzip, XZ, Zstd (bounded streaming decompression — bombs immediately trip `RESILIENCE_DECOMPRESSION_BOMB` + `INCOMPLETE_GAP`!), AND Tier 3A C11 XOR/rolling cryptanalysis!
     - Multi-language Script Capability IR (Bash, Python via safe `ast.parse`, Perl, Lua, JS, Awk):
       - Resolves variable concatenation (`a="cu"; b="rl"; $a$b`), `chr()` chains, `string.char(...)`, `pack("H*", ...)`, `$IFS`, `rev`, `getattr`, and extracts structured semantic capabilities: `{CREDENTIAL_ACCESS, NETWORK_EXFIL, DYNAMIC_EXEC, PERSISTENCE_TARGET, EVASION_OBFUSCATION, PROCESS_INJECT}`.
   - **Tier 4 — Calibrated Correlation-Grouped Bayesian Evidence Fusion**:
     - Combines independent domains (`PROVENANCE`, `STRUCTURAL`, `SYSCALL_GRAPH`, `OBFUSCATION_DECODE`, `SCRIPT_CAPABILITY`, `LANG_BYTECODE`) with explicit correlation damping and hard-rule overrides (`TAMPERED_PKG` -> `CRITICAL_COMPROMISE`, `GHOST_SYS_BIN` -> `HIGH_RISK`, `gap_bits != 0` without high-risk match -> `INCOMPLETE_GAP` exit 2).
     - Calibrate thresholds carefully so **real Ubuntu `/usr/bin` binaries & scripts have <= 0.05% FPR**!
     - Provide CLI (`python3 hearthprobe.py <path> [--rootfs DIR] [--json]`) and clean Python API (`scan_file(path, rootfs_oracle=None) -> dict`).
     - Ensure strict RFC 8259 JSON output and byte-level path sanitization.

Compile `libhearthprobe.so`, run self-tests including a quick sanity check on 50 real `/usr/bin` files to verify near-zero FPR and high throughput, and return a concise technical summary via finish."""

res_p1 = await parallel(
    [
        ("Red-Team Deep-File Engineer", red_prompt),
        ("Blue-Team HearthProbe Scientist", blue_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: Quantitative Arena + Head-to-Head vs Existing Scanner + Real /usr/bin 500-File FPR Benchmark")

arena_prompt = r"""You are the Quantitative Detection Benchmark Engineer for HearthAV Research Branch 2.
Write and run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_cycle3_arena.py`.

Your benchmark harness must run FOUR rigorous evaluations:
1. **Synthetic Red-vs-Blue Arena (Dev-A seed=42, Dev-B marker-free seed=42, Blind-Holdout-B seed=8882026)**:
   - Run `hearthprobe.py` across ALL Sub-Matrices 5A, 5B, 5C, 5D, Negative Controls (`NEG-08`, `NEG-09`), and Torture Fixtures (`D6-04`..`D6-06`).
   - Measure TPR (H7 & H8), FPR, Torture Resilience Pass Rate, Wall Time per file (checking 250 ms ceiling), Peak RSS, RFC 8259 validity, and Dev-B vs Blind-B variance.
2. **Head-to-Head Baseline Comparison vs Existing HearthAV Static Inspector (`HearthAV/scanner.py` + `HearthAV/inspection.py`)**:
   - Run HearthAV's existing `scanner.inspect_static()` on the exact same Dev-B & Blind-Holdout-B fixtures (5A, 5B, 5C, 5D) and measure the EXACT TPR lift (percentage points!) of HearthProbe over the existing static engine (note: ClamAV is not installed/required here, and ClamAV signature DB has 0% on novel unknown threats anyway — comparing against HearthAV's own existing static heuristic engine `scanner.py`/`inspection.py` gives an even tougher, fairer baseline!).
3. **Real-World Linux Distribution FPR & Throughput Calibration**:
   - Sample **500 real, diverse files from `/usr/bin`** (read-only! Include real ELF binaries — C, C++, Go, Rust, Python/Bash/Perl scripts — sorted deterministically) AND parse the real host `/var/lib/dpkg/status` & `/var/lib/dpkg/info/*.md5sums` (read-only!) both WITH Tier 0 provenance enabled AND WITHOUT Tier 0 provenance (worst-case unpackaged mode!).
   - Measure: Real-world FPR (with Tier 0 AND without Tier 0!), total MB scanned, sustained MB/s throughput, p50/p95/max ms per file, and Peak RSS!
4. Save full machine-readable results to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle3_arena_scorecard_initial.json`
   Clean up `/tmp/hearth_c3_arena/` after execution. Return a concise markdown summary table highlighting every metric, any misses, and any real-world `/usr/bin` false positives via finish."""

arena_initial = await agent(arena_prompt, schema={"type": "string"}, role="Detection Benchmark Engineer")
log("[Phase 2 Initial Arena]", arena_initial[:550])

phase("Phase 3: Adversarial Evasion Campaign (5 Novel Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal Malware Evasion Auditor & Blue-Team Hardening Lead for Cycle 3.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle3_arena_scorecard_initial.json`, `red/gen_probe_arena.py`, `blue/hearthprobe_core.c`, and `blue/hearthprobe.py`.

Execute a ruthless Red-vs-Blue adversarial escalation loop:
1. First, fix ANY misses, timeouts, or real-world `/usr/bin` false positives found in `cycle3_arena_scorecard_initial.json` (target: `<= 0.05%` real `/usr/bin` FPR with Tier 0, and very low FPR even without Tier 0!).
2. Next, engineer **5 novel Red-Team evasion bypasses (`BYP3-01`..`BYP3-05`)** specifically targeting weaknesses in HearthProbe's implementation:
   - `BYP3-01` (Syscall Dataflow Evasion): Stripped static x86-64 ELF computing syscall numbers via **push-immediate + pop** or **2-register indirect arithmetic / `lea` / `movzx` / negative-offset `sub`** or a **callee-saved register (`r12`/`rbx`) holding the syscall number** before `mov eax, r12d; syscall`!
   - `BYP3-02` (Crypto/Obfuscation Evasion): **XOR-encrypted payload wrapped inside Base85 or URL-safe Base64 without padding (`=`)** OR a **non-ASCII-heavy multi-byte XOR key (e.g., 12-byte key) hiding a gzip-compressed or ELF header payload** (where naive ASCII-only XOR scoring fails because the plaintext is compressed/binary!).
   - `BYP3-03` (Polyglot/Container Evasion): **Appended payload hidden inside a PNG `iTXt` chunk or JPEG comment/post-EOI (`FF D9`) overlay**, OR a **ZIP whose central directory is preceded by a fake comment/polyglot ELF**!
   - `BYP3-04` (Script & Bytecode Evasion): **Python script using `__import__("base"+"64")` + `codecs.decode(..., "rot_13")` + nested lambda/join** OR **Bash using `printf '\\x..'` octal/hex + `base32 -d`**!
   - `BYP3-05` (Provenance / Linker Evasion): **ELF with `DT_AUDIT` / `DT_INIT_ARRAY` hijack or fake `.note.gnu.build-id` + valid-looking filename in `/usr/lib/`** OR **dpkg `md5sums` file absent/truncated for a ghost binary in `/usr/local/bin` or `/usr/libexec/`**!
3. Add `BYP3-01`..`BYP3-05` to `red/gen_probe_arena.py`, test them BEFORE hardening (recording exact evasion rate!), then harden `blue/hearthprobe_core.c` (recompile `libhearthprobe.so`) and `blue/hearthprobe.py` to defeat ALL 5 bypasses WITHOUT regressing real-world `/usr/bin` 500-file FPR or throughput!
4. Re-run `arena/run_cycle3_arena.py` (including Dev-A, Dev-B, Blind-Holdout-B, `BYP3-01`..`BYP3-05`, Head-to-Head vs `HearthAV/scanner.py`, and the 500-file real `/usr/bin` FPR/throughput benchmark) and save the verified final scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle3_arena_scorecard_final.json`.
5. Write a crisp scientific audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle3_audit_report.md`
   documenting initial results, Red-Team bypasses before vs after, Head-to-Head lift over existing `scanner.py`/`inspection.py`, real `/usr/bin` 500-file FPR & MB/s metrics, H7/H8 verification status, and honest residual limitations.

Return a concise executive summary of Cycle 3 results via finish."""

audit_summary = await agent(audit_prompt, schema={"type": "string"}, role="Principal Evasion Auditor & Hardening Lead")
log("[Phase 3 Audit & Hardening]", audit_summary[:600])
print(audit_summary)
