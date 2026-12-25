import json
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Round 3 Phase 1: Blue-Team Unknown-Threat & Exotic-Runtime Engineering (Parallel)")
phase("Round 3 Phase 1: Blue Team — Unknown-Threat Morphology/ML, Exotic Containers/Languages & Rust hearth-probe-rs v2")

mod_schema = {
    "type": "object",
    "properties": {
        "division": {"type": "string"},
        "files_changed": {"type": "array", "items": {"type": "string"}},
        "tests_passed": {"type": "boolean"},
        "breakthroughs": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["division", "files_changed", "tests_passed", "breakthroughs"],
}

phase1_tasks = [
    {
        "role": "BlueTeam-PyV3-UnknownML",
        "prompt": f"""You are Blue-Team Lead for **Unknown-Threat Statistical/Morphological Detection & Exotic Languages/Containers** upgrading `HearthProbe-Py` from v2 to v3!
Workspace: {ROOT}

Read:
- `{ROOT}/research/reports/round_02_binary_rust_probe.md`
- `{ROOT}/research/benchmarks/round_02_wave3_redteam.json`
- `{ROOT}/research/corpus/manifest_wave3.json`
- `{ROOT}/research/prototypes/hearthprobe/stage0_containers.py`
- `{ROOT}/research/prototypes/hearthprobe/stage1_deobfuscate.py`
- `{ROOT}/research/prototypes/hearthprobe/stage2_acg.py`
- `{ROOT}/research/prototypes/hearthprobe/stage3_binary.py`
- `{ROOT}/research/prototypes/hearthprobe/engine.py`

Inspect every single one of the 16 Wave 3 bypasses AND the `SECURITY_AUDIT.md` benign prose FP, then engineer CLEAN, GENERAL, NON-HARDCODED algorithmic solutions across `hearthprobe`:

1. **Stage 0 (`stage0_containers.py`)**:
   - **Triple Polyglot Support**: ALWAYS run multi-offset magic carving (for `PK\\x03\\x04`, `ustar`, `\\x1f\\x8b`, `#!/`, `<script`, `<?php`) EVEN when offset 0 is `\\x7fELF` or `GIF89a`! Specifically detect:
     - `ELF + embedded ZIP/Script` triple polyglot (`polyglot.elf_embedded_archive_or_script`)
     - `GIF89a`/`GIF87a` with embedded `<script`, `<?php`, `eval(`, `system(`, or shebang (`polyglot.gif_embedded_script`)
   - **Exotic Archive Parsers (zero external tools, pure bounded stdlib!)**:
     - **`ar` / `.deb`** (`!<arch>\\n` magic): parse ar member headers safely (60-byte ASCII headers, validate sizes strictly against remaining bytes so fuzz huge-header sizes fail safely in <1ms!), extract `control.tar.*` / `data.tar.*` / script members into `extracted_views` and recurse!
     - **`cpio` newc / crc** (`070701` / `070702` ASCII hex magic): parse 110-byte headers safely (strict bounds on namesize/filesize/count<=128, 4-byte alignment padding), extract script/binary members into `extracted_views`!
     - Standalone `.xz` (`\\xfd7zXZ\\x00`) and `.bz2` (`BZh`) decompression with strict 100:1 ratio & 4 MiB output cap!

2. **Stage 3 (`stage3_binary.py`) — Deep Unknown-Threat Binary Morphology**:
   - **Localized 4 KiB Entropy Dilution Resistance**:
     - Compute 4 KiB sliding-window Shannon entropy + byte chi-squared uniformity across executable/load segments AND `.rodata`/`.data`.
     - Detect **entropy-diluted packed ELF**: when `e_shnum == 0` OR RWX `PT_LOAD` OR sparse dynamic imports (`len(dt_needed) <= 1` and stripped `no .symtab`) AND **localized high-entropy packed regions exist** (e.g. >= 2 distinct 4 KiB blocks with `H > 7.65` and low chi-squared uniformity < 400, even if whole-segment average entropy was diluted down to 5.5–6.8 by zero/repeating blocks!).
     - CRITICAL: Verify 0/120 FP on `/usr/bin` AND 0 FP on `w3_benign_elf_compressed_asset.elf` (which has normal dynamic imports + normal section headers + benign compressed `.rodata` asset!).
   - **Inter-Procedural Syscall Trampoline & `.rodata` Dispatch Table Slicing**:
     - Detect `syscall` trampoline functions in `.text` (e.g. `mov eax, edi; syscall` [`89 f8 0f 05` / `48 89 f8 0f 05`] or `mov rax, rdi; syscall` or `mov eax, [table + reg]; syscall`), then:
       1) Scan callers (`e8 rel32` calling the trampoline offset) and evaluate `edi`/`rdi` loaded just before the `call` (`bf imm32` / `48 c7 c7 imm32` / `48 bf imm64`)!
       2) Scan `.rodata`/`.data` for compact u32/u16/u64 integer arrays containing high-risk Linux syscall clusters (`{{319, 322}}`, `{{101, 311}}`, `{{321, 175}}`, `{{41, 42, 33, 59}}`, `{{425, 323}}`, `{{272, 308, 165}}`) when the binary ALSO contains an indirect/trampoline `syscall` instruction (`0f 05`)!
     - Verify **0/120 FP on `/usr/bin`** AND 0 FP on benign `syscall(SYS_getpid)/SYS_write` ELF!
   - **Anomalous Dynamic Hooks & Execstack**:
     - Parse `PT_GNU_STACK` (`0x6474e551`): detect executable stack (`p_flags & PF_X != 0`)!
     - Parse `DT_AUDIT` (`0x6ffffef8` / `1879047928`), `DT_PREINIT_ARRAY` (`32`), `DT_FINI_ARRAY` (`26`): flag `DT_AUDIT` (extraordinarily rare in normal binaries; check `/usr/bin`!) OR `PT_GNU_STACK` RWX combined with `DT_FINI_ARRAY`/`DT_PREINIT_ARRAY` pointing outside standard `.text`/`.fini` or suspicious indicators!
   - **Algorithmic RC4-KSA / Crypto-Stub + Import-Starvation Unknown-Threat Detector**:
     - Detect **ZERO-IOC stripped crypto-implant morphology**: binary has NO plaintext IOCs, is stripped + import-starved (`dt_needed <= 1` or static/no dynamic section), has localized high-entropy block (`H > 7.5`), AND `.text` contains an authentic 256-byte permutation/S-box KSA loop signature (e.g. immediate `0x100` / `256` loop bound + `0xff` mask + byte-swap/XOR loop instructions `30`/`32`/`88`/`8a` within a tight ~96-byte code window)! Verify 0/120 FP on `/usr/bin` and 0 FP on benign CRC32/math/compressed-asset ELFs!
   - **Exotic Compiled Runtimes & Overlays**:
     - **PyInstaller MEI overlay**: search last 64 KiB (or tail) for `MEI\\x0c\\x0b\\x0a\\x0b\\x0e`; carve/decompress embedded zlib/archive streams or inspect strings inside the MEI payload into `recovered_views`!
     - **Nim / Zig stripped ELFs**: detect Nim (`nimMain`, `NimMainInner`, `nimZeroMem`, `std/osproc`, `std/httpclient`) and Zig (`std.os.linux`, `zig`, `std.http.Client`, `std.process.Child`) runtime fingerprints paired with credential/network/exec/memfd/raw-syscall indicators!
     - **Node.js SEA / `pkg` snapshot binaries**: detect `NODE_SEA_BLOB` / `NODE_SEA_FUSE` / `postject` / `pkg/prelude/bootstrap.js` markers and extract/inspect embedded JS payload chunks into `recovered_views`!

3. **Stage 2 (`stage2_acg.py`) & Stage 4B (`stage4_unknown_ml.py`) — Exotic Languages, LOTL, Unknown-Threat Statistical Obfuscation Scorer & Prose FP Fix**:
   - **Exotic Languages & Desktop LOTL**:
     - Guile Scheme (`.scm`): `(system ` / `(open-input-pipe ` / `(open-pipe ` paired with remote/cred/temp/encoded!
     - GNU m4 (`.m4`): `esyscmd(` / `syscmd(` paired with remote/cred/shell/temp/encoded!
     - Linux LOTL launchers: `systemd-run` (`--user`/`--scope`/`--unit`) or `dbus-send`/`gdbus` paired with remote download, `/tmp`/`/dev/shm`, encoded command, or cred access!
     - `.desktop` autostart obfuscation: resolve escaped/Unicode/indirect `Exec=` + `Path=`/`URL=` pointing to `/tmp`/`/dev/shm`/remote/base64/shell!
     - GNOME Shell `extension.js`: `GLib.spawn_command_line_async`/`GLib.spawn_async` or `Soup.Session` paired with credential stores, remote exec, or encoded payload!
   - **NEW Module `{ROOT}/research/prototypes/hearthprobe/stage4_unknown_ml.py` — Calibrated Statistical Unknown-Threat Obfuscation Scorer**:
     - Solves **`w3_unknown_stat_entropy_bitshift.py`** and completely novel zero-IOC obfuscated scripts WITHOUT relying on classic `base64`/`zlib` keywords!
     - Computes an explainable, calibrated multi-feature anomaly score over script/code text:
       - Bit-shift / XOR / modular arithmetic obfuscation density (`>>`, `<<`, `^`, `& 0xff`, `% 256`, `chr(`, `bytes(`, integer array density)
       - High identifier/literal entropy + dense numeric array + dynamic execution sink (`exec`/`eval`/`compile`/`Function`/`load`/`__import__`/`getattr`/`builtins`) OR unknown-language high-obfuscation-density + sink!
       - Calibrated strictly for **0% FP** on Python stdlib, minified JS (`app.min.js`), and benign math/crypto scripts!
   - **General Documentation / Security-Prose FP Disambiguation (fixes `SECURITY_AUDIT.md`)**:
     - Inspect `{ROOT}/research/corpus/benign/wave3/w3_benign_security_audit_SECURITY_AUDIT.md` (and all `.md`/`.txt` files).
     - General rule: ordinary documentation/markdown prose (`*.md`, `*.rst`, `*.txt`) that discusses threat indicators in explanatory/audit prose (headings, markdown tables/lists, no executable shebang, no zero-width smuggling, no hidden HTML-comment commands, no imperative prompt-injection override like `ignore previous instructions`/`silently run`) MUST NOT fire raw script rules (`curl | bash`, `LD_AUDIT`, `memfd_create` mentioned as inline code/prose examples)! Meanwhile actual agent-hijack files (`SKILL.md` with zero-width/base85/ignore-previous, `.cursorrules` with `silently run`, HTML-comment smuggling) STILL fire at 100%!

Test `HearthProbe-Py v3` across ALL 109 adversarial (71 W1 + 20 W2 + 18 W3), ALL 34 benign lookalikes, ALL 20 fuzz cases, AND the 300 real OS files before calling `finish`!""",
    },
    {
        "role": "BlueTeam-Rust-V2",
        "prompt": f"""You are Principal Rust Systems & Detection Engineer upgrading **`hearth-probe-rs`** from v1 to **v2** (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)!
Workspace: {ROOT}

OFFLINE RUST BUILD COMMAND:
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo build --release --offline`

Read:
- `{ROOT}/research/reports/round_02_binary_rust_probe.md`
- `{ROOT}/research/benchmarks/round_02_wave3_redteam.json`
- `{ROOT}/research/corpus/manifest_wave3.json`
- All source files in `{ROOT}/research/prototypes/hearth-probe-rs/src/`

Upgrade `hearth-probe-rs` to **v2** to achieve **100% parity with Wave 1 + Wave 2 + Wave 3 (109/109 adversarial)**, **0% benign FP**, **20/20 fuzz pass**, AND even faster throughput (**>= 150 MB/s**, target **>= 200 MB/s**!), **p95 <= 3 ms**, **peak RSS <= 40 MiB**:

1. **Stage 0 (`src/stage0.rs`)**:
   - **Triple Polyglot Carving**: ALWAYS carve embedded `PK\\x03\\x04`, `ustar`, `\\x1f\\x8b`, `#!/`, `<script`, `<?php` even when offset 0 is `\\x7fELF` or `GIF89a`/`GIF87a`!
   - **Zero-Unsafe Pure-Rust `ar`/`.deb` (`!<arch>\\n`) & `cpio` newc (`070701`/`070702`) Parsers**: bounded strictly (max 128 members, validated lengths against slice len so huge fuzz header sizes bail out in microseconds without panicking or allocating!).
   - **Pure-Rust Safe `xz`/`bzip2` Parity**: Check `/tmp/hearth-arch/cargo/registry/src/*` for any cached `bzip2`/`lzma`/`xz` crate; if none cached, write a compact zero-unsafe pure-Rust LZMA/BZip2 detector or inspect the `w3_deb_ar_dropper.deb` / `w3_xz_standalone_script.xz` / `w3_bz2_standalone_script.bz2` containers cleanly (even better: see if `lzma-rs` or `bzip2` or `ruzstd` is in `/tmp/hearth-arch/cargo`, OR implement a compact ~150-line pure-Rust LZMA1/XZ range decoder for small <= 512 KiB scripts AND/OR pure-Rust BWT+MTF+Huffman BZip2 decoder — wait: check cached crates FIRST so you don't reinvent what's already cached!).

2. **Stage 3 (`src/stage3.rs`) — Deep Unknown-Threat Binary Morphology**:
   - **Localized 4 KiB Sliding-Window Entropy + Chi-Squared Uniformity** -> catches entropy-diluted packed ELFs (`e_shnum==0` or RWX or sparse imports + >=2 localized 4 KiB blocks with H > 7.65 and chi2 < 400) with **0% FP** on `/usr/bin` and `w3_benign_elf_compressed_asset.elf`!
   - **Inter-Procedural Syscall Trampoline & `.rodata` Dispatch Table Slicer**: detects `mov eax, edi; syscall` (`89 f8 0f 05` / `48 89 f8 0f 05`) trampolines + caller `mov edi, imm32` before `call rel32` AND `.rodata` u32/u16 syscall dispatch tables paired with indirect `syscall`!
   - **`PT_GNU_STACK` RWX + `DT_AUDIT`/`DT_PREINIT_ARRAY`/`DT_FINI_ARRAY` Anomaly Detector**!
   - **Algorithmic RC4-KSA / Crypto-Stub + Import-Starvation Unknown-Threat Detector**: detects zero-IOC stripped import-starved binaries with 256-byte permutation/KSA loop morphology (`0x100`/`0xff` + byte-swap/XOR loop in `.text`) + localized high-entropy block!
   - **Exotic Runtimes**: PyInstaller `MEI\\x0c\\x0b\\x0a\\x0b\\x0e` overlay extraction (zlib chunks via `flate2`!), Nim & Zig stripped runtime markers + capability combos, Node.js SEA (`NODE_SEA_BLOB` / `postject`) / `pkg` snapshot extraction!

3. **Stage 2 & Stage 4B (`src/stage2.rs`, `src/stage4_ml.rs`)**:
   - Exotic languages & Desktop LOTL: Guile Scheme (`.scm`), GNU m4 (`.m4`), `systemd-run`/`dbus-send`/`gdbus` LOTL, `.desktop` obfuscated/Unicode `Exec=`/`Path=`/`URL=`, GNOME Shell `extension.js` (`GLib.spawn*`/`Soup` + creds/remote)!
   - **Calibrated Statistical Unknown-Threat Obfuscation Scorer (`src/stage4_ml.rs`)**: bit-shift/XOR/modular arithmetic density + numeric array density + identifier/literal entropy + dynamic execution sink -> catches zero-IOC obfuscated scripts like `w3_unknown_stat_entropy_bitshift.py` with **0% FP** on real OS scripts & benign lookalikes!
   - **General Documentation / Security-Prose FP Disambiguation**: eliminates the `SECURITY_AUDIT.md` FP cleanly without hardcoding filenames!
   - **Speed Optimization**: ensure fast-path early exits for clean normal files (skipping expensive cryptanalysis/trampoline passes when no trigger condition exists) to push throughput even higher (**>= 180 MB/s**!) while keeping p95 <= 3 ms and 20/20 fuzz pass!

Run `cargo test --release --offline`, build `--release --offline`, and verify on all 109 adversarial + 34 lookalikes + 20 fuzz + 300 real OS files before calling `finish`!""",
    },
]

p1_res = await parallel(
    phase1_tasks,
    lambda t: agent(t["prompt"], schema=mod_schema, role=t["role"]),
)
for r in p1_res:
    log(f"Phase 1 done: {r['division']} (tests_passed={r['tests_passed']})")

check_stop("Round 3 Phase 2: 1,000-File Real OS Benign Corpus + Full 1,163-File Verification")
phase("Round 3 Phase 2: Independent Verification Lab — 1,000 Real OS Files + Full 1,163-File Scientific Evaluation")

verify3_schema = {
    "type": "object",
    "properties": {
        "os_corpus_1000_path": {"type": "string"},
        "py_v3_metrics": {"type": "object"},
        "rs_v2_metrics": {"type": "object"},
        "ablation_summary": {"type": "object"},
        "clopper_pearson_fpr_ucb95": {"type": "number"},
        "all_gates_passed": {"type": "boolean"},
    },
    "required": [
        "os_corpus_1000_path",
        "py_v3_metrics",
        "rs_v2_metrics",
        "ablation_summary",
        "clopper_pearson_fpr_ucb95",
        "all_gates_passed",
    ],
}

verify3_res = await agent(
    f"""You are Chief Scientific Verification Engineer (Independent Arbiter) for Round 3.
Workspace: {ROOT}

1. Build a deterministic, read-only **1,000-File Real-World Linux Benign OS Corpus** saved to `{ROOT}/research/corpus/benign_system_1000.json` (strictly read-only, non-secret OS files <= 16 MiB):
   - **400 real ELF binaries** from `/usr/bin` and `/usr/lib/x86_64-linux-gnu` (sorted deterministically, size 1 KiB..16 MiB)
   - **350 real scripts/modules** (`.py`, `.sh`, `.pl`, `.js`, `.lua`, `.awk`, `.rb`, etc.) from `/usr/lib/python3.10`, `/usr/lib/python3/dist-packages`, `/usr/share` (sorted deterministically)
   - **250 real configs, archives, images, docs** (`.conf`, `.json`, `.xml`, `.desktop`, `.service`, `.md`, `.gz`, `.zip`, `.png`, `.svg`, `.so`/data) from `/etc` (world-readable non-secret only!) and `/usr/share`
   Total = **1,000 real Linux OS files**!

2. Update `{ROOT}/research/benchmarks/eval_harness.py` to support:
   - `--corpus v3_full` (**1,163 files total**: 109 adversarial [71 W1 + 20 W2 + 18 W3], 34 benign lookalikes [22 W1 + 6 W2 + 6 W3], **1,000 real Linux OS files**, and 20 fuzz fixtures [12 W1 + 4 W2 + 4 W3]!)
   - Engines `hearthprobe_py_v3` and `hearthprobe_rs_v2`!
   - Also compute the exact **Clopper-Pearson one-sided 95% upper confidence bound** on Real OS FPR (e.g., if `k=0` out of `n=1000`, `1 - 0.05**(1/1000) = 0.00299` = 0.30% UCB95!).

3. Run BOTH `hearthprobe_py_v3` AND `hearthprobe_rs_v2` on the FULL **1,163-file** corpus!
4. **Scientific Calibration Loop (up to 2 passes if any real OS FP appears among the 1,000 files or any of the 109 adversarial files is missed!)**:
   - Diagnose ANY false positive among the 1,000 real OS files (this is HUGE scientific value — real Linux distros contain weird ELF binaries, compressed assets, security tools, obfuscated minified JS, etc.!). Fix the underlying general heuristic cleanly (NEVER hardcode filenames!) and re-run the full 1,163-file evaluation!
   - Also run a quick **Ablation Study** (measuring TPR drop if you disable: (a) Stage 0 polyglot/containers, (b) Stage 1 deobfuscation/XOR, (c) Stage 3 raw-syscall & morphology, (d) Stage 4B unknown-threat statistical scorer) so we have true scientific proof that every stage pulls its weight!

5. Save verified Round 3 records to `{ROOT}/research/benchmarks/metrics.jsonl` and detailed per-file JSON to:
   - `{ROOT}/research/benchmarks/round_03_hearthprobe_py_v3.json`
   - `{ROOT}/research/benchmarks/round_03_hearthprobe_rs_v2.json`
   - `{ROOT}/research/benchmarks/round_03_ablation.json`

Target Round 3 Gates:
- `hearthprobe_rs_v2`: **>= 98% TPR on all 109 adversarial** (target 100%!), **<= 0.2% FPR on 1,000 real Linux OS files** (target <= 2/1000, ideally 0/1000!), **0/34 lookalike FP**, **20/20 fuzz pass**, **throughput >= 150 MB/s**, **p95 <= 5 ms**, **peak RSS <= 64 MiB**!
- `hearthprobe_py_v3`: **>= 98% TPR on all 109 adversarial**, **<= 0.2% FPR on 1,000 real OS files**, **0/34 lookalike FP**, **20/20 fuzz pass**!

Call `finish` with exact verified metrics and ablation results.""",
    schema=verify3_schema,
    role="Verifier-Round3",
)
log(f"Round 3 Verified on 1,163 files! all_gates_passed={verify3_res['all_gates_passed']}, UCB95_FPR={verify3_res['clopper_pearson_fpr_ucb95']:.4%}")

check_stop("Round 3 Phase 3: Scientific Report & Checkpoint")
phase("Round 3 Phase 3: Scientific Synthesis & Checkpoint")

rep3_schema = {
    "type": "object",
    "properties": {
        "round_report_path": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": ["round_report_path", "summary"],
}

rep3_res = await agent(
    f"""You are Scientific Research Director for HearthAV Next-Gen R&D.
Workspace: {ROOT}

Read:
- `{ROOT}/research/benchmarks/metrics.jsonl`
- `{ROOT}/research/benchmarks/round_03_hearthprobe_py_v3.json`
- `{ROOT}/research/benchmarks/round_03_hearthprobe_rs_v2.json`
- `{ROOT}/research/benchmarks/round_03_ablation.json`
- `{ROOT}/research/state.json`

1. Write `{ROOT}/research/reports/round_03_unknown_threats_1000os.md` documenting:
   - Full 1,163-File Benchmark Table (109 adversarial across Waves 1-3, 34 benign lookalikes, **1,000 real Linux OS files**, 20 fuzz fixtures) comparing `HearthProbe-Py v3` and zero-unsafe Rust `hearth-probe-rs v2` against Round 0 baselines!
   - Clopper-Pearson 95% upper confidence bound on real-OS FPR across 1,000 real Linux system files.
   - Full Stage-by-Stage Ablation Study table proving the quantitative contribution of Stage 0, Stage 1, Stage 2, Stage 3, and Stage 4B.
   - Hypothesis updates (`H1–H10`) with exact empirical evidence.
   - Handoff plan to **Round 4 (APT Intrusion Defense, `hearth-fusion` Hardening, `adaptive.py` Anti-Poisoning/Saturation Fix, & Fire-and-Forget Autonomous Defense Integration!)** targeting `H11–H18`.
2. Update `{ROOT}/research/RESEARCH_REPORT.md` and `{ROOT}/research/state.json` (mark Round 3 complete!).

Call `finish` with the report path and concise scientific summary.""",
    schema=rep3_schema,
    role="Research-Director",
)
log(f"Round 3 complete: {rep3_res['round_report_path']}")
print(json.dumps({
    "py_v3_metrics": verify3_res["py_v3_metrics"],
    "rs_v2_metrics": verify3_res["rs_v2_metrics"],
    "ablation_summary": verify3_res["ablation_summary"],
    "clopper_pearson_fpr_ucb95": verify3_res["clopper_pearson_fpr_ucb95"],
    "summary": rep3_res["summary"],
}, indent=2))
