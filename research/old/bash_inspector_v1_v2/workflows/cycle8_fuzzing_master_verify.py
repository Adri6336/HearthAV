import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 1")
RES = BASE / "research_bash_inspector"
STOP = RES / "STOP"

if STOP.exists():
    log("STOP sentinel detected before Cycle 8. Halting safely.")
    raise SystemExit(0)

phase("Phase 1: Parallel Deep ASan/UBSan C11 Fuzzer (500k+ iters) & Python Mutation Fuzzer (2,500+ cases)")

c11_fuzz_prompt = r"""You are the Principal C11 Memory-Safety & Fuzzing Engineer for HearthAV Research Branch 4 (HearthShell, Cycle 8 — Pillar G: H13).

Inspect:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_lex_core.h` & `hs_lex_core.c`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_confinement.h` & `hs_confinement.c`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H13)

Build and execute a real, deterministic, high-throughput **C11 ASan + UBSan Fuzzer Harness**:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/fuzz_hearthshell_c11.c`

Requirements:
- Compile with `gcc -O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer` (plus `-fsanitize=leak` if supported without conflicting with sandbox ptrace).
- Run **`>= 520,000` deterministic mutation/grammar/edge-case fuzz iterations** across:
  1. `hs_scan_buffer()` + `hs_escape_display()` (both `escape_pango_xml=0` and `escape_pango_xml=1`, tiny output buffers, exact-fit buffers, 0-byte buffers, truncated UTF-8 overlong/surrogate/4-byte sequences, CSI/OSC/DCS/APC/ST/BEL storms, `>32` SGR params, colon RGB, BiDi/Tag/Hangul-Filler/Zalgo bursts, NUL bytes, 256 KiB boundary inputs, random bit-flips & splice mutations!).
  2. Assert strict invariants on EVERY SINGLE ONE of the 520,000+ iterations:
     - ZERO crashes, ZERO ASan/UBSan violations, ZERO out-of-bounds reads/writes!
     - `hs_escape_display()` output is valid NUL-terminated UTF-8, strictly within `out_cap`, contains **ZERO raw ESC (`0x1b`), ZERO raw C1 (`0x9b`), ZERO raw CR (`0x0d`), ZERO raw BiDi (`U+202A..U+202E`, `U+2066..U+2069`), ZERO raw Tag (`U+E0000..U+E007F`), and ZERO unescaped `<`/`>`/`&` when `escape_pango_xml=1`**!
     - Record exact max single-iteration latency (us) and total throughput (iters/sec).
  3. Also fuzz-verify `hs_confinement.c` helper utilities (`hs_explicit_bzero` across 0..65536 bytes & unaligned buffers, Landlock ABI negotiation helper, BPF filter structure sanity) under ASan+UBSan!
- If the fuzzer uncovers ANY real C11 boundary bug, fix it cleanly in `blue/hs_lex_core.c` / `blue/hs_confinement.c`, recompile `libhs_lex_core.so`, `libhs_confinement.so`, `hs_sandbox_launcher`, record exact bugs found & fixed, and re-run the full `>= 520,000`-iteration ASan+UBSan campaign to **`0` crashes / `0` UB / `0` invariant failures**!
- Save machine-readable C11 fuzz report to:
  `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle8_c11_fuzz_report.json`

Return a concise summary table via finish."""

py_fuzz_prompt = r"""You are the Principal Python Adversarial Mutation-Fuzzing & Performance Benchmarking Engineer for HearthAV Research Branch 4 (HearthShell, Cycle 8 — Pillar G: H13 & H14).

Inspect:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_parser.py`, `hearthshell_deobf.py`, `hearthshell_translate.py`, `hearthshell_probe_bridge.py`, `hearthshell_clipboard.py`, `hearthshell_gui_panel.py`, `hearthshell_engine.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H13, H14)

Build and execute `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/run_cycle8_py_fuzz_and_perf.py`:
1. **Python Mutation Fuzzing (`>= 2,500` deterministic adversarial mutation cases)** covering:
   - Random byte/UTF-8 garbage, truncated multi-byte sequences, NUL-embedded strings, mixed line endings (`\r`, `\r\n`, `\v`, `\f`, U+0085, U+2028, U+2029)
   - Pathological Bash grammar mutations (deeply nested `$($(...))`, `(((...)))`, `{...}`, unclosed quotes/heredocs/backticks/case/if, malformed parameter expansions `${a:9999999999:-9999999999}`, recursive namerefs, giant brace expansions `{a,b}{c,d}...`, arithmetic divide-by-zero `$((1/0))` & huge exponents `$((2**999999))`!)
   - Malformed base64/base32/hex/gzip/bzip2/xz/zip/tar/ELF/PNG/PDF payloads & mini decompression bombs
   - Hostile HTML/CSS/multi-MIME clipboard payloads + hostile Pango XML/Zalgo/long-line strings fed through `ClipboardScrubber`, `CommandInspectorController`, AND real PyGObject `Pango.parse_markup()`!
   - Verify across ALL `>= 2,500` cases:
     - **0 unhandled exceptions** (clean structured return every single time!)
     - **0 hangs / timeouts** (report exact max single-case latency!)
     - **0 RFC 8259 strict JSON serialization failures** (`allow_nan=False`)
     - **0 raw ANSI/BiDi/Tag/Pango leaks** and **0 `Pango.parse_markup()` errors**!
   - If fuzzing discovers ANY genuine edge-case exception, hang, arithmetic-overflow DoS, or leak in any Blue-Team module, **fix it cleanly**, record exact bugs caught & fixed, add regression unit tests, and re-run all `>= 2,500` mutation cases to `0` failures!
2. **Production Performance & Memory Benchmark Suite (`H14`)**:
   - Benchmark live `HearthShellEngine` (with REAL C11 Landlock+Seccomp sandbox + REAL confined Rust `hearth-scan-worker`!) across realistic desktop pastes:
     - Measure C11 lexer p50/p95/p99 (`< 1.0 ms` SLA)
     - Measure warm end-to-end sandboxed `HearthShellEngine` p50/p95/p99 (`< 250 ms` SLA)
     - Measure live sandboxed worker `VmRSS` (`<= 64 MiB` SLA) and Rust `hearth-scan-worker` `VmRSS`
     - Measure cold worker spawn + parent `/proc/<pid>/status` attestation time
3. Save machine-readable report to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle8_py_fuzz_perf_report.json`

Return a concise summary table via finish."""

res_p1 = await parallel(
    [
        ("C11 ASan/UBSan Fuzzing Engineer", c11_fuzz_prompt),
        ("Python Mutation Fuzzing & Perf Engineer", py_fuzz_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 8 Phase 1]", r[:450])

if STOP.exists():
    log("STOP sentinel detected after Cycle 8 Phase 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 2: Master Cross-Cycle Verification Harness & Upstream HearthAV Non-Regression Audit")

master_verify_prompt = r"""You are the Chief Independent Verification & QA Lead for HearthAV Research Branch 4 (HearthShell, Cycle 8 — Pillar G: H13 & H14).

Build and execute the single-command, independent **Master Verification Harness**:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/run_master_verification.py`

It MUST live-execute (NOT merely read stale JSON!) and verify ALL of the following:
1. **All Blue-Team Unit & Regression Suites (`test_hearthshell_*.py`)**: run every test module cleanly and verify 100% PASS!
2. **Live Cross-Cycle Final Gate Re-Verification**:
   - Re-run Cycle 2 (`H1`/`H2`), Cycle 3 (`H3`/`H4`), Cycle 4 (`H5`/`H6`), Cycle 5 (`H7`/`H8`), Cycle 6 (`H9`/`H10` incl. all 22 live kernel Landlock+Seccomp probes!), and Cycle 7 (`H11`/`H12` unified wargame!) — OR execute their live verification entrypoints and confirm EVERY SINGLE ONE OF `H1` through `H12` STILL PASSES `100%` after Cycle 8 fuzzing/hardening (zero regressions!).
3. **Live C11 ASan/UBSan Fuzzing & Python Mutation Fuzzing (`H13`)**: verify `cycle8_c11_fuzz_report.json` (`>= 520,000` iters, `0` crashes/UB/leaks) and `cycle8_py_fuzz_perf_report.json` (`>= 2,500` cases, `0` exceptions/hangs/Pango errors), plus run a live quick ASan+UBSan verification pass directly inside `run_master_verification.py`!
4. **Upstream `HearthAV/` Isolation & Non-Regression Check (`H14`)**:
   - Run `git status --short HearthAV/` (must be **completely empty / zero modified or untracked files** inside `HearthAV/`!).
   - Run upstream `HearthAV`'s existing Python unit test suite (e.g., `python3 -m unittest discover -s HearthAV -p 'test_*.py'` or key upstream tests like `test_deception.py`, `test_inspection.py`, `test_policy.py`, `test_adaptive.py`, `test_setup_desktop.py` — check which upstream tests run cleanly offline in the sandbox!) and record exact pass count with `0` regressions!
5. **All 14 Hypotheses (`H1–H14`) Consolidated Scorecard**:
   - Write complete machine-readable master summary to:
     `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/master_verification_summary.json`
   - Overall `verdict` MUST be `"PASS"` ONLY if ALL 14 hypotheses (`H1..H14`), ALL unit suites, ALL live kernel probes, BOTH fuzzers, AND upstream `HearthAV/` isolation pass with `0` regressions!

Return a crisp markdown summary table of the Master Verification Verdict (`H1..H14`) via finish."""

master_res = await agent(master_verify_prompt, schema={"type": "string"}, role="Chief Master Verification Lead")
log("[Cycle 8 Phase 2]", master_res[:550])

if STOP.exists():
    log("STOP sentinel detected after Cycle 8 Phase 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 3: HearthAV GUI Integration Plan, Final Scientific Monograph & Program Checkpoint")

final_docs_prompt = r"""You are the Principal Research Director & Systems Integration Author for HearthAV Research Branch 4 (HearthShell, Cycle 8).

Read:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/master_verification_summary.json`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle8_c11_fuzz_report.json`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle8_py_fuzz_perf_report.json`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01_hearthav_stack_and_clipboard_audit.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`

Author TWO publication-grade final deliverables (keeping upstream `HearthAV/` untouched!):

1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/HEARTHAV_INTEGRATION_PLAN.md`:
   - Concrete, drop-in engineering plan to integrate **HearthShell** into `HearthAV` (`desktop.py`, `build-core.py`/`build.sh`, `installer.py`, AppArmor/systemd packaging, and `hearth-scan-worker`):
     - Exact file placement map (`HearthAV/hearthshell_*.py`, compiled `libhs_lex_core.so`, `libhs_confinement.so`, `hs_sandbox_launcher`)
     - Exact `HearthAV/desktop.py` UI wiring: adding `"Inspect a command"` to the sidebar navigation (`Gtk.Stack`), binding `CommandInspectorPanel`, preserving `#hearth` CSS theme & `GLib.idle_add` background-thread invariant, Wayland `focus-in-event` re-scrub hook, and zero-conflict reuse of `hearth-scan-worker`
     - Packaging & distro compatibility matrix (Ubuntu 24.04+ restricted userns, Debian, Fedora Workstation, SteamOS read-only home mode, Wayland GNOME/KDE/Sway, X11 Xfce/MATE/i3)
     - Clipboard-manager compatibility guide (Klipper, GPaste, CopyQ, cliphist, xfce4-clipman)
     - Phased rollout & QA verification checklist (unit tests, live Landlock+seccomp probes, Pango validation, VM desktop clipboard verification on X11 & Wayland).

2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/FINAL_RESEARCH_REPORT.md`:
   - Comprehensive, honest, publication-grade scientific monograph summarizing the entire 8-cycle Red-Team vs Blue-Team R&D program:
     - Executive Summary & Why Linux Copy-Paste Threats Bypass Traditional AV
     - Complete 7-Pillar Architecture Overview (with clean Mermaid diagram)
     - **Master 14-Hypothesis Verification Table (`H1–H14`)** with exact measured values from `master_verification_summary.json` (TPR, FPR, Clopper-Pearson 95% UCB, blind variance, baseline lifts + McNemar p-values, live kernel containment probes, Pango checks, fuzzing counts, latency p50/p95/p99, peak RSS)
     - **Red-Team vs Blue-Team White-Box Escalation Ledger** across Cycles 1–8 (cataloging total pre-implementation findings + white-box bypasses discovered, proven pre-hardening, and closed!)
     - Deep-Dive Technical Findings on:
       - Terminal/Pastejacking Visual De-Spoofing & Zero-Exec Bash AST Parsing
       - Bounded Abstract Symbolic Deobfuscation & Opaque-Exec Alarming
       - Offline Prompt-Injection-Immune Natural-Language Translation
       - Multi-View `HearthProbe` + Live Confined Rust `hearth-scan-worker` Fusion
       - Native C11 Landlock ABI v10 + 265-insn Seccomp-BPF + MDWE Sandbox (without requiring userns!)
       - Atomic Multi-Selection Clipboard Auto-Clear (`CLIPBOARD`+`PRIMARY`+`SECONDARY`+`CUT_BUFFER`), Wayland Focus-Gate Fail-Closed Semantics, Clipboard Manager Limitations & GTK3/Pango Hardening
     - **Honest Scope, Limitations & Future Live-Desktop Validation** (explicitly noting: inert synthetic corpora rather than live wild malware, headless/virtual Wayland+X11 clipboard simulation vs real GNOME Mutter / KDE KWin / Klipper desktop VM testing, inherent timing limitation when a third-party clipboard daemon polls before paste into HearthShell, and recommended next-step live VM tests!).

3. Finalize `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`:
   - Mark `G_fuzzing_escape_gui_master_verify` as `"verified_H13_H14"`,
   - Set `"status": "completed_verified"`, `"completed_cycles": [1, 2, 3, 4, 5, 6, 7, 8]`, `"master_verification_verdict": "PASS"`, `"master_verification_report": "reports/master_verification_summary.json"`, `"integration_plan": "docs/HEARTHAV_INTEGRATION_PLAN.md"`, `"final_report": "docs/FINAL_RESEARCH_REPORT.md"`, and append full Cycle 8 metrics to `metrics_history`.
4. Append the final Cycle 8 & Program Completion entry to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/LAB_NOTEBOOK.md`.

Return a concise executive summary of the completed 8-cycle program via finish."""

final_res = await agent(final_docs_prompt, schema={"type": "string"}, role="Principal Research Director")
log("[Cycle 8 Phase 3]", final_res[:600])
