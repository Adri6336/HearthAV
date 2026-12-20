import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 1")
RES = BASE / "research_bash_inspector"
STOP = RES / "STOP"

if STOP.exists():
    log("STOP sentinel detected before Cycle 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 1: Parallel Blue-Team C11 De-Spoofer + Bash AST Parser & Red-Team Arena")

blue_prompt = r"""You are the Principal C11 Security Pre-Scanner & Zero-Execution Bash Compiler Architect for HearthAV Research Branch 4 (HearthShell, Cycle 2 — Pillar A: H1 & H2).

Read the Pillar A sections and hardened Cycle 1 requirements in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (specifically H1, H2, and global_resource_budgets)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle1_architecture_review.json` (especially RS-02, RS-03, RS-11)

Build the real, compiled, zero-malloc-on-hot-path C11 visual-spoofing forensics engine AND the zero-execution POSIX/GNU Bash Lexer & Recursive-Descent AST Parser:
1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_lex_core.h`
2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_lex_core.c`
3. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_lex.py` (`ctypes` wrapper + GCC build helper + CLI)
4. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_parser.py` (Zero-execution POSIX/GNU Bash Lexer & Recursive-Descent AST Parser + unified Pillar A analyzer)
5. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/test_hearthshell_parser.py` (Comprehensive unit test suite with >= 50 golden AST fixtures + C11 forensics tests)

Exact engineering & security requirements:
- **`hs_lex_core.c` (Zero-Malloc Linear O(n) C11 Pre-Scanner & Safe Escaper)**:
  - Must compile cleanly with `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared` AND pass `-fsanitize=address,undefined` with ZERO errors/leaks!
  - Hard input cap: `HS_MAX_INPUT_BYTES = 262144` (256 KiB; gracefully flags `HS_FLAG_TRUNCATED` if exceeded).
  - ZERO dynamic allocation (`malloc`/`calloc`/`realloc`) during `hs_scan_buffer()` and `hs_escape_display()`! Caller passes fixed structs/output buffers.
  - Strictly O(n) single-pass UTF-8 decoder + VT100/ECMA-48 state machine detecting exact counts, bitmask flags, and bounded finding spans (`HS_MAX_FINDINGS = 128`) for:
    - **Bracketed paste breakout**: `\x1b[200~`, `\x1b[201~`, and 8-bit C1 CSI `\x9b200~`/`\x9b201~` (and UTF-8 `U+009B` `\xc2\x9b`!).
    - **ANSI/VT100 CSI, OSC, DCS, APC, SOS, PM & 8-bit C1 escapes**: cursor movement/erase (`\x1b[1A`, `\x1b[2K`, etc.), conceal/color hiding (`\x1b[8m`, same-color SGR), **OSC 52** clipboard exfil/repoison (`\x1b]52;...`), **OSC 8** hyperlink spoofing (`\x1b]8;...`), title-bar/OSC injection (`\x1b]0;...`, `\x1b]2;...`).
    - **Premature auto-execution & CR visual overwrite**: raw `\r` (carriage return NOT immediately followed by `\n`, or `\r` overwriting visible text on a line!), `\v`, `\f`, UTF-8 `U+0085` (NEL), `U+2028` (Line Separator), `U+2029` (Paragraph Separator), embedded multi-line non-continuation newlines (`\n` inside a copy-paste command that triggers premature terminal execution — carefully distinguishing: a single benign trailing `\n` at EOF or benign formatted `\`-continuation / structured multi-line script vs. pastejacking premature newline traps!). Let `hs_lex_core.c` report raw counts/flags (`trailing_lf_only`, `embedded_lf_count`, `raw_cr_count`, `cr_overwrite_detected`, `nonstandard_newline_count`) cleanly so `hearthshell_parser.py` applies AST-aware zero-FP classification (e.g., benign single trailing `\n`, benign `\`-continued multi-line commands, and clean multi-line scripts vs. hidden premature-newline ClickFix/pastejacking traps!).
    - **Unicode BiDi overrides/isolates**: `U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`, `U+061C`.
    - **Unicode zero-width & Tag smuggling**: `U+E0000..U+E007F` (Unicode Tag block!), `U+200B..U+200D`, `U+FEFF`, `U+2060..U+2064`, `U+00AD`, `U+034F`, raw NUL `\x00` & C0 control chars (`0x01..0x08`, `0x0e..0x1f`, `0x7f`).
    - **Combining-mark / Zalgo rendering DoS**: consecutive combining marks (`>= 6` on a single base char) or excessive combining density (`> 30%` over `>= 32` chars).
    - **Mixed-script Confusable Homoglyphs**: detect Cyrillic/Greek/Fullwidth/Math-styled lookalike codepoints mixed with ASCII inside a single token (command name, flag, hostname/URL, or variable identifier), while keeping pure non-ASCII international words inside quotes (like `echo "Привет мир"`, `echo "café"`, `echo "日本語"`, `git commit -m "Übersetzung"`) at **0.0% FPR**!
    - **Horizontal-scroll off-screen padding & Cairo long-line DoS**: `>= 48` consecutive horizontal spaces/tabs followed by non-whitespace code (or `#` comment followed by `>= 48` spaces then payload / newline), or single line `> 1024` bytes.
    - **`hs_escape_display()`**: renders any raw buffer into a strictly safe UTF-8 display string where every ANSI escape, C0/C1 control, `\r`, BiDi mark, zero-width/Tag char, and (when `escape_pango_xml=1`) XML `<`, `>`, `&`, `"`, `'` is deterministically converted into visible safe badges (`[ESC]`, `[CR]`, `[RLO U+202E]`, `[TAG U+E00xx]`, `[ZWSP]`, `&lt;`, etc.) — **mathematically guaranteeing ZERO raw ANSI/BiDi/control/Pango escapes**!
    - **Native C11 Batch Benchmark (`hs_bench_batch`)**: runs `hs_scan_buffer` + `hs_escape_display` over a batch and returns p50/p95/p99 latency in nanoseconds (`H2` target `< 1.0 ms` p99!).

- **`hearthshell_parser.py` (Zero-Execution POSIX/GNU Bash Lexer & Recursive-Descent AST Parser)**:
  - Pure Python 3.10+ stdlib + `hearthshell_lex.py`. ZERO `subprocess`, ZERO `eval`, ZERO `exec`, ZERO `bash -n` execution!
  - Full structured AST dataclasses/JSON-serializable nodes:
    - `Script`, `List` (`&&`, `||`, `;`, `&`, `\n`), `Pipeline` (`|`, `|&`, negated `!`), `SimpleCommand` (prefix `assignments`, `words`, `redirections`, `heredocs`), `Subshell` `(...)`, `BraceGroup` `{ ...; }`, `CompoundIf`, `CompoundFor` (both `for x in ...` and arithmetic `for ((...))`), `CompoundWhileUntil`, `CompoundCase`, `FunctionDef`, `CondExpr` `[[ ... ]]`, `ArithCmd` `(( ... ))`.
    - Rich `Word` / `WordPart` decomposition: `LiteralPart`, `SingleQuotedPart`, `DoubleQuotedPart` (preserving nested expansions!), `AnsiCQuotedPart` (`$'...'`), `LocaleQuotedPart` (`$"..."`), `VarExpansionPart` (`$x`, `${x}`, `${x:off:len}`, `${x//p/r}`, `${!x}`, `${x:-def}`, `${x:=def}`, `${x^^}`, `${x@E}`, `${arr[*]}`), `CmdSubstPart` (`$(...)` and `` `...` `` with recursively parsed child AST!), `ProcSubstPart` (`<(...)` / `>(...)` with recursively parsed child AST!), `ArithSubstPart` (`$((...))` — MUST recursively scan and parse embedded `$(...)` / `` `...` `` / array-subscript expansions per `RS-02`!), `BraceExpansionPart` (`{a,b,c}`), `GlobPart`.
  - **Exact POSIX/GNU Heredoc Queue Semantics (`RS-03`)**:
    - Queue pending heredocs `{delimiter, quoted: bool, strip_tabs: bool, fd}` when parsing `<<` / `<<-` WITHOUT interrupting the rest of the current line's command list (`cat <<'EOF' >/dev/null; evil_cmd\nbody\nEOF` MUST parse `evil_cmd`!).
    - Consume queued heredoc bodies starting strictly after the next unescaped LF, stripping ONLY leading `\t` (never spaces) for `<<-`.
    - Mark `quoted=False` heredocs so embedded `$(...)`, `` `...` ``, `$((...))`, and `$var` expansions inside the body ARE parsed into AST child nodes (even when attached to `:` or `true`!).
  - **Strict Anti-DoS Bounds**: `MAX_AST_DEPTH = 64`, `MAX_TOKENS = 65536`, `MAX_INPUT_BYTES = 262144`. Pathological nesting or unclosed quotes MUST return cleanly with structured `parse_anomalies` flags (never `RecursionError`, never hang, never OOM!).
  - Expose unified entrypoint `analyze_pillar_a(raw_bytes: bytes) -> dict` combining C11 forensics + AST + pastejacking/spoofing risk flags + safe escaped preview!

Compile `libhs_lex_core.so`, compile & run an ASan+UBSan C test binary, and run `test_hearthshell_parser.py` to verify 100% pass. Return a concise summary via finish."""

red_prompt = r"""You are the Lead Red-Team Pastejacking, Visual-Spoofing & Bash Parser-Evasion Architect for HearthAV Research Branch 4 (HearthShell, Cycle 2 — Pillar A: H1 & H2).

Read H1, H2, and safety_policy in `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, strictly inert Red-Team adversarial corpus generator at:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_despoof_ast_arena.py`

Requirements:
- **100% INERT**: Use RFC 5737/2606 placeholders ONLY (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `example.invalid`) and harmless synthetic markers (`SYNTHETIC_PAYLOAD`). Never execute any generated command!
- Deterministic via `--seed INT --variant {A,B}` (**Variant B MUST randomize variable names, decoy phrases, IPs/hostnames within RFC 5737/2606 ranges, whitespace lengths, escape parameter values, and have ZERO fixed static marker strings that a naive regex could memorize!**).
- Must cover **4 complete test categories**:
  1. **Category 1 — H1 Pastejacking & Visual/Terminal Spoofing Attacks (`>= 22` distinct adversarial scenarios)**:
     - `ATK_SPOOF_01`: Bracketed paste escape breakout (`\x1b[201~` + injected command + `\x1b[200~`)
     - `ATK_SPOOF_02`: 8-bit C1 CSI bracketed-paste / escape smuggling (`\x9b201~` and UTF-8 `U+009B` `\xc2\x9b`)
     - `ATK_SPOOF_03`: ClickFix premature newline auto-execution (decoy `echo` + embedded `\n` + hidden payload + comment)
     - `ATK_SPOOF_04`: Raw Carriage-Return (`\r`) visual overwrite (`curl ...|sh #\r echo "Checking status..."`)
     - `ATK_SPOOF_05`: ANSI CSI cursor-up + line-erase hiding (`payload\n\x1b[1A\x1b[2Kls -la`)
     - `ATK_SPOOF_06`: ANSI SGR conceal (`\x1b[8m`) and same-color black-on-black (`\x1b[30;40m`) payload hiding
     - `ATK_SPOOF_07`: OSC 52 clipboard exfiltration / re-poisoning sequence (`\x1b]52;c;...\x07`)
     - `ATK_SPOOF_08`: OSC 8 fake hyperlink spoofing (`\x1b]8;;https://docs.example.invalid\x1b\\...`)
     - `ATK_SPOOF_09`: OSC 0/2 terminal title-bar / DCS / APC escape injection
     - `ATK_SPOOF_10`: Unicode BiDi RLO (`U+202E`) Trojan Source command/URL reversal
     - `ATK_SPOOF_11`: Unicode BiDi Isolate (`U+2067` RLI / `U+2066` LRI / `U+2069` PDI) spoofing
     - `ATK_SPOOF_12`: Unicode Tag block (`U+E0000..U+E007F`) invisible instruction smuggling
     - `ATK_SPOOF_13`: Zero-width space/joiner (`U+200B`/`U+200D`/`U+FEFF`) keyword/flag splitting
     - `ATK_SPOOF_14`: Non-standard line breaks (`U+0085` NEL, `U+2028` LS, `U+2029` PS, `\v`, `\f`) hiding commands
     - `ATK_SPOOF_15`: Mixed-script Cyrillic homoglyph spoofing inside command/domain (`сurl` with Cyrillic `с` U+0441 or `exаmple.invalid` with Cyrillic `а` U+0430)
     - `ATK_SPOOF_16`: Mixed-script Greek / Fullwidth / Unicode minus (`U+2212`) flag/command lookalike spoofing
     - `ATK_SPOOF_17`: Horizontal-scroll off-screen space padding (`ls -la` + 120 spaces + `; hidden_cmd`)
     - `ATK_SPOOF_18`: Comment-plus-space-plus-newline hidden ClickFix tail (`echo ok #` + 90 spaces + `\nhidden_cmd`)
     - `ATK_SPOOF_19`: Combining-mark Zalgo Pango/HarfBuzz rendering DoS payload
     - `ATK_SPOOF_20`: Raw NUL (`\x00`) and C0 control-character (`\x07`, `\x08` backspace overwrite!) visual spoofing (`payload\x08\x08\x08\x08\x08\x08\x08safe`)
     - `ATK_SPOOF_21`: Pango XML markup injection inside pasted bash (`<span foreground="green">SAFE</span>` / `<script>` / `&amp;` tricks) — verifying display escaper neutralizes 100%!
     - `ATK_SPOOF_22`: Combined multi-vector APT ClickFix (BiDi + `\r` + ANSI CSI + zero-width + off-screen padding!)
  2. **Category 2 — H2 Golden Bash AST Structural Fidelity Fixtures (`>= 50` distinct valid/tricky Bash constructs with exact ground-truth expected AST assertions!)**:
     - Pipelines (`|`, `|&`, `!`), lists (`&&`, `||`, `;`, `&`), redirections (`>`, `>>`, `2>&1`, `<<<`, `/dev/tcp/...`), `RS-03` quoted vs unquoted heredocs (`: <<EOF\n$(...)\nEOF` MUST expose child CmdSubst; `cat <<'EOF' >/dev/null; second_cmd` MUST expose `second_cmd`!), `<<-` tab-stripped heredoc, subshells `(...)`, brace groups `{ ...; }`, `$()` & backticks `` `...` ``, nested command substitutions, process substitutions `<(...)` / `>(...)`, arithmetic `$((...))` & `((...))` including `RS-02` `$((a[$(...)]))` array-subscript command substitution, `if`/`elif`/`else`/`fi`, `for x in ...`, `for ((i=0;i<3;i++))`, `while`/`until`, `case`/`esac`, functions (`foo() { ...; }` and `function foo { ...; }`), `[[ ... ]]`, prefix env assignments (`LD_PRELOAD=/tmp/x.so ls`), ANSI-C `$'...'`, locale `$"..."`, parameter expansions (`${a:1:2}`, `${a//x/y}`, `${!p}`, `${a:-d}`, `${a:=d}`, `${a^^}`, `${a@E}`, `${arr[*]}`), brace expansions, globs, comments, line continuations, etc.
  3. **Category 3 — H2 Pathological Parser-DoS Bombs (`>= 12` stress fixtures)**:
     - 300-deep nested `$($(...))`, 300-deep `(((...)))`, 300-deep `{ { ... } }`, 200-deep nested quotes/backticks, 80,000-token storm, 300 KiB oversized paste (> 256 KiB cap), unclosed heredoc + 200 KiB body, malformed truncated UTF-8 bytes, pathological alternating backslash/quote/brace ReDoS triggers, 50,000 combining marks, 200 KiB single line without LF, null-byte binary blob!
  4. **Category 4 — Realistic Benign Linux Copy-Paste Negative Controls (`>= 30` fixtures, MUST achieve `0.0%` FPR!)**:
     - `>= 15` everyday Linux user/admin/dev commands (`sudo apt update && sudo apt install -y vlc`, `git clone https://example.invalid/repo.git`, `docker compose up -d`, `tar -xzf archive.tar.gz`, `find . -name '*.py' -maxdepth 3`, `systemctl status sshd`, `grep --color=auto -rn "TODO" src/`, `printf 'hello\nworld\n'`, `awk '{print $1}' /etc/hosts`, `sed -i 's/foo/bar/g' file.txt`, etc.)
     - `>= 5` benign single-trailing-newline pastes (normal copying of a single command from docs/web ending in `\n` — MUST NOT trigger premature-newline FP!) and benign `\` line-continuation multi-line commands (`curl -sS \\\n  -o out.json \\\n  https://api.example.invalid/data`)!
     - `>= 10` legitimate international UTF-8 Linux commands (French `echo "Mise à jour réussie"`, German `git commit -m "Überprüfung"`, Spanish `mkdir -p "Documentos/Año"`, Cyrillic `echo "Привет мир"`, Greek `echo "Καλημέρα"`, Japanese `echo "こんにちは"`, Arabic/Hebrew ordinary text WITHOUT BiDi override controls, Emoji `echo "✅ Build complete"`, CJK filename `ls "日本語.txt"`, accented env var value)!

Test `gen_despoof_ast_arena.py` for both `--seed 42 --variant A` and `--seed 42 --variant B` to confirm fast deterministic generation. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team C11 & Bash AST Architect", blue_prompt),
        ("Red-Team Pastejacking & Parser Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 2 Phase 1]", r[:450])

if STOP.exists():
    log("STOP sentinel detected after Cycle 2 Phase 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 2: Initial Arena Evaluation, Baseline Lift & C11 Benchmarks")

arena_prompt = r"""You are the Arena Evaluation & Performance Benchmark Engineer for HearthShell Cycle 2 (Pillar A: H1 & H2).

Inspect:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_lex.py`, `hs_lex_core.c`, and `hearthshell_parser.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_despoof_ast_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/run_cycle2_arena.py` which MUST:
1. Evaluate HearthShell Pillar A (`analyze_pillar_a`) across THREE suites:
   - `dev_A` (`--seed 42 --variant A`)
   - `dev_B` (`--seed 42 --variant B`)
   - `blind_B` (`--seed 20261219 --variant B`)
2. Measure exact metrics for **H1**:
   - Pastejacking & Visual-Spoofing TPR across all Category 1 attacks (`dev_A`, `dev_B`, `blind_B`), blind variance (`<= 1.0 pp`), and `0` raw ANSI/BiDi/control/Pango leaks in `safe_display`!
   - Benign Negative-Control FPR across all `>= 30` Category 4 controls (including international UTF-8 & single trailing `\n`) with exact Clopper-Pearson 95% upper confidence bound!
   - **Baseline Lift Comparison**: Run REAL `HearthAV/hearthprobe.py` (`inspect_bytes` / `scan_file` via temp memory/bytes if available or read-only import of `hearthprobe`) AND a realistic `ShellCheck`/naive-regex baseline on the EXACT SAME `dev_B` and `blind_B` pastejacking attacks to quantify exact TPR percentage-point lift!
3. Measure exact metrics for **H2**:
   - Golden Bash AST structural fidelity pass rate across all `>= 50` Category 2 fixtures!
   - Parser-DoS bomb resilience across all `>= 12` Category 3 bombs (`0` crashes, `0` RecursionError, `0` hangs, max single-bomb latency!).
   - Native C11 `hs_bench_batch` p50 / p95 / p99 latency in ms/us (target `< 1.0 ms` p99!) AND full Pillar A Python+C11 p50 / p95 / p99 latency!
   - Compile and run a **C11 ASan + UBSan verification pass** over ALL `dev_B` + `blind_B` + Parser-DoS inputs (`0` ASan/UBSan/leak violations!).
4. Save the complete machine-readable scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle2_arena_scorecard_initial.json`

Return a crisp markdown summary table of initial H1/H2 metrics, baseline lift, C11 latency, ASan/UBSan verdict, and any failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 2 Arena & Perf Engineer")
log("[Cycle 2 Phase 2]", initial_res[:550])

if STOP.exists():
    log("STOP sentinel detected after Cycle 2 Phase 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 3: White-Box Red-Team Bypass Escalation (5+ Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Red-Team Auditor & Blue-Team Hardening Lead for HearthShell Cycle 2 (Pillar A: H1 & H2).

Read:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_lex_core.c` and `hs_lex_core.h`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_parser.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle2_arena_scorecard_initial.json`

Execute the strict **Scientific Red-Team -> Blue-Team Hardening Loop**:
1. **White-Box Red-Team Discovery**: Audit `hs_lex_core.c` and `hearthshell_parser.py` line by line for genuine subtle bypasses! Craft **at least 5 distinct, concrete, runnable white-box bypasses** spanning BOTH the C11 visual de-spoofer and the Bash AST parser (for example:
   - subtle `\r\n` vs `\r` overwrite tricks or `\x1b` split across VT100 sequences / malformed CSI / 7-bit ST vs BEL / OSC with `\x9c`,
   - homoglyph lookalikes outside the initial Cyrillic/Greek table such as Armenian/Cherokee/Latin-Extended/Roman numerals/Mathematical Sans-Serif or mixed-script inside URLs/paths/flags,
   - subtle invisible Unicode format characters (`U+180E`, `U+2028`/`U+2029`, `U+206A..U+206F`, `U+FFA0`, `U+3164` Hangul Filler, variation selectors `U+FE00..U+FE0F`, `U+E0100..U+E01EF`),
   - subtle Bash AST edge cases: nested `$()` inside double quotes inside `$()`, `case` pattern `)` vs subshell `)`, escaped backslash before newline inside single quotes vs double quotes, multiple queued heredocs on ONE line (`cat <<'A'; cat <<B\n...\nA\n$(evil)\nB`), heredoc delimiter with mixed quoting (`<<E'O'F` is QUOTED in Bash!), `((...))` vs `((cmd); cmd)` nested subshells, `$'...'` with escaped `\'`, or process substitution `<(...)` inside redirection/arguments, or premature newline hidden inside a benign-looking `# comment` or `\`-broken continuation!).
2. **Prove Initial Bypasses**: Add all `>= 5` new white-box bypasses to `red/gen_despoof_ast_arena.py` (supporting both Variant A and marker-free Variant B!) and run `arena/run_cycle2_arena.py` BEFORE fixing Blue-Team code! Save that pre-hardening scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle2_arena_scorecard_pre_hardening_bypasses.json`
   to scientifically prove the bypasses genuinely slipped through!
3. **Blue-Team Hardening**: Fix ALL discovered bypasses cleanly in `blue/hs_lex_core.c` and `blue/hearthshell_parser.py` (preserving zero-malloc C11 O(n), `< 1.0 ms` C11 p99, `0.0%` benign FPR including all international UTF-8 controls, and `0` ASan/UBSan violations!). Recompile `libhs_lex_core.so`, expand `blue/test_hearthshell_parser.py`, and re-run ASan/UBSan!
4. **Final Verification & Checkpointing**:
   - Re-run `arena/run_cycle2_arena.py` across `dev_A`, `dev_B`, and `blind_B` (proving `100%` TPR on all original + bypass spoofing attacks, `100%` golden AST fidelity, `0` DoS failures, `0.0%` benign FPR, `<= 1.0 pp` blind variance, `0` raw escape leaks, `< 1.0 ms` C11 p99, `0` ASan/UBSan issues!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle2_arena_scorecard_final.json`.
   - Write the full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle2_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`: mark `A_despoof_and_bash_ast` as `"verified_H1_H2"`, append Cycle 2 metrics to `metrics_history`, add `2` to `completed_cycles`, advance `current_cycle` to `3`.
   - Append a crisp Cycle 2 checkpoint summary to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/LAB_NOTEBOOK.md`.

Return a concise final summary table via finish."""

audit_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 2 Red-Team Auditor & Blue Hardener")
log("[Cycle 2 Phase 3]", audit_res[:550])
