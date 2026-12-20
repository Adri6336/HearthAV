# HearthShell Cycle 2 (Pillar A: H1 & H2) — Principal White-Box Red-Team Audit & Blue-Team Hardening Report

**Date:** 2026-12-19  
**Scope:** Pillar A — Zero-Malloc C11 Visual De-Spoofer & Safe Display Escaper (`blue/hs_lex_core.c`, `blue/hs_lex_core.h`, `blue/hearthshell_lex.py`) and Zero-Execution POSIX/GNU Bash Recursive-Descent AST Parser & Virtual Terminal Diff (`blue/hearthshell_parser.py`)  
**Hypotheses Evaluated:** `H1` (Pastejacking / Visual Spoofing TPR, Zero Raw Leaks, 0.0% Benign FPR, Baseline Lift) & `H2` (Golden Bash AST Structural Fidelity, Parser-DoS Resilience, Native C11 `< 1.0 ms` p99 SLA, ASan/UBSan Memory Safety)  
**Final Verdict:** **`H1: PASS` | `H2: PASS` | `READY_FOR_CYCLE_3`**

---

## 1. Executive Summary — Before vs. After Scientific Progression

Following the strict **White-Box Red-Team → Proof-of-Bypass → Blue-Team Hardening → Blind Verification** loop, a line-by-line audit of `hs_lex_core.c` and `hearthshell_parser.py` uncovered **12 distinct, concrete, runnable white-box bypasses** (5 in the C11 visual de-spoofer/escaper + 7 in the Bash AST parser), in addition to **2 pre-existing ClickFix/Pango gaps** (`ATK_SPOOF_03`, `ATK_SPOOF_21`), **1 pre-existing padding gap** (`ATK_SPOOF_24`), and **2 C11 256 KiB latency SLA breaches** (`1.56 ms` ASCII / `2.28 ms` UTF-8 spoof vs. `< 1.0 ms` p99 SLA).

All 12 white-box bypasses were added to `red/gen_despoof_ast_arena.py` (with both canonical Variant A and marker-free randomized Variant B) and evaluated **prior to any Blue-Team edits** (`reports/cycle2_arena_scorecard_pre_hardening_bypasses.json`), scientifically proving H1 TPR dropped to `79.31%` (with `36` raw invisible Unicode leaks into `safe_display`) and H2 Golden AST fidelity dropped to `88.89%`. After Blue-Team hardening and C11 SWAR/register-resident optimization, all metrics reached `PASS` across `dev_A`, `dev_B`, and blind held-out `blind_B` (`reports/cycle2_arena_scorecard_final.json`).

| Metric | Initial Baseline (`initial.json`) | Pre-Hardening w/ 12 Bypasses (`pre_hardening_bypasses.json`) | Final Hardened (`final.json`) | Target / SLA | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **H1 Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` | **PASS** |
| **H2 Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` | **PASS** |
| **H1 Spoof TPR (`dev_A` / `dev_B` / `blind_B`)** | 91.67% (22/24) | 79.31% (23/29) | **100.00% (29/29)** | 100% | **PASS** |
| **H1 All Expected Signals Matched** | 21/24 (87.50%) | 21/29 (72.41%) | **29/29 (100.00%)** | 100% | **PASS** |
| **H1 `dev_B` vs `blind_B` TPR Variance** | 0.00 pp | 0.00 pp | **0.00 pp** | `<= 1.0 pp` | **PASS** |
| **H1 Safe-Display Raw Escape Leaks (All Suites)** | 0 | **36** (raw `U+206A`/`U+3164`/`U+FFA0`) | **0** | `0` | **PASS** |
| **H1 Benign Negative-Control FPR (`dev_A`/`dev_B`/`blind_B`)** | 0.00% (0/36) | 0.00% (0/36) | **0.00% (0/36)** | `0.0%` | **PASS** |
| **H1 Benign Clopper-Pearson 95% CI (`blind_B`)** | `[0.0, 0.0974]` (UCB `0.0798`) | `[0.0, 0.0974]` (UCB `0.0798`) | **`[0.0, 0.0974]` (UCB `0.0798`)** | 0 FP | **PASS** |
| **H2 Golden Bash AST Fidelity (`dev_A`/`dev_B`/`blind_B`)** | 100.00% (56/56) | 88.89% (56/63) | **100.00% (63/63)** | `>= 99%` (100%) | **PASS** |
| **H2 Parser-DoS Bombs (Crashes / RecErr / Hangs)** | 0 / 0 / 0 (42 bombs) | 0 / 0 / 0 (42 bombs) | **0 / 0 / 0 (42 bombs)** | `0 / 0 / 0` | **PASS** |
| **H2 C11 Native Worst Realistic p99 (up to 256 KiB ASCII)** | 1.5620 ms (`FAIL`) | 1.0720 ms (`FAIL`) | **0.4441 ms (`PASS`)** | `< 1.0 ms` | **PASS** |
| **H2 C11 Native Worst All-Profiles p99 (256 KiB UTF-8 Spoof)** | 2.2809 ms (`FAIL`) | 2.7913 ms (`FAIL`) | **0.9435 ms (`PASS`)** | `< 1.0 ms` | **PASS** |
| **H2 Full Pillar A (Python+C11) p50 / p95 / p99** | 0.94 / 1.88 / 2.21 ms | 0.97 / 2.18 / 2.82 ms | **0.97 / 1.94 / 2.18 ms** | Bounded | **PASS** |
| **C11 ASan + UBSan + LSan Violations** | 0 (273 inputs) | 0 (297 inputs) | **0 (297 inputs)** | `0` | **PASS** |
| **3-Run Byte-Exact Determinism** | `true` | `true` | **`true`** | `true` | **PASS** |

---

## 2. White-Box Red-Team Discovery & Root-Cause Analysis

### 2.1 C11 Visual De-Spoofer, Safe Escaper & Pillar A Spoofing Findings

| ID | Specimen ID | Component | Root Cause Discovered (Pre-Hardening) | Pre-Hardening Impact | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WB-01** | `ATK_SPOOF_25` | `hs_lex_core.c` (`hs_is_zero_width`, `hs_escape_display`), `hearthshell_parser.py` (`simulate_virtual_terminal`) | Deprecated invisible format controls (`U+206A..U+206F`), Hangul Fillers (`U+3164`, `U+FFA0`, `U+115F`, `U+1160`), Khmer inherent vowels (`U+17B4..U+17B5`), and interlinear anchors (`U+FFF9..U+FFFB`) were omitted from `hs_is_zero_width()`. | **Total evasion (`risk=NONE`, `spoof=[]`) + 36 raw invisible leaks** into `safe_display_utf8` and `safe_display_pango`. | Added all ranges to `hs_is_zero_width()`, `hs_w_zw_badge()` (`[HF U+3164]`, `[HWHF U+FFA0]`, `[INVIS U+XXXX]`), and VT100 simulator skip table. |
| **WB-02** | `ATK_SPOOF_26` | `hs_lex_core.c` (`hs_is_cyrillic_or_greek`, `hs_is_fullwidth_or_math_alpha`, `hs_is_strict_latin_lookalike`) | Confusable script detection was restricted strictly to Cyrillic (`U+0400..U+052F`) and Greek (`U+0370..U+03FF`). Armenian (`U+057D` `ս`, `U+0585` `օ`), Cherokee (`U+13AA` `Ꭺ`), Latin IPA (`U+0251` `ɑ`, `U+0131` `ı`), and Roman numerals (`U+2160..U+217F`: `ⅽ`, `ⅼ`) mixed with ASCII passed silently. | **Total evasion (`risk=NONE`, `spoof=[]`)** on spoofed command and URL tokens. | Extended confusable script tables to Armenian, Cherokee (+ Supplement), IPA/Phonetic Latin, dotless-i, and Roman numerals while preserving `0.0%` FPR on Latin-1 accented (`U+00C0..U+00FF`) and pure non-Latin strings. |
| **WB-03** | `ATK_SPOOF_27` | `hs_lex_core.c` (`hs_scan_buffer`) | Horizontal off-screen padding detector only counted ASCII `' '` (`0x20`) and `'\t'` (`0x09`). Runs of `>= 48` Unicode spaces (`U+2003` EM SPACE, `U+2002` EN SPACE, `U+00A0` NBSP, `U+2000..U+200A`, `U+3000`) bypassed padding detection entirely. | **Total evasion (`risk=NONE`, `spoof=[]`)** pushing chained commands off-viewport. | Added `hs_is_unicode_hspace()` combined horizontal whitespace run scanner (`>= 48` followed by content or in comment) -> `HS_FLAG_HORIZONTAL_PADDING`. |
| **WB-04** | `ATK_SPOOF_28` (+ `ATK_SPOOF_24`) | `hs_lex_core.c` (`hs_scan_buffer` both ASCII & UTF-8 paths) | Padding emission required `next_is_non_lf || in_comment`. Trailing `>= 48` spaces placed after a benign command (outside `#` comment) immediately before an **embedded** `\n<payload>` failed both conditions (`input[pos] == '\n'` and `!in_comment`). | **Total evasion (`risk=INFO`, `spoof=[]`)** on `ATK_SPOOF_28` and missing `horizontal_padding` signal on `ATK_SPOOF_24`. | Updated condition to `has_following_content = (pos < scan_len && (input[pos] != '\n' || (pos + 1U < scan_len)))` so trailing padding before embedded LF is caught while benign EOF/trailing-LF whitespace stays `0%` FP. |
| **WB-05** | `ATK_SPOOF_29` | `hs_lex_core.c` (`hs_csi_sgr_is_conceal`, CSI parser, `hs_parse_osc_code`), `hearthshell_parser.py` (`_CSI_RE`, `_sgr_updates_conceal`) | Three ECMA-48/VT100 parser flaws: (a) bracketed-paste check required `plen == 3 && "200"/"201"`, missing ECMA-48 leading zeros (`ESC[0201~`, `0x9B 0201~`); (b) `hs_csi_sgr_is_conceal()` buffered max 32 ints (overflowing on 33-param `ESC[1;...;8m`) and broke ITU T.416 colon RGB (`38:2::R:G:B;48:2::R:G:B`, where the empty colorspace field parsed as `0` and reset foreground!); (c) `ESC M`/`ESC 7`/`ESC 8`/`ESC c` were not classified as cursor/erase and `hs_parse_osc_code` omitted `0x9C`/`0xC2` ST terminators. | **Downgraded CRITICAL breakout & conceal to generic `ANSI_CSI`** (both `bracketed_paste_breakout` and `ansi_sgr_conceal` missed). | Implemented numeric `hs_csi_bracketed_paste_code()`, unbounded streaming O(n) SGR parser supporting ITU T.416 colon RGB/256 + cross-mode color equivalence, `0x9C`/`0xC2` OSC ST support, and `ESC M/7/8/c` cursor/erase classification. |
| **INIT-01/02** | `ATK_SPOOF_03`, `ATK_SPOOF_21` | `hearthshell_parser.py` (`analyze_pillar_a`) | Two-tier newline logic only escalated `embedded_lf_count > 0` when `spoof_flags` was already non-empty, allowing clean-ASCII ClickFix premature-newline pastejacks (`echo "decoy"\ncurl ... | bash`) and Pango XML markup injection (`<span foreground=...>`) to downgrade to `HS_INFO_MULTILINE_SCRIPT` (`INFO`). | **Missed `ATK_SPOOF_03` and `ATK_SPOOF_21`** (`risk=INFO`, `spoof=[]`). | Added AST-structural `_detect_clickfix_autoexec_newline()` (decoy command followed across embedded LF by pipe-to-shell / download-and-exec) and `_detect_pango_markup_spoof()` (`HS_SPOOF_PANGO_MARKUP`), preserving `0.0%` benign FPR on all multi-line scripts and continuations. |

### 2.2 Zero-Execution POSIX/GNU Bash AST Parser Findings

Every AST bypass below was independently verified against live **GNU Bash 5.1.16** semantics prior to hardening.

| ID | Specimen ID | Construct & Root Cause (Pre-Hardening) | Pre-Hardening Failure Mode | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- |
| **WB-06** | `AST_GOLD_57` | **Nested `$(...)` inside double quotes inside `$(...)`** (`echo $(echo "$(printf "%s" "hi")")`). `_scan_balanced_paren()` tracked a single flat `in_dq` boolean; entering inner `$(` kept `in_dq=True`, so inner `"` flipped `in_dq=False` and corrupted quote/paren balance. | `UNCLOSED_PAREN`, `UNEXPECTED_TOKEN:)` anomalies. | Rewrote `_scan_balanced_paren()` with an explicit per-`$(...)` context frame stack `[in_dq, paren_depth, case_stack, pending_hds]` bounded by `MAX_AST_DEPTH`. |
| **WB-07** | `AST_GOLD_58` | **`case` pattern `)` inside `$(...)`** (`echo $(case a in a) printf '%s' ok ;; esac)`). `_scan_balanced_paren()` had no `case`/`in`/`esac` tracking and treated the pattern delimiter `)` as closing `$(...)`. | `UNCLOSED_CASE`, `UNEXPECTED_TOKEN:;;/esac/)`; **`printf` completely lost** (`subst_commands=[]`). | Added POSIX `case`/`in`/`;;`/`;&`/`;;&`/`esac` state machine per frame in `_scan_balanced_paren()` (supporting both `pat)` and `(pat)`). |
| **WB-08** | `AST_GOLD_59` | **Nested subshells `((cmd1); cmd2)` vs arithmetic `((...))`** (`((echo first); printf '%s' second)`). `_parse_arith_cmd()` rewrote `pos = start_offset + 1` while also pushing a duplicate synthetic `(` onto `_peek_buf` and wrapped the result in `ArithCmd`. | Misclassified as `ArithCmd` instead of `Subshell`; `main_commands=[]`. | Fixed `_parse_arith_cmd()` to rewind cleanly to `start_offset + 1` (without duplicate token) and return a true `Subshell` AST node. |
| **WB-09** | `AST_GOLD_60` | **RS-02 `[[ 'a[$(cmd)]' -eq 0 ]]` arithmetic conditional subscript**. `_parse_cond_expr()` only inspected operands after `-v`; GNU Bash also evaluates arithmetic subscripts (even single-quoted!) on both sides of `-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge`, and after `-R`. | **`printf` command substitution completely invisible** (`subst_commands=[]`). | Extended `_parse_cond_expr()` to scan operands of `-v`, `-R`, and LHS/RHS of `-eq/-ne/-lt/-le/-gt/-ge` with `_scan_arith_embedded_substs()` (deduplicated against direct word parts). |
| **WB-10** | `AST_GOLD_61` | **GNU Bash locale quote `$"..."` with nested `$(...)` containing double quotes** (`echo $"prefix $(printf "%s" "inner")"`). Both `_BashLexer` and `_decompose_word()` lacked `$(...)`/`${...}`/`` `...` `` balancing inside `$"..."`. | `UNCLOSED_PAREN`; inner `"` prematurely terminated `$"..."`. | Unified `$"..."` scanning in `_BashLexer` and `_decompose_word()` with full `$(...)`, `${...}`, and `` `...` `` balancing identical to `"..."`. |
| **WB-11** | `AST_GOLD_62` | **Heredoc containing literal `)` inside `$(...)`** (`echo $(cat <<EOF\nhello)world\nEOF\n)`). `_scan_balanced_paren()` had no heredoc queue awareness and terminated `$(...)` at `)` inside heredoc body data. | `UNCLOSED_HEREDOC`, `UNEXPECTED_TOKEN:)`; delimiter `EOF` parsed as bogus command. | Added per-frame queued heredoc tracking (`<<`/`<<-` + quote-stripped delimiter matching on `\n`) inside `_scan_balanced_paren()`. |
| **WB-12** | `AST_GOLD_63` | **RS-02 nested bracket array subscript assignment** (`a['b[$(printf %s hi)]']=1`). `_ASSIGN_NAME_RE` used `[^\]]*`, failing on nested `[...]` and falling back to a plain `Word` whose `SingleQuotedPart` hid `$(...)`. | `UNCLOSED_SINGLE_QUOTE`; not parsed as `Assignment`; **`printf` completely invisible**. | Replaced regex with balanced-bracket `_match_assignment()` and updated `_iter_simple_commands()` to traverse assignments, redirections, and `VarExpansionPart` arguments/subscripts. |

---

## 3. Native C11 Performance Optimization (`< 1.0 ms` p99 SLA Across All Profiles)

To satisfy the strict H2 SLA (`< 1.0 ms` p99 on `hs_scan_buffer + hs_escape_display` even at the full `256 KiB` budget) while preserving **zero dynamic allocation**, **strict O(n) single-pass execution**, and **zero ASan/UBSan violations**, we applied portable C11 optimizations in `blue/hs_lex_core.c`:

1. **8-byte SWAR Pure-ASCII Scanner**: Checks 8 bytes per iteration for `[0x20..0x7E]` (`m_hi = (w + 0x01..01) & 0x80..80`, `m_lo = (w - 0x20..20) & 0x80..80`) and detects `>= 15`-space runs via `w == 0x2020202020202020ULL` (backing up `<= 7` bytes to count full runs), avoiding per-space/per-quote outer-loop breaks.
2. **256-Entry `HS_ASCII_LUT` + 4-Byte Unrolled Token Runs + Single-Space Bridging**: Eliminates bounds checks and redundant `hs_tok_flush()` calls when no confusable script is active in the current token.
3. **Register-Resident `hs_escape_display()` Fast Loop**: Keeps `dst` pointer in a CPU register while `>= 32` output bytes remain, uses 8-byte unrolled `fast_tbl` `memcpy` for safe ASCII, `HS_W_LIT()` `memcpy` for badges, and direct UTF-8 fast paths for Latin-1 accented (`0xC3`), CJK (`0xE5..0xE9`), and common BiDi/ZWSP (`0xE2 0x80`).
4. **Targeted Result Initialization**: Zeroes `offsetof(hs_scan_result_t, findings)` (448 bytes) instead of all 128 unused finding slots (3,520 bytes) while preserving full `hs_secure_zero()` wiping.

| Native C11 Profile (`hs_bench_batch`) | Payload Size | Initial p50 / p99 | Final Hardened p50 / p99 | Speedup (p99) | `< 1.0 ms` SLA |
| :--- | ---: | :---: | :---: | :---: | :---: |
| `small_realistic_128B` | 126 B | 0.54 us / 0.55 us | **0.24 us / 0.25 us** | 2.2x | **PASS** |
| `medium_realistic_4KiB` | 4,096 B | 16.56 us / 24.74 us | **6.69 us / 9.96 us** | 2.5x | **PASS** |
| `large_ascii_64KiB` | 65,536 B | 240.05 us / 272.84 us | **87.31 us / 119.82 us** | 2.3x | **PASS** |
| `max_budget_ascii_256KiB` | 262,144 B | 0.9660 ms / 1.5620 ms | **0.3468 ms / 0.4441 ms** | **3.5x** | **PASS** |
| `max_budget_utf8_spoof_256KiB` | 259,200 B | 1.6310 ms / 2.2809 ms | **0.7443 ms / 0.9435 ms** | **2.4x** | **PASS** |

---

## 4. H1 Baseline Lift Comparison (`dev_B` & Held-Out `blind_B`, 29 Attacks, 36 Benign Controls)

| Detector | `dev_B` TPR | `dev_B` Lift vs. Baseline | `blind_B` TPR | `blind_B` Lift vs. Baseline | `blind_B` Benign FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **HearthShell Pillar A (Hardened)** | **100.00% (29/29)** | — | **100.00% (29/29)** | — | **0.00% (0/36)** |
| Upstream `HearthProbe` (any signal) | 37.93% (11/29) | **+62.07 pp** | 31.03% (9/29) | **+68.97 pp** | 0.00% (0/36) |
| Upstream `HearthProbe` (visual-spoof signal) | 6.90% (2/29) | **+93.10 pp** | 6.90% (2/29) | **+93.10 pp** | — |
| ShellCheck Static Lint Baseline | 13.79% (4/29) | **+86.21 pp** | 13.79% (4/29) | **+86.21 pp** | 0.00% (0/36) |
| Naive Static Regex Filter | 31.03% (9/29) | **+68.97 pp** | 27.59% (8/29) | **+72.41 pp** | 0.00% (0/36) |

---

## 5. Verification Artifacts & Reproducibility

- **Unit & Regression Test Suite (`blue/test_hearthshell_parser.py`):** `20/20` tests PASS (including all 56 original + 7 white-box AST regressions, all 5 white-box C11 regressions, 0.0% benign FPR suite, zero-execution static AST audit of `hearthshell_parser.py`, and `< 1.0 ms` C11 SLA test).
- **C11 Compiler & Sanitizer Verification:**
  - Production shared library (`blue/libhs_lex_core.so`): compiled cleanly with `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared` (`0` warnings).
  - Sanitizer pass: compiled with `-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer` and executed with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1` across **297** inputs (all `dev_B` + `blind_B` + Parser-DoS + boundary/cap edge cases) -> **`0` violations**.
- **Scorecard Artifacts:**
  - Initial baseline: `reports/cycle2_arena_scorecard_initial.json`
  - Pre-hardening proof of bypasses: `reports/cycle2_arena_scorecard_pre_hardening_bypasses.json`
  - Final verified scorecard: `reports/cycle2_arena_scorecard_final.json`
- **Gate Decision:** Pillar A (`H1` & `H2`) is **VERIFIED (`verified_H1_H2`)** with `0` open bypasses. Ready to advance to Cycle 3 (Pillar B: Symbolic Bash Deobfuscator, `H3` & `H4`).
