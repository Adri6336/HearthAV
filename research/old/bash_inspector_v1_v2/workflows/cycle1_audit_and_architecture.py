import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 1")
RES = BASE / "research_bash_inspector"
STOP = RES / "STOP"

if STOP.exists():
    log("STOP sentinel detected before Cycle 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 1: Parallel Stack, Probe, Clipboard & APT Bash Threat Intelligence Audits")

stack_audit_prompt = r"""You are the Principal HearthAV Stack & Probe Integration Auditor for HearthAV Research Branch 4 (HearthShell, Cycle 1).

Carefully inspect the real upstream HearthAV files in `/home/self/Repo/Security/HearthAV Research 1/HearthAV/`:
1. `desktop.py` (navigation sidebar, pages/stack, CSS theme, threading model, `safe()`, GTK3 widgets, notification/review dialogs — read enough sections to know exact architecture & integration seams!)
2. `hearthprobe.py`, `hearthprobe_deobfuscate.py`, and `hearthprobe_acg.py` (what bash/shell deobfuscation and capability graphs HearthProbe ALREADY has vs. what blind spots it has on raw copy-pasted bash commands!)
3. `core/bins/hearth-scan-worker/src/main.rs` and `scanner.py` (the exact `SOCK_SEQPACKET` + `SCM_RIGHTS` FD-passing wire protocol and JSON/line response format used to talk to the compiled Landlock+seccomp Rust `hearth-scan-worker` binary at `HearthAV/core/target/release/hearth-scan-worker`!)

Also check empirically whether `HearthAV/core/target/release/hearth-scan-worker` can be invoked cleanly from Python right now via `socket.socketpair(AF_UNIX, SOCK_SEQPACKET)` + `SCM_RIGHTS` on a tiny benign test buffer (strictly read-only, no changes to `HearthAV/`!).

Write a rigorous, evidence-backed technical audit to:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01_hearthav_stack_and_clipboard_audit.md`

Include:
1. Exact `desktop.py` GUI architecture (sidebar sections, Stack pages, styling, worker threads, `GLib.idle_add`, sanitization helpers, and exact places where a "Command Inspector" / "Check a Command" tab fits cleanly).
2. Honest gap analysis of `HearthProbe` (`hearthprobe_deobfuscate.py`, `hearthprobe_acg.py`, `hearth-probe` Rust) when fed copy-pasted bash one-liners (e.g., lack of full Bash AST, lack of `IFS`/substring/nameref/array/brace/glob/pipeline static evaluation, lack of terminal visual-spoofing `\r`/CSI/OSC52/BiDi/Unicode-Tag/off-screen padding forensics, lack of plain-English explanation, lack of clipboard isolation).
3. Exact verified wire protocol of `HearthAV/core/target/release/hearth-scan-worker` (request format, FD passing, Landlock+seccomp constraints inside the worker, response format, measured single-scan latency).
4. Comparative baseline matrix vs. ClamAV, ShellCheck, explainshell, Virustotal/cloud sandboxes, and HearthAV 4.1.

Do NOT modify any file inside `HearthAV/`. Return a concise summary via finish."""

threat_intel_prompt = r"""You are the Principal Linux Desktop Security, Clipboard Forensics & APT Bash Threat Intelligence Analyst for HearthAV Research Branch 4 (HearthShell, Cycle 1).

Conduct a deep, thorough, scientifically grounded technical analysis of the ENTIRE threat landscape for a Linux GUI Bash Command Inspector ("HearthShell") designed to protect everyday Linux users up to nation-state APT threats without cloud/SOC support.

Inspect system headers if helpful (e.g., `/usr/include/linux/landlock.h`, `/usr/include/linux/seccomp.h`, `/usr/include/sys/ioctl.h` for `TIOCSTI`/`TIOCLINUX`, Python `gi.repository.Gtk`/`Gdk` clipboard APIs) so every technical detail is grounded in real Linux 7.x / GTK3 APIs!

Write an authoritative monograph to:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01b_linux_clipboard_and_apt_bash_threats.md`

Cover ALL 6 threat domains in deep technical detail:
1. **Linux Copy-Paste Social Engineering & Pastejacking / ClickFix Taxonomy**:
   - JavaScript `copy` event hijacking, CSS `user-select` / off-screen `position:absolute` / `font-size:0` hidden payloads, bracketed paste breakout (`\x1b[200~` / `\x1b[201~`), premature newline (`\n`, `\r`, `\v`, `\f`, U+0085, U+2028, U+2029) auto-execution, `\r` visual overwrite, ANSI CSI cursor/erase (`\x1b[1A`, `\x1b[2K`, `\x1b[30;40m`), OSC 52 clipboard overwrite, OSC 8 hyperlink spoofing, Unicode BiDi (RLO/LRO/LRI/RLI/FSI/PDI) spoofing, Unicode Tags (`U+E0000..U+E007F`), zero-width joiners/spaces, confusable Cyrillic/Greek homoglyphs in commands/URLs/flags, horizontal scroll padding (`" "*400 + "; malicious"`).
2. **APT-Grade Bash Obfuscation Taxonomy (25+ Concrete Techniques)**:
   - Quote/backslash unsplitting, ANSI-C `$'...'` hex/octal/unicode escapes, `$""` locale strings, scalar & array variable assembly, `declare -n` namerefs, `${!indirect}`, `${var:off:len}` substring extraction from `$PATH`/`$SHELL`/decoys, `${var//pat/rep}` substitution, `${var^^}`/`${var,,}` case flips, `${var:-default}`, `$IFS` & `${IFS}` custom delimiters, brace expansion `{curl,-s,...}`, path/command globbing (`/???/c??l`, `/bin/b?sh`), arithmetic `$((...))` char construction, pipeline encoders (`base64`, `base32`, `xxd -r -p`, `od`, `printf`, `echo -e`, `rev`, `tr`/ROT13, `sed`, `awk`, `gzip`/`xz`/`bzip2`, `openssl`), multi-layer `eval`/`source`/`.`/`bash -c`/`| sh`/`<<<`/`<(...)`, polyglot embedded Python/Perl/Node/Ruby/PHP/ELF blobs, and runtime-keyed unresolvable dynamic payloads.
3. **Semantic Deception & Prompt-Injection Taxonomy**:
   - Why cloud/local LLMs fail on adversarial bash (comment/echo/variable-name prompt injection, hallucinated reassurance, latency/RAM cost on consumer Linux).
   - Benign-looking decoy prefixes (`echo "Updating packages..."; ...`), lookalike flags (`curl -sSL` vs `curl -sSL ... | sh`, `sudo apt update` hiding `; ...`, `tar --checkpoint-action=exec=...`, `find -exec`, `git clone --config core.fsmonitor=...`, `env`, `awk 'BEGIN{system(...)}'`, `python3 -c`, `chmod +s`, `LD_PRELOAD=...`, `/dev/tcp/...`).
4. **Linux Clipboard & Clipboard-Manager Attack Surface (CRITICAL)**:
   - X11: `CLIPBOARD`, `PRIMARY` (middle-click!), `SECONDARY`, `CUT_BUFFER0..7`, `ICCCM`/`XFixes` selection ownership races.
   - Wayland: `wl_data_device` + `zwp_primary_selection_v1`, focus-gated access, compositor retention when clearing without overwriting/releasing cleanly.
   - Clipboard History Managers: KDE Klipper (`org.kde.klipper`, `x-kde-passwordManagerHint`), GNOME GPaste (`org.gnome.GPaste`), CopyQ, `xfce4-clipman`, `diodon`, `parcellite`, `cliphist`/`wl-paste --watch`. Why a naive `clipboard.clear()` leaves the malicious command alive in Klipper/CopyQ/PRIMARY, and the exact multi-layer scrubbing + readback verification + manager-detection warning protocol needed!
   - Anti-accidental-paste UX: preventing users from accidentally selecting/middle-click-copying or dragging dangerous commands out of the inspector back into a terminal!
5. **GTK3 / Pango / Cairo GUI Exploitation & Parser DoS Surface**:
   - Pango markup injection (`<span ...>` / XML entity bombs), HarfBuzz/Pango bidi/combining-mark rendering DoS, giant paste OOM, ReDoS/exponential backtracking, recursion/nesting bombs (`$($($(...)))`), decompression zip/gzip bombs in `base64 | gunzip`.
6. **Sandbox Escape Vectors Against an Inspector**:
   - Accidental execution (`bash -n` caveats, `eval`, `subprocess`), filesystem read/write (`~/.ssh`, `/tmp`, symlinks), network exfiltration (TCP/UDP/DNS/Unix abstract sockets), `TIOCSTI`/`TIOCLINUX` controlling-TTY keystroke injection, FD leakage (D-Bus / X11 / Wayland socket FDs inherited across `fork`/`exec`!), `/proc/self/environ` secret leakage, `ptrace`/`process_vm_writev`/`io_uring`, fork/memory/CPU bombs, and Ubuntu 24.04+ `apparmor_restrict_unprivileged_userns` failure modes requiring native **Landlock (ABI v1..v10) + Seccomp-BPF + `setsid()` + `RLIMIT` + FD-scrub** as mandatory Ring 1!

Return a concise summary via finish."""

p1_results = await parallel(
    [
        ("HearthAV Stack & Probe Auditor", stack_audit_prompt),
        ("Linux Clipboard & APT Bash Threat Analyst", threat_intel_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in p1_results:
    log("[Cycle 1 Phase 1]", r[:450])

if STOP.exists():
    log("STOP sentinel detected after Cycle 1 Phase 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 2: Chief Systems Architecture & Falsifiable Hypotheses (H1-H14)")

arch_prompt = r"""You are the Chief Systems Architect for HearthAV Research Branch 4 (HearthShell, Cycle 1).

Read BOTH Cycle 1 Phase 1 audits thoroughly:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01_hearthav_stack_and_clipboard_audit.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01b_linux_clipboard_and_apt_bash_threats.md`

Now author TWO authoritative foundational specifications:

1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`:
   - Full 7-pillar technical architecture of **HearthShell** (HearthAV Command Inspector):
     - **Pillar A**: C11 fast sanitizer/pre-scanner (`hs_lex_core.h` / `hs_lex_core.c`, zero-malloc bounded slab/linear-time, ASan/UBSan clean) + Zero-Execution POSIX/GNU Bash Lexer & Recursive-Descent AST Parser (`hearthshell_parser.py`) + Pastejacking/Visual-Spoofing Forensics Engine.
     - **Pillar B**: Bounded Abstract Symbolic Bash Deobfuscator & Recursive Multi-Layer Unwrapper (`hearthshell_deobf.py`) with full provenance tree (`Layer 0..N`) and `OPAQUE_DYNAMIC_EXEC` taint tracking.
     - **Pillar C**: Offline Deterministic AST-to-Effect IR & Natural-Language Semantic Translator (`hearthshell_translate.py`) — 100% non-LLM, prompt-injection immune, anti-deception verified, plain-English output for everyday Linux users.
     - **Pillar D**: Multi-View `HearthProbe` + Compiled Rust `hearth-scan-worker` (`SOCK_SEQPACKET` + `SCM_RIGHTS` memfd) Bridge (`hearthshell_probe_bridge.py`) + Calibrated T0–T4 Risk Fusion Engine.
     - **Pillar E**: 5-Ring Escape-Proof GUI Sandbox (`hs_sandbox_launcher.c` implementing Landlock ABI v1..v10 FS+Net+IPC scoping + strict Seccomp-BPF allowlist + `setsid()` + `close_range` FD scrub + `RLIMIT`s + watchdog + optional `bwrap` outer ring), `hearthshell_sandbox.py` (strict JSON-over-pipe worker IPC), `hearthshell_clipboard.py` (atomic X11+Wayland `CLIPBOARD`+`PRIMARY`+`SECONDARY`+`CUT_BUFFER0` scrubbing + readback verification + Klipper/GPaste/CopyQ/cliphist manager detection & warning), and `hearthshell_gui_panel.py` (real GTK3 panel matching `HearthAV/desktop.py` theme, safe Pango escaping, zero-escape anti-accident-paste UX).
     - **Pillar F**: Unified End-to-End Orchestrator (`hearthshell_engine.py`) & APT Copy-Paste Wargame Architecture.
     - **Pillar G**: Fuzzing, Live Kernel Escape Verification, Performance/Memory Budgets & Upstream `desktop.py` Integration Plan.
   - Include clean ASCII/Mermaid architecture diagrams, exact module file paths under `research_bash_inspector/blue/`, exact data schemas (JSON IR, provenance tree, clipboard audit result, sandbox IPC envelope), and strict resource budgets (max paste size `256 KiB`, worker p99 latency `< 250 ms`, worker RSS `<= 64 MiB`, C11 lexer p99 `< 1 ms`, 0 raw ANSI/BiDi/Pango leaks).

2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json`:
   - Valid JSON defining the complete adversary taxonomy (Tier 1 ClickFix/Opportunistic -> Tier 2 Obfuscated Commodity -> Tier 3 Nation-State APT Polyglot/Living-off-the-Land -> Tier 4 Inspector-Targeted Escape/DoS/Clipboard-Resurrection Adversary) AND **14 strict falsifiable scientific hypotheses (`H1` through `H14`)** mapped 2-per-pillar:
     - `H1`: Pastejacking & visual/terminal spoofing detection (100% TPR on `dev_B` & `blind_B`, 0.0% FPR on benign Linux commands, 0 raw escape leaks).
     - `H2`: Zero-execution C11+Python Bash AST parsing correctness, bounded complexity, and anti-DoS resilience (`0` ASan/UBSan violations, `< 1 ms` C11 p99, `>= 99%` structural AST fidelity, `0` timeouts on pathological nesting/quotes).
     - `H3`: Multi-layer static/symbolic Bash deobfuscation recovery across 20+ APT obfuscation families (`>= 98%` / target `100%` recovery TPR on `dev_B` & `blind_B`, `<= 1.0 pp` blind variance, `0.0%` benign FPR).
     - `H4`: Unresolvable/runtime-keyed dynamic execution & opaque obfuscation alarm (`100%` TPR flagging `OPAQUE_DYNAMIC_EXEC` with zero silent bypasses and `0.0%` false critical alarms on benign scripts).
     - `H5`: Deterministic natural-language translation accuracy, completeness, and readability (`100%` of malicious ground-truth effects surfaced in plain English with extracted IOCs/targets, `0.0%` false-reassurance rate, `0.0%` benign breakage/false-dangerous alarms on everyday Linux commands).
     - `H6`: Anti-deception & prompt-injection immunity (`100%` resistance to decoy comments, benign `echo` camouflage, LLM prompt injections, and hidden multi-command tails — invariant verdict under adversarial comment/echo mutation!).
     - `H7`: Multi-view `HearthProbe` (Python + compiled Rust `hearth-scan-worker`) deep scan bridge covering raw + deobfuscated layers + extracted heredoc/ELF/script artifacts (`100%` TPR on embedded binary/script/polyglot paste payloads, `0.0%` benign FPR, verified live Rust worker invocation).
     - `H8`: Measurable detection lift over baseline `HearthAV 4.1` raw `hearthprobe` scanning and `ShellCheck`-style static regex linters (`>= +40 pp` TPR lift on obfuscated/spoofed/multi-layer copy-paste attacks with `0.0%` FPR).
     - `H9`: Kernel-enforced sandbox non-escape invariants (`100%` block rate across live kernel red-team escape probes inside `hs_sandbox_launcher`: FS read/write outside allowlist, network socket/connect, `execve`, `fork`, `TIOCSTI`, FD/env leakage, memory/CPU bombs — `0` escapes!).
     - `H10`: Atomic clipboard auto-clear, `PRIMARY`+`CLIPBOARD`+`CUT_BUFFER` scrubbing, readback verification, clipboard-manager leak detection, Pango/GTK3 rendering safety & anti-accidental-paste UX invariants (`100%` pass on clipboard & GTK3 adversarial suite, `0` Pango/ANSI/BiDi injections, `0` unconfirmed dangerous copy-outs).
     - `H11`: Unified end-to-end APT copy-paste wargame recall across multi-stage campaigns combining visual spoofing + multi-layer obfuscation + embedded payloads + semantic deception + inspector DoS (`100%` campaign & stage recall on `dev_A`, `dev_B`, `blind_B`, `<= 1.0 pp` blind variance).
     - `H12`: Benign desktop usability, determinism & cross-pillar hygiene (`0.0%` false dangerous/critical alarms on diverse everyday Linux user/dev/admin copy-paste commands, 3-run byte-identical determinism, `0` raw ANSI/BiDi/Pango escapes).
     - `H13`: Deep ASan/UBSan C11 fuzzing (`>= 500,000` iterations) + Python mutation fuzzing (`>= 2,000` cases) (`0` crashes, `0` UB/leaks, `0` unhandled exceptions, bounded tail latency).
     - `H14`: Production readiness, performance/memory budgets (`<= 64 MiB` worker RSS, `< 250 ms` p99 end-to-end paste analysis), upstream `HearthAV` zero-regression verification, and complete `desktop.py` integration blueprint.

Verify `03_threat_model_and_hypotheses.json` parses cleanly with `json.loads`. Return a concise summary via finish."""

arch_res = await agent(arch_prompt, schema={"type": "string"}, role="Chief HearthShell Architect")
log("[Cycle 1 Phase 2]", arch_res[:550])

if STOP.exists():
    log("STOP sentinel detected after Cycle 1 Phase 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 3: Red-Team Architecture Skeptic Review & Cycle 1 Checkpoint")

review_prompt = r"""You are the Principal Red-Team Skeptic & Scientific Reviewer for HearthAV Research Branch 4 (HearthShell, Cycle 1).

Critically audit:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json`

Hunt for concrete architectural blind spots, subtle bypass classes, or weak acceptance criteria BEFORE Cycle 2 starts! Think like a nation-state Red Teamer:
- What subtle Bash syntax or expansion tricks might bypass a naive AST parser or symbolic folder? (e.g., `eval` inside `$()`, `source /dev/stdin`, `base64 -d <<<`, `echo ... | xxd -r -p | bash`, `declare -x`, `alias`, `shopt`, `read -r`, heredoc with quoted vs unquoted delimiter `'EOF'` vs `EOF`, ANSI-C `$'\x..'`, arithmetic base-N `36#...`, `$0`/`$_`, `compgen`, `fc`, `trap ... DEBUG/EXIT`, `PROMPT_COMMAND`, `BASH_ENV`, `ENV`, `LD_PRELOAD` prefixed to benign command, `IFS=$'\x0a'`!)
- What subtle clipboard / Wayland / X11 / GTK3 attacks could defeat clipboard auto-clear? (e.g., X11 `PRIMARY` selection still holding the text after only `CLIPBOARD` is cleared; user pastes via middle-click `PRIMARY`; Wayland compositor rejecting clipboard writes if window loses focus right after paste; Klipper/CopyQ polling at 50 ms and saving the command BEFORE HearthShell clears it; drag-and-drop into/out of TextView; clipboard MIME types other than `text/plain` such as `text/html` or `UTF8_STRING`!)
- What subtle sandbox escapes could bypass Landlock/seccomp? (e.g., `hearth-scan-worker` invoked from inside vs outside sandbox, Landlock ABI mismatch, `openat2`, `execveat`, `memfd_create` + `execveat`, `ioctl` `TIOCSTI`, abstract Unix sockets if Landlock IPC scope not enabled, `/proc/self/mem`, inherited FDs!)

1. Write your structured adversarial review (identifying >= 10 concrete pre-implementation design hardening recommendations & risk checks) to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle1_architecture_review.json`
2. If any concrete architectural gaps need tightening in `docs/02_hearthshell_architecture.md` or `docs/03_threat_model_and_hypotheses.json`, tighten them cleanly now so Cycles 2–8 build against a rock-solid spec.
3. Update `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`: mark `completed_cycles: [1]`, `current_cycle: 2`, and append Cycle 1 summary to `metrics_history`.
4. Append a crisp Cycle 1 entry to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/LAB_NOTEBOOK.md`.

Return a concise summary of findings & Cycle 1 readiness via finish."""

rev_res = await agent(review_prompt, schema={"type": "string"}, role="Red-Team Architecture Reviewer")
log("[Cycle 1 Phase 3]", rev_res[:550])
