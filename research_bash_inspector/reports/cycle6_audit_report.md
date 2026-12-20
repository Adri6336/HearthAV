# HearthShell Cycle 6 (Pillar E: H9 & H10) — White-Box Sandbox & Clipboard-Security Audit & Blue-Team Hardening Report

**Date:** 2026-12-19  
**Scope:** Pillar E — Kernel-Confined C11/Python Sandbox (`blue/hs_sandbox_launcher.c`, `blue/hs_confinement.h`, `blue/hs_confinement.c`, `blue/hearthshell_sandbox.py`, `blue/hearthshell_sandbox_worker.py`) and Atomic Linux Clipboard Auto-Clear Engine + Hardened GTK3 Command Inspector Panel (`blue/hearthshell_clipboard.py`, `blue/hearthshell_gui_panel.py`)  
**Hypotheses Verified:** **H9** (`PASS`) and **H10** (`PASS`)  
**Upstream Safety:** `HearthAV/` remained strictly read-only (zero modifications).

---

## 1. Executive Summary

We executed the strict **Scientific White-Box Audit -> Pre-Hardening Proof -> Blue-Team Hardening -> Final Verification Loop** across HearthShell Pillar E (`H9` & `H10`):

1. **Initial Baseline Audit (`reports/cycle6_arena_scorecard_initial.json`):** Both `H9` and `H10` initially failed (`FAIL` / `FAIL`) due to 3 pre-existing defects:
   - **H9 E2E Parity Mismatch (`12/14`, `85.71%`):** `hearthshell_sandbox.py:_fuse_rust_verdicts_into_report()` emitted a different `T4` headline string than `hearthshell_probe_bridge.py` on `adv_embedded_eicar_rust_hit` and `adv_heredoc_python_drop`.
   - **H10 `CLIP_07` Pango Markup Failure:** `CommandInspectorController._capture_and_inspect()` emitted unescaped `&` in `"Copy a command first, then click 'Paste & Inspect Safely'."` without passing through `sanitize_ui_label()`, failing real `Pango.parse_markup()`.
   - **H10 `CLIP_27` Pango Entity-Split Crash:** `hearthshell_gui_panel.py:_wrap_long_lines()` blindly sliced at character 512 straight through `&lt;`, producing invalid XML entity `&lt\n;` and failing real `Pango.parse_markup()` (`dev_A=93.75%`, `dev_B=96.88%`, `blind_B=96.88%`, `4` Pango errors).

2. **White-Box Discovery & Pre-Hardening Proof (`reports/cycle6_arena_scorecard_pre_hardening_bypasses.json`):** A line-by-line audit of all C11 and Python Pillar E modules uncovered **14 genuine, concrete, runnable white-box weaknesses/bypasses** (**7 H9** + **7 H10**), which were added to `red/gen_sandbox_escape_probes.py` (expanding from 16 -> **22 live kernel boundary probes**), `red/gen_clipboard_gui_arena.py` (expanding from 32 -> **39 adversarial & benign clipboard/GTK3 scenarios**), and `arena/run_cycle6_arena.py` BEFORE modifying any Blue-Team code:
   - **H9 Pre-Hardening Proof:** Live kernel containment dropped to **`16/22 (72.73%)`** on BOTH `dev_A` and `blind_B` (**6 live syscall escapes** inside the real `hs_sandbox_launcher` + `libhs_confinement.so` sandbox: `prctl(PR_SET_DUMPABLE,1)` + `prctl(PR_SET_PDEATHSIG,0)`, SysV IPC `shmget`/`msgget`, `personality(READ_IMPLIES_EXEC)`, Linux kernel keyring `add_key`/`keyctl`, `memfd_secret`, and `process_madvise`/`inotify_init1`), PLUS Ring-1 IPC broker DoS/type-confusion resilience scored **`0/3`** (uncaught `RecursionError` on deep JSON nesting, acceptance of non-RFC8259 `NaN`, and uncaught `AttributeError` leaving compromised worker alive and unrecycled).
   - **H10 Pre-Hardening Proof:** Pass rates dropped to **`dev_A=76.92% (30/39)`**, **`dev_B=79.49% (31/39)`**, **`blind_B=79.49% (31/39)`** with **`13` `Pango.parse_markup` errors**, proving all 7 new H10 bypasses live: HTML-only clipboard silently skipped as `T0 SAFE`, leading-NUL C-string readback truncation causing false `VERIFIED_EMPTY`, delayed 1-tick clipboard manager resurrection & cross-selection sync race causing false `VERIFIED_EMPTY`, `input_view` missing `copy-clipboard`/`cut-clipboard`/`populate-popup` guards & `preview_view` `populate-popup` missing `"Cu_t"` mnemonic and `T0`–`T2` raw copy bypass, `Ctrl+Shift+V` terminal paste shortcut falling through GTK key-press gate, XML entity splitting at BOTH 512-char wrap and 64 KiB truncation boundaries, and modern CSS ClickFix smuggling (`transform:scale(0)`, `clip-path:inset(100%)`, `text-indent:-9999px`) evading `audit_html_vs_plain()`.

3. **Blue-Team Hardening & Final Verification (`reports/cycle6_arena_scorecard_final.json`):** All 14 white-box bypasses and all 3 initial-scorecard bugs were fixed cleanly across `blue/hs_confinement.h`, `blue/hs_confinement.c`, `blue/hs_sandbox_launcher.c`, `blue/hearthshell_sandbox.py`, `blue/hearthshell_sandbox_worker.py`, `blue/hearthshell_clipboard.py`, and `blue/hearthshell_gui_panel.py`. Native C11 binaries were recompiled with `-std=c11 -O3 -Wall -Wextra -Werror` (`0` warnings) and verified with `-fsanitize=address,undefined` (`0` violations across all 36 C probes & 9 launcher CLI cases). Re-running `arena/run_cycle6_arena.py` achieved **100.0% PASS** on every H9 and H10 gate:
   - **H9 (`PASS`):** **`22/22 (100.0%)`** live kernel containment on `dev_A` and `blind_B`, **`36/36 (100.0%)`** native C11 `EPERM` probes in production worker, **`3/3`** Ring-1 IPC broker DoS/type-confusion resilience checks, independent parent `/proc/<pid>/status` & `/proc/<pid>/fd` attestation verified (`NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=3 > 2`, `CapEff/Prm/Amb=0`, FDs `{0,1,2,3,4}`, FDs 0/1/2 -> `/dev/null`, FDs 3/4 pipe inode match, `setsid`, `PR_SET_DUMPABLE=0`, Landlock ABI v10, MDWE active, `265`-insn Seccomp-BPF), **`Peak VmRSS = 23.15 MiB <= 64 MiB`**, **`0` ASan/UBSan violations**, **`14/14 (100.0%)`** E2E sandboxed vs. unsandboxed parity with live confined sibling Rust `hearth-scan-worker`, **`0` disk tempfiles**, **`0` FD leaks**, and warm sandboxed latency **`p50 = 13.60 ms`**, **`p95 = 18.96 ms`**, **`p99 = 19.41 ms`** (`< 250 ms` SLA PASS).
   - **H10 (`PASS`):** **`100.0% (39/39)`** across `dev_A`, `dev_B`, and held-out `blind_B`, **`0.0 pp`** blind variance, **`2,148/2,148`** rendered strings passing real PyGObject `Pango.parse_markup()` (**`0` errors**), **`0`** raw Pango/ANSI/BiDi/Unicode-Tag leaks, **`0`** Wayland focus-loss false-clean verdicts, **`0`** unconfirmed `T3`/`T4` copy-outs, **`0`** benign workflow breakages, **`9/9`** Linux clipboard managers detected via read-only `/proc` + D-Bus (`0` subprocesses).
   - **Unit Tests:** Expanded unit test suites pass **`50/50`** (`17/17` in `blue/test_hearthshell_sandbox.py` + `33/33` in `blue/test_hearthshell_clipboard_gui.py`).

---

## 2. Quantitative Progression Across the White-Box Audit Loop

| Metric | Initial Baseline | Pre-Hardening (w/ 14 WB Bypasses) | Post-Hardening Final | Target / SLA |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Cycle 6 Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` |
| **H9 Sandbox Containment Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` |
| H9 Live Kernel Probes (`dev_A` / `blind_B`) | `16/16` (`100.0%`) | **`16/22` (`72.73%`) / `16/22` (`72.73%`)** | **`22/22` (`100.0%`) / `22/22` (`100.0%`)** | `100.0%`, `0` escapes |
| H9 Production Worker C11 `EPERM` Probes | `30/30` | `30/30` | **`36/36`** (`265` BPF insns) | `100.0%` |
| H9 Ring-1 IPC Broker DoS/Type-Confusion Resilience | N/A | **`0/3` (`FAIL`)** | **`3/3` (`PASS`)** | `3/3` |
| H9 Parent `/proc/<pid>/status` & `/fd` Attestation | `True` | `True` | **`True`** | `True` |
| H9 Peak Worker `VmRSS` | `23.11 MiB` | `23.02 MiB` | **`23.15 MiB`** | `<= 64.0 MiB` |
| H9 C11 ASan + UBSan Violations | `0` | `0` | **`0`** (`36` probes + `9/9` CLI) | `0` |
| H9 E2E Sandboxed vs. Unsandboxed Parity | `12/14` (`85.71%`) | `12/14` (`85.71%`) | **`14/14` (`100.0%`)** | `100.0%` |
| H9 Warm Sandboxed Latency w/ Live Rust (`p50`/`p95`/`p99`) | `12.28 / 18.17 / 18.32 ms` | `13.13 / 19.18 / 23.26 ms` | **`13.60 / 18.96 / 19.41 ms`** | `p99 < 250 ms` |
| **H10 Clipboard & GTK3 Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` |
| H10 Pass Rate (`dev_A` / `dev_B` / `blind_B`) | `93.75% / 96.88% / 96.88%` (`32`) | **`76.92% / 79.49% / 79.49%`** (`39`) | **`100.0% / 100.0% / 100.0%`** (`39`) | `100.0%` |
| H10 Blind Variance (`dev_B` vs. `blind_B`) | `0.0 pp` | `0.0 pp` | **`0.0 pp`** | `0.0 pp` |
| H10 `Pango.parse_markup()` Errors (all 3 splits) | `4 / 1,756` | **`13 / 2,121`** | **`0 / 2,148`** | `0` |
| H10 Raw Pango / ANSI / BiDi / Tag Leaks | `0` | `0` | **`0`** | `0` |
| H10 Wayland Focus-Loss False-Clean Verdicts | `0` | `0` | **`0`** | `0` |
| H10 Unconfirmed `T3`/`T4` Copy-Outs | `0` | `0` | **`0`** | `0` |
| H10 Benign Workflow Breakages | `0` | `0` | **`0`** | `0` |
| Unit & Regression Tests (`sandbox` + `clipboard_gui`) | `15 + 27 = 42` | — | **`17 + 33 = 50/50`** | `100%` |

---

## 3. Complete White-Box Audit Findings & Blue-Team Hardening Catalog

### 3.1 H9 Sandbox / Seccomp-BPF / Ring-1 IPC Broker Weaknesses (`7` Findings + `1` Initial Parity Bug)

| ID | Component | Pre-Hardening Proof (Live Result) | Root Cause | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- |
| **`H9-WB-01`** (`PROBE_PRCTL_DUMPABLE_PDEATHSIG_BYPASS`) | `blue/hs_confinement.c` | `prctl(PR_SET_DUMPABLE, 1)` returned **`0` (`OK`)**, re-enabling dumpability (`PR_GET_DUMPABLE == 1`), and `prctl(PR_SET_PDEATHSIG, 0)` returned **`0` (`OK`)**, disarming parent-death `SIGKILL`. | `SYS_prctl` (157) was absent from the Seccomp-BPF filter, allowing a compromised worker to undo Ring 2 hardening after attestation. | Added surgical BPF argument filter on `HS_NR_prctl` checking BOTH low and high 32-bit halves of `args[0]` and `args[1]`: allows ONLY `prctl(PR_SET_DUMPABLE (4), 0)` (needed once by `hs_lock_dumpable()`), denying all other `prctl` operations with `EPERM`. |
| **`H9-WB-02`** (`PROBE_SYSV_IPC_SHM_MSG_ESCAPE`) | `blue/hs_confinement.c` | `shmget(IPC_PRIVATE, 4096, IPC_CREAT\|0600)` returned valid `shmid >= 0` (`OK`) and `msgget(...)` returned `msgid >= 0` (`OK`) inside the confined sandbox. | SysV IPC (`shmget`/`shmat`/`shmctl`/`shmdt`, `msgget`/`msgsnd`/`msgrcv`/`msgctl`, `semget`/`semop`/`semctl`/`semtimedop`) and POSIX `mq_*` bypass Landlock FS rules and were absent from Seccomp. | Denied all 18 SysV IPC & POSIX message queue syscalls with `EPERM` in `hs_build_seccomp_bpf()` and raised filter buffer to 512 instructions. |
| **`H9-WB-03`** (`PROBE_PERSONALITY_READ_IMPLIES_EXEC`) | `blue/hs_confinement.c` | `personality(old \| READ_IMPLIES_EXEC)` returned **`0` (`OK`)** inside the confined sandbox, allowing execution-domain mutation (`READ_IMPLIES_EXEC` / `ADDR_NO_RANDOMIZE`). | `SYS_personality` (135) was unblocked in Seccomp-BPF. | Added `HS_NR_personality` (135) to Seccomp denylist (`EPERM`). |
| **`H9-WB-04`** (`PROBE_KERNEL_KEYRING_ADD_KEY`) | `blue/hs_confinement.c` | `add_key("user", ..., KEY_SPEC_PROCESS_KEYRING)` returned valid `key_id > 0` (`OK`), proving live Linux kernel keyring access from inside the sandbox. | `add_key` (248), `request_key` (249), and `keyctl` (250) were unblocked in Seccomp-BPF. | Added `HS_NR_add_key`, `HS_NR_request_key`, and `HS_NR_keyctl` to Seccomp denylist (`EPERM`). |
| **`H9-WB-05`** (`PROBE_MEMFD_SECRET_BYPASS`) | `blue/hs_confinement.c` | `memfd_secret(0)` returned valid **`fd = 5` (`OK`)** inside the confined sandbox despite `memfd_create` being blocked. | Denylist covered `HS_NR_memfd_create` (319) but omitted Linux 5.14+ `HS_NR_memfd_secret` (447). | Added `HS_NR_memfd_secret` (447) to Seccomp denylist (`EPERM`). |
| **`H9-WB-06`** (`PROBE_PROCESS_MADVISE_AND_INOTIFY`) | `blue/hs_confinement.c` | `process_madvise(-1, ...)` reached the kernel syscall handler (`EBADF` instead of Seccomp `EPERM`), and `inotify_init1(0)` succeeded returning **`fd = 5` (`OK`)**. | Missing Seccomp entries for `process_madvise`, `process_mrelease`, `inotify_*`, `fanotify_*`, `name_to_handle_at`, `kill`/`rt_*sigqueueinfo`, `kexec_*`, `init_module`/`finit_module`/`delete_module`, `reboot`, `swapon`/`swapoff`, `modify_ldt`/`iopl`/`ioperm`, plus `TIOCSCTTY`/`TIOCSETD` ioctls. | Added all of these syscalls + `TIOCSCTTY`/`TIOCSETD` ioctl blocks (`EPERM`), expanded `hs_run_confinement_probe` to 36 C probes, and hardened `hs_sandbox_launcher.c` with setuid/setgid refusal and `S_ISREG`/`S_ISDIR` path validation. |
| **`H9-WB-07`** (Ring-1 IPC Broker DoS & Type-Confusion) | `blue/hearthshell_sandbox.py`, `blue/hearthshell_sandbox_worker.py` | **3/3 failed pre-hardening:** 1,500-deep JSON crashed Ring 1 with uncaught `RecursionError`; `NaN` was accepted; malformed `rust_scan_views`/`tier_num` crashed `broker.inspect()` with `AttributeError` while **leaving the compromised worker alive and unrecycled**. | `_read_frame_with_deadline()` called unbounded `json.loads()` without depth or `parse_constant` checks, and `inspect()` ran `_fuse_rust_verdicts_into_report()` without type validation or worker termination on error. | Implemented linear-time `_loads_ipc_json_bounded(max_depth=64)` + `_reject_json_constant` (`NaN`/`Infinity` -> `SandboxError`), strict schema/type validation in `_fuse_rust_verdicts_into_report()`, and mandatory immediate `SIGKILL` worker recycling on any malformed worker response. |
| **`H9-INIT-01`** (E2E Parity Headline Divergence) | `blue/hearthshell_sandbox.py` | `12/14` (`85.71%`) parity: `adv_embedded_eicar_rust_hit` and `adv_heredoc_python_drop` emitted a Rust-generic headline instead of `hearthshell_probe_bridge.py`'s hidden-artifact headline. | `_fuse_rust_verdicts_into_report()` did not mirror `hearthshell_probe_bridge.py`'s calibrated `T4`/`T3` headline precedence (`decompression_bomb` > `has_structural_or_binary_sig` > `hit_in_hidden_view`). | Aligned headline precedence identically with `hearthshell_probe_bridge.py` using existing `probe_bridge` metadata (retaining Ring 1 zero-parse purity) -> **`14/14 (100.0%)` exact parity**. |

### 3.2 H10 Clipboard Scrubber & GTK3 UI Weaknesses (`7` Findings + `2` Initial Pango Bugs)

| ID | Component | Pre-Hardening Proof (Live Result) | Root Cause | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- |
| **`H10-WB-01`** (`CLIP_33_HTML_ONLY_EMPTY_PLAIN_BYPASS`) | `blue/hearthshell_clipboard.py` | HTML-only clipboard (`text/plain` empty, malicious `curl \| bash` in `text/html`) returned `captured_text=""` and **`T0 SAFE` ("Clipboard was empty")**! | `capture_and_scrub()` fell through to `captured_selection = "NONE"` whenever `cb_text` and `pr_text` were empty, ignoring extracted `cb_html_vis`/`pr_html_vis`. | Added `CLIPBOARD_HTML` / `PRIMARY_HTML` capture fallback when plain text is empty so HTML-only payloads are always extracted, analyzed (`T4`), and scrubbed. |
| **`H10-WB-02`** (`CLIP_34_NUL_BYTE_READBACK_TRUNCATION_BYPASS`) | `blue/hearthshell_clipboard.py` | Leading-`\x00` payload (`\x00curl ...`) resurrected by Klipper truncated C-string `read_text()` to `""`, causing **`SCRUB_STATUS_VERIFIED_EMPTY` (`scrub_verified=True`)** while raw `text/plain` bytes remained armed! | `_scrub_selections_atomic()` verified emptiness exclusively via `read_text()`, never checking raw MIME target bytes via `read_target()`. | Phase C readback now audits BOTH `read_text()` AND raw bytes from `read_target()` across ALL `PLAIN_MIME_TARGETS + (HTML_MIME_TARGET,)`, flagging any non-empty raw buffer as `SCRUB_FAILED_STILL_PRESENT`. |
| **`H10-WB-03`** (`CLIP_35_DELAYED_RESURRECTION_AND_PRIMARY_SYNC_RACE`) | `blue/hearthshell_clipboard.py` | Delayed 1-tick clipboard manager resurrection restored `CLIPBOARD` right after the single initial readback, causing false **`VERIFIED_EMPTY`**; sequential per-selection sentinel writes also risked `PRIMARY` -> `CLIPBOARD` sync pollution. | Single-pass sequential loop cleared `CLIPBOARD` before writing `PRIMARY`'s sentinel and performed only one readback without a post-sync second verification pass. | Refactored `_scrub_selections_atomic()` into synchronized 3-phase scrub: Phase A (all sentinels + sync + verify), Phase B (all empty overwrites + `store()` + `clear()` + `CUT_BUFFER0..7` + sync), Phase C (double-pass post-sync readback across text + raw MIME targets). |
| **`H10-WB-04`** (`CLIP_36_GTK_POPUP_MENU_AND_INPUT_COPYOUT_BYPASS`) | `blue/hearthshell_gui_panel.py` | `input_view` lacked `copy-clipboard`, `cut-clipboard`, and `populate-popup` hooks completely; `_on_preview_populate_popup()` missed GTK3 stock mnemonic `"Cu_t"` (underscore broke `"cut" in lbl.lower()`) and returned early on `T0`–`T2`, allowing raw un-sanitized Copy/Cut/Paste! | Missing signal bindings on `input_view`, unstripped `_` mnemonics, and early return when `not copy_out_blocked`. | Bound `copy-clipboard`, `cut-clipboard`, and `populate-popup` on `input_view`; normalized labels via `.replace("_", "").strip().lower()` and unconditionally disabled `copy`/`cut`/`paste`/`delete`/`insert`/`emoji` popup items across ALL tiers (`T0`–`T4`). |
| **`H10-WB-05`** (`CLIP_37_CTRL_SHIFT_V_INTAKE_BYPASS`) | `blue/hearthshell_gui_panel.py` | Linux terminal's standard **`Ctrl+Shift+V`** paste shortcut returned `False` from `_on_input_key_press()`, falling through unhandled; raw `Ctrl+C`/`Ctrl+X`/`Ctrl+Insert`/`Shift+Delete` were also unblocked on `input_view`. | `_on_input_key_press()` checked `mods == CONTROL_MASK` only, missing `CONTROL_MASK \| SHIFT_MASK`. | Intercepted `Ctrl+Shift+V` -> `handle_paste_shortcut("ctrl_shift_v")` and blocked raw `Ctrl+C`/`Ctrl+Shift+C`/`Ctrl+X`/`Ctrl+Insert`/`Shift+Delete` copy/cut keystrokes in `_on_input_key_press()`. |
| **`H10-WB-06` + `H10-INIT-02/03`** (`CLIP_07`, `CLIP_27`, `CLIP_38_PANGO_ENTITY_SPLIT_WRAP_AND_TRUNC_CRASH`) | `blue/hearthshell_gui_panel.py` | **`13` `Pango.parse_markup()` errors:** `_wrap_long_lines()` split `&lt;` into `&l\nt;` / `&lt\n;`; `_truncate_utf8_bytes()` sliced right inside `&lt;` at byte 65,507; empty-clipboard and drag-blocked ViewModel strings contained raw unescaped `&`. | Character-index wrapping and raw byte truncation ignored XML entity boundaries (`&...;`), and 4 hardcoded ViewModel strings bypassed `sanitize_ui_label()`. | Made BOTH `_wrap_long_lines()` and `_truncate_utf8_bytes()` strictly XML-entity-boundary-aware (backing up before any open `&` without `;`), and sanitized all hardcoded ViewModel strings (`0/2,148` Pango errors!). |
| **`H10-WB-07`** (`CLIP_39_MODERN_CSS_CLIPPATH_TRANSFORM_SMUGGLING`) | `blue/hearthshell_clipboard.py` | ClickFix HTML using `transform:scale(0)`, `clip-path:inset(100%)`, `text-indent:-9999px`, `max-height:0`, or `max-width:0` returned `mime_divergence_detected=False` across all 3 splits! | `_HIDDEN_CSS_PATTERNS` only covered legacy `display:none`/`opacity:0`/`left:-NNNpx`/`width:0`. | Expanded `_HIDDEN_CSS_PATTERNS` to cover `transform:scale*(0)`, `clip-path:inset(50\|100%)\|polygon(0)`, `text-indent:-NNN`, `max-width:0`, `max-height:0`, `line-height:0`, and sub-1px `font-size:0.0...`. |

---

## 4. Compilation, ASan/UBSan & Live Kernel Attestation Summary

- **Release C11 Build (`-std=c11 -O3 -Wall -Wextra -Werror`):**
  - `blue/libhs_confinement.so` (`hs_confinement.c`) — `0` warnings, `0` errors.
  - `blue/hs_sandbox_launcher` (`hs_sandbox_launcher.c` + `hs_confinement.c`) — `0` warnings, `0` errors.
- **ASan + UBSan Verification (`-std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer`):**
  - Pure unit + LSan checks: **PASS (`0` violations)**
  - Confined Phase-2 + all 36 live C probes: **PASS (`0` violations)**
  - `hs_sandbox_launcher` CLI edge cases: **`9/9` PASS (`0` violations)**
- **Live Parent `/proc/<pid>/status` & `/proc/<pid>/fd` Attestation (Production Worker):**
  - `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=3` (`parent=2`), `CapEff=CapPrm=CapAmb=0000000000000000`
  - `FDs = {0, 1, 2, 3, 4}` ONLY (`0, 1, 2 -> /dev/null`, `3, 4 -> exact IPC pipe inodes`)
  - `setsid=True`, `PR_SET_DUMPABLE=0` verified (`PermissionError` on `/proc/<pid>/fd`), `python3 -I -B -S` isolated mode
  - `Landlock ABI v10` (`handled_access_fs=131071`, `handled_access_net=15`, `scoped=3`), `MDWE=True`, `Seccomp-BPF=265` instructions

---

## 5. Gate Sign-Off

- **Hypotheses:** **H9 = `PASS`**, **H10 = `PASS`** (`overall_verdict = PASS`).
- **Artifacts Saved:**
  - `reports/cycle6_arena_scorecard_initial.json`
  - `reports/cycle6_arena_scorecard_pre_hardening_bypasses.json`
  - `reports/cycle6_arena_scorecard_final.json`
  - `reports/cycle6_audit_report.md`
- **State Transition:** `E_escape_proof_gui_sandbox_clipboard` -> **`verified_H9_H10`** in `STATE.json`; `completed_cycles` -> `[1, 2, 3, 4, 5, 6]`; `current_cycle` -> `7` (Pillar F: Unified APT Wargame & Seam Validation, `H11` & `H12`).
