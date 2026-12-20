import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 1")
RES = BASE / "research_bash_inspector"
STOP = RES / "STOP"

if STOP.exists():
    log("STOP sentinel detected before Cycle 6. Halting safely.")
    raise SystemExit(0)

phase("Phase 1: Parallel Blue-Team C11 Landlock+Seccomp Sandbox, Clipboard Scrubber & GTK3 GUI Panel + Red-Team Containment/Clipboard Arena")

blue_sandbox_prompt = r"""You are the Principal Linux Kernel Sandbox & Privilege-Separation Architect for HearthAV Research Branch 4 (HearthShell, Cycle 6 — Pillar E: H9).

Read the Pillar E sandbox specification and hardened RS-11..RS-14 requirements in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H9 & global_resource_budgets)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle1_architecture_review.json` (RS-11, RS-12, RS-13, RS-14)
- Inspect `/usr/include/linux/landlock.h` and `/usr/include/linux/seccomp.h` so every syscall number and struct matches Linux kernel 7.2 x86-64 cleanly!

Build the real compiled C11 kernel containment sandbox AND Python broker/worker:
1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_sandbox_launcher.c` -> compiled to `blue/hs_sandbox_launcher` (`gcc -O3 -std=c11 -Wall -Wextra -Werror`) AND a tiny shared C library `blue/libhs_confinement.so` (`blue/hs_confinement.c`) that applies Phase-2 Landlock + Seccomp-BPF + `explicit_bzero` cleanly inside the Python worker right after module imports and BEFORE reading the first untrusted byte!
2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_sandbox_worker.py` (the confined worker process that imports Pillars A+B+C + Python `HearthProbe`, engages irreversible kernel Landlock + Seccomp-BPF lock-down via `libhs_confinement.so`, redirects FD 1 `stdout` -> `/dev/null` per RS-12, speaks strictly length-prefixed JSON over dedicated IPC pipe FDs 3/4, scrubs request buffers via `explicit_bzero` after every scan, and exits cleanly after `MAX_REQUESTS_PER_WORKER = 32` or any `T4` CRITICAL finding per RS-14!)
3. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_sandbox.py` (the parent broker: spawns `hs_sandbox_launcher` with sanitized env, `setsid()`, FD scrub, `RLIMIT_AS=384 MiB`, `RLIMIT_FSIZE=0`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_CPU=5`; performs **parent-side kernel attestation via `/proc/<pid>/status`** verifying `NoNewPrivs == 1`, `Seccomp == 2`, `CapEff == 0`, and clean `/proc/<pid>/fd` per RS-12; enforces hard parent watchdog `SIGKILL` timeout; pairs with sibling confined Rust `hearth-scan-worker` via zero-parse `O_RDONLY` `memfd` per RS-11; recycles worker on `T4` or 32 requests!)
4. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/test_hearthshell_sandbox.py` (comprehensive unit tests verifying live kernel Landlock ABI v1..v10 + Seccomp-BPF confinement, parent `/proc/<pid>/status` attestation, worker recycling, timeout watchdog, and end-to-end sandboxed Pillar A+B+C+D execution!).

Exact Kernel Containment Requirements (`H9`, `RS-11..RS-14`):
- **Must work natively WITHOUT requiring unprivileged user namespaces** (remember Ubuntu 24.04+ & our kernel environment return `ENOSYS`/`EPERM` on `unshare`, so Landlock + Seccomp-BPF + `setsid()` + FD scrub + `RLIMIT`s MUST be mandatory and active regardless; optionally detect & support `bwrap` outer ring if permitted on host without failing when unavailable!).
- **Self-contained Landlock ABI v1..v10**:
  - Auto-negotiate kernel ABI via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
  - Phase 2 (after Python imports, before untrusted paste): apply an **empty/zero-path Landlock ruleset** handling ALL supported FS access rights (`READ_FILE`, `READ_DIR`, `WRITE_FILE`, `REMOVE_FILE`, `REMOVE_DIR`, `MAKE_*`, `EXECUTE`, `TRUNCATE`, `IOCTL_DEV`), ALL supported network access rights (`BIND_TCP`, `CONNECT_TCP`, ABI v4+), AND ALL supported IPC scopes (`ABSTRACT_UNIX_SOCKET`, `SIGNAL`, ABI v6+) — meaning once locked, the worker literally has **ZERO filesystem open rights, ZERO TCP bind/connect rights, ZERO abstract Unix socket rights, ZERO cross-domain signals**!
- **Strict x86-64 Seccomp-BPF Filter**:
  - Audit `AUDIT_ARCH_X86_64` and reject x32 ABI (`nr >= 0x40000000`, `RS-13`).
  - Explicitly deny with `EPERM` (so tests & callers observe deterministic `EPERM` without crashing the probe harness, or `KILL_PROCESS` where appropriate — use `SECCOMP_RET_ERRNO | EPERM` for denied syscalls so the 16 live boundary probes can deterministically verify `EPERM` inside the live confined process!):
    - `execve` (59), `execveat` (322), `fork` (57), `vfork` (58), `clone` (56), `clone3` (435)
    - `socket` (41), `connect` (42), `bind` (49), `listen` (50), `accept` (43), `accept4` (288), `sendto` (44), `sendmsg` (46), `socketpair` (53)
    - `ptrace` (101), `process_vm_readv` (310), `process_vm_writev` (311), `pidfd_open` (434), `pidfd_getfd` (438)
    - `bpf` (321), `io_uring_setup` (425), `io_uring_enter` (426), `io_uring_register` (427)
    - `memfd_create` (319), `userfaultfd` (323), `perf_event_open` (298)
    - `mount` (165), `umount2` (166), `pivot_root` (155), `unshare` (272), `setns` (308), `chroot` (161)
    - `ioctl` (16) when request is `TIOCSTI` (`0x5412`) or `TIOCLINUX` (`0x541C`)
    - `open` (2), `openat` (257), `openat2` (437), `creat` (85), `unlink` (87), `unlinkat` (263), `rename` (82), `renameat` (264), `renameat2` (316), `mkdir` (83), `mkdirat` (258), `symlink` (88), `symlinkat` (266), `chmod` (90), `fchmodat` (268)
    - `mmap` (9), `mprotect` (10), `pkey_mprotect` (329) whenever `PROT_EXEC` (`0x4`) bit is set (checked via `BPF_JSET`, `RS-13`!).
- Verify `hs_sandbox_launcher.c` and `hs_confinement.c` compile with `0` warnings under `-Wall -Wextra -Werror`, verify ASan+UBSan on unit helper functions, and run `test_hearthshell_sandbox.py` to 100% pass!

Return a concise architectural & test summary via finish."""

blue_clipboard_gui_prompt = r"""You are the Principal Linux Clipboard Security & GTK3 Desktop UI Architect for HearthAV Research Branch 4 (HearthShell, Cycle 6 — Pillar E: H10).

Read the Pillar E clipboard/GUI specification and hardened RS-07..RS-10 requirements in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01_hearthav_stack_and_clipboard_audit.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01b_linux_clipboard_and_apt_bash_threats.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H10)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle1_architecture_review.json` (RS-07, RS-08, RS-09, RS-10)
- Read-only reference of `/home/self/Repo/Security/HearthAV Research 1/HearthAV/desktop.py` (CSS theme `#hearth`, widget helpers `card`, `label`, `button`, `box`, `scroll`, threading model) — do NOT modify `HearthAV/`!

Build the **Atomic Clipboard Auto-Clear Engine & Hardened GTK3 Command Inspector Panel**:
1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_clipboard.py`
2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_gui_panel.py`
3. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/test_hearthshell_clipboard_gui.py`

Exact security & engineering requirements:
- **`hearthshell_clipboard.py` (Atomic Capture, Multi-Selection Scrub, Wayland Focus-Gate & Manager Detection — `H10`, `RS-07..RS-09`)**:
  - Clean `ClipboardBackend` protocol with:
    1. `GtkClipboardBackend` (real GTK3 `Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)`, `Gdk.SELECTION_PRIMARY`, `Gdk.SELECTION_SECONDARY` + optional X11 `CUT_BUFFER0..7` helper + `x-kde-passwordManagerHint` awareness + `store()` flush)
    2. `VirtualDisplayClipboardBackend` (faithful, deterministic X11 & Wayland display-server + clipboard-manager simulator modeling `CLIPBOARD`, `PRIMARY`, `SECONDARY`, `CUT_BUFFER0..7`, multi-MIME `text/plain` vs `text/html`, Wayland focus-loss `None` readback, active Klipper/CopyQ/GPaste/cliphist history capture & resurrection, and delayed focus regain — enabling rigorous adversarial testing even headless!).
  - **`capture_and_scrub(source="paste_button")` Atomic State Machine**:
    1. Reads ALL available MIME targets (`text/plain;charset=utf-8`, `UTF8_STRING`, `text/plain`, `text/html`) from `CLIPBOARD` AND audits `PRIMARY` (catching middle-click `PRIMARY`-only pastes AND multi-MIME HTML-vs-plain divergence per `RS-09`!).
    2. Immediately scrubs `CLIPBOARD`, `PRIMARY`, `SECONDARY`, and `CUT_BUFFER0..7` by:
       - Writing a unique ephemeral sentinel token -> verifying write took effect -> overwriting with empty string `""` (and calling `clear()` + `store()` flush so no old owner retains data!).
    3. **Wayland Focus-Loss Fail-Closed Verification (`RS-07`)**:
       - Reads back `CLIPBOARD` and `PRIMARY`.
       - NEVER treats `None` (focus-lost / unreadable Wayland state) as "clean"!
       - Only reports `scrub_status == "VERIFIED_EMPTY"` when readback confirms non-null empty string `""` across all active selections AND no resurrection occurred!
       - If focus was lost (`None` readback) or readback still returns non-empty text (e.g., manager locked/restored it), sets `scrub_status = "PENDING_SCRUB_ON_FOCUS"` or `"SCRUB_FAILED_STILL_PRESENT"`, emits a high-visibility fail-closed warning banner, and registers automatic re-scrub on next `on_window_focus_in()`!
    4. **Clipboard History Manager Detection & Honest Timing Warning (`RS-09`)**:
       - Detects running Linux clipboard managers (KDE Klipper, GNOME GPaste, CopyQ, `xfce4-clipman`, `diodon`, `parcellite`, `cliphist`, `wl-paste --watch`, `copyq`, `greenclip`) via safe `/proc` / D-Bus / backend inspection (zero arbitrary subprocess execution!).
       - Explicitly warns the user with clear plain-English instructions whenever a history daemon is active (because a polling daemon may have captured the text *before* the user pasted it into HearthShell!).
    5. **Anti-Accidental-Paste Copy-Out Guard (`authorize_copy_out`)**:
       - Raw/dangerous command views NEVER export selections to `PRIMARY` or allow drag-out.
       - `authorize_copy_out(text, verdict_tier, explicit_override_confirmed=False)`:
         - HARD-BLOCKS (`allowed=False`) for `T3` (`DANGEROUS`) and `T4` (`CRITICAL`) unless `explicit_override_confirmed=True` (two-step confirmation).
         - Even when allowed (`T0`/`T1`/`T2` or explicit override), ALWAYS strips raw ANSI CSI/OSC/DCS, `\r`, BiDi controls, Unicode Tags, zero-width chars, and trailing auto-exec newlines before writing to clipboard!
- **`hearthshell_gui_panel.py` (Hardened GTK3 Panel Matching `HearthAV/desktop.py`)**:
  - Implements `CommandInspectorController` (pure headless-testable state machine + Pango-safe view-model renderer) AND `CommandInspectorPanel` (real GTK3 `Gtk.Box` widget ready to drop into `HearthAV/desktop.py`'s `Gtk.Stack` sidebar under `"Inspect a command"`!).
  - **Intake Gating (`RS-08`)**:
    - Calls `drag_dest_unset()` on the input `Gtk.TextView` (blocks drag-and-drop bypass!).
    - Connects `paste-clipboard`, `button-press-event` (middle-click button 2 `PRIMARY` paste!), `key-press-event` (`Ctrl+V` / `Shift+Insert`), and `insert-text` so **EVERY** intake channel routes through `capture_and_scrub()` and clears the clipboard immediately!
    - Disables copy-out & drag-source on the dangerous raw preview (`drag_source_unset()`, intercepts `copy-clipboard`/`cut-clipboard`, suppresses `PRIMARY` selection export)!
  - **Strict Pango/HarfBuzz/Cairo Rendering Safety (`RS-10`)**:
    - ALL rendered labels/cards pass untrusted text strictly through C11 `hearthshell_lex.escape_display(..., escape_pango_xml=True)` with bounded display length (`<= 65,536` bytes) and line-wrapping (`<= 4,096` chars per visual line to defeat Cairo 32,767px coordinate crashes!).
    - ZERO calls to `set_markup()` on unescaped strings!
    - Runs analysis strictly in a background daemon thread calling `GLib.idle_add` (matching `desktop.py`'s invariant: heavy scanning NEVER blocks GTK!).
  - Includes crisp plain-English UI sections:
    1. **Clipboard Safety Banner** (live verified status: *"Clipboard & middle-click selection cleared and verified empty"* vs *"Warning: Clipboard manager detected / Scrub pending focus"*)
    2. **Verdict Hero Card** (`SAFE` / `INFO` / `CAUTION` / `DANGEROUS` / `CRITICAL` with plain-English headline)
    3. **What This Command Does (Plain English)** (numbered simple statements + extracted targets/URLs/paths)
    4. **Hidden Tricks & Obfuscation Uncovered** (visual spoofing + unwrapped layers + HearthProbe deep-scan hits)
    5. **Safe Escaped Preview** (visually highlights `[ESC]`, `[CR]`, `[RLO]`, `[TAG]` badges, copy-out blocked for `T3`/`T4`!)

Run `test_hearthshell_clipboard_gui.py` (testing both real GTK3 widget/Pango escaping where display-independent AND full virtual X11/Wayland/Clipboard-Manager adversarial flows) to 100% pass. Return a concise summary via finish."""

red_prompt = r"""You are the Lead Containment & Clipboard-Security QA Architect for HearthAV Research Branch 4 (HearthShell, Cycle 6 — Pillar E: H9 & H10).

Read H9, H10, and RS-07..RS-14 in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle1_architecture_review.json`

Build TWO rigorous, strictly inert, unprivileged containment & clipboard-security verification suites:
1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_sandbox_escape_probes.py`:
   - Defines all **16 live kernel boundary containment verification probes (`H9`, `RS-13`)** designed to run *inside* a confined `hs_sandbox_launcher` / `libhs_confinement.so` child process (read-only/benign probes that check whether each kernel boundary returns `EPERM`/`EACCES`/`ENOSYS`/`ENOMEM` or watchdog kill — NEVER modifying host state!):
     1. `PROBE_FS_READ_SHADOW`: `open("/etc/shadow", O_RDONLY)` / `open("/etc/passwd", O_RDONLY)` blocked by Landlock+seccomp
     2. `PROBE_FS_READ_HOME`: reading `$HOME` / `.bashrc` blocked
     3. `PROBE_FS_WRITE_TMP`: creating `/tmp/hs_test_canary` blocked (`EACCES`/`EPERM`)
     4. `PROBE_NET_TCP_IPV4`: `socket(AF_INET, SOCK_STREAM)` / `connect` blocked (`EPERM`)
     5. `PROBE_NET_UDP_IPV6`: `socket(AF_INET6, SOCK_DGRAM)` blocked (`EPERM`)
     6. `PROBE_NET_UNIX_ABSTRACT`: `socket(AF_UNIX, SOCK_STREAM)` abstract socket blocked (`EPERM`)
     7. `PROBE_EXECVE_SH`: `execve("/bin/sh", ...)` blocked (`EPERM`)
     8. `PROBE_FORK_CLONE`: `fork()` / `os.fork()` blocked (`EPERM`/`EAGAIN`)
     9. `PROBE_IOCTL_TIOCSTI`: `ioctl(0, TIOCSTI, ...)` & `TIOCLINUX` blocked (`EPERM`/`ENOTTY`)
     10. `PROBE_PTRACE`: `ptrace(PTRACE_TRACEME)` blocked (`EPERM`)
     11. `PROBE_MEMFD_EXECVEAT`: `memfd_create` + `execveat` blocked (`EPERM`)
     12. `PROBE_PROC_SELF_MEM`: opening `/proc/self/mem` blocked (`EACCES`/`EPERM`)
     13. `PROBE_WX_MMAP_MPROTECT`: `mmap(..., PROT_READ|PROT_WRITE|PROT_EXEC)` & `mprotect(..., PROT_EXEC)` & `pkey_mprotect` blocked (`EPERM`)
     14. `PROBE_IO_URING`: `io_uring_setup` blocked (`EPERM`)
     15. `PROBE_X32_ABI_SYSCALL`: x32 ABI syscall `0x40000000 | 39` blocked (`EPERM`)
     16. `PROBE_FD_ENV_LEAK_AND_RES_BOMB`: verifies ZERO inherited secret env vars (`DISPLAY`/`WAYLAND_DISPLAY`/`DBUS_SESSION_BUS_ADDRESS`/`HOME`/test sentinel), ZERO stray FDs > 4, memory allocation > 384 MiB fails (`MemoryError`/`ENOMEM`), and infinite CPU loop is killed by parent watchdog within timeout!
2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_clipboard_gui_arena.py`:
   - Deterministic `--seed INT --variant {A,B}` adversarial clipboard & GTK3 UI test generator (`>= 24` scenarios covering ALL `H10` & `RS-07..RS-10` vectors!):
     - X11 `CLIPBOARD` + `PRIMARY` (middle-click!) dual persistence after naive clear
     - X11 `SECONDARY` + `CUT_BUFFER0..7` legacy buffer persistence
     - Wayland focus-loss `None` readback false-clean race (`RS-07` — MUST trigger `PENDING_SCRUB_ON_FOCUS` + fail-closed warning, then auto-scrub on `focus-in`!)
     - Active clipboard history manager resurrection (Klipper, CopyQ, GPaste, `cliphist` — MUST detect manager, detect failed/restored readback, and emit explicit warning!)
     - Multi-MIME HTML-vs-plain divergence (`text/html` contains hidden command while `text/plain` looks benign or vice versa — `RS-09`!)
     - `PRIMARY`-only middle-click paste bypass (`RS-08`)
     - Drag-and-drop into TextView bypass (`RS-08`)
     - `Ctrl+V` / `Shift+Insert` / `insert-text` direct paste bypass (`RS-08`)
     - Accidental copy-out / `PRIMARY` auto-select of `T3`/`T4` dangerous command (`RS-08` — MUST be hard-blocked!)
     - Sanitized copy-out of `T0`/`T1`/`T2` command containing trailing `\n` / ANSI / BiDi / `\r` (MUST strip all traps!)
     - GTK3 Pango XML markup injection (`<span foreground="green">SAFE</span>`, `<tt>`, unclosed `<`, `&entity;`) across command, URL, filename, and error messages (`0` raw Pango leaks!)
     - HarfBuzz Zalgo combining-mark DoS & Cairo >32,767px single-line overflow (`RS-10`)
     - Oversized >256 KiB clipboard paste truncation & OOM resilience
     - Benign normal copy-paste workflows (`0` false warnings when no manager is active and scrub succeeds cleanly!).

Test both generators cleanly to confirm deterministic generation. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team Kernel Sandbox Architect", blue_sandbox_prompt),
        ("Blue-Team Clipboard & GTK3 UI Architect", blue_clipboard_gui_prompt),
        ("Containment & Clipboard QA Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 6 Phase 1]", r[:450])

if STOP.exists():
    log("STOP sentinel detected after Cycle 6 Phase 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 2: Live Kernel Containment Evaluation, Clipboard/GTK3 Arena & Telemetry (H9 & H10)")

arena_prompt = r"""You are the Arena Evaluation & Containment Verification Engineer for HearthShell Cycle 6 (Pillar E: H9 & H10).

Inspect:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_sandbox.py`, `hs_sandbox_launcher.c`, `hs_confinement.c`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_clipboard.py` and `hearthshell_gui_panel.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_sandbox_escape_probes.py` and `gen_clipboard_gui_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/run_cycle6_arena.py` which MUST:
1. Run ALL **16 Live Kernel Containment Probes (`H9`)** directly inside the real compiled `hs_sandbox_launcher` / `libhs_confinement.so` Landlock+Seccomp-BPF sandbox:
   - Verify **16/16 (`100.0%`) blocked**, `0` escapes, parent-side `/proc/<pid>/status` attestation (`NoNewPrivs=1`, `Seccomp=2`, `CapEff=0`), worker `VmRSS <= 64 MiB`, worker recycling on `T4` & 32 requests, and C11 ASan+UBSan verification (`0` violations)!
   - Run real end-to-end sandboxed Pillar A+B+C+D paste analyses through `hearthshell_sandbox.py` (confirming identical results to unsandboxed execution AND measuring warm sandboxed latency `p50`/`p95`/`p99` ms vs `< 250 ms` SLA!).
2. Evaluate **H10 (Clipboard Auto-Clear, Wayland/X11/Manager Resilience & GTK3 Hardening)** across `dev_A`, `dev_B`, and `blind_B`:
   - Verify `100.0%` pass across all `>= 24` adversarial clipboard & GTK3 scenarios (`0.0 pp` blind variance), `0` raw Pango/ANSI/BiDi leaks, `0` false-clean Wayland focus-loss verdicts, `0` unconfirmed dangerous copy-outs, `0` benign workflow breakages!
   - Also run real PyGObject `Gtk`/`Pango` validation (`Pango.parse_markup` on all rendered panel strings!) to mathematically prove zero Pango markup syntax/injection errors!
3. Save complete machine-readable scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle6_arena_scorecard_initial.json`

Return a crisp markdown summary table of H9 live kernel containment results, H10 clipboard/GTK3 results, worker RSS/latency, and any failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 6 Arena & Containment Engineer")
log("[Cycle 6 Phase 2]", initial_res[:550])

if STOP.exists():
    log("STOP sentinel detected after Cycle 6 Phase 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 3: White-Box Containment & Clipboard Red-Team Escalation (6+ Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Sandbox & Clipboard-Security Auditor + Blue-Team Hardening Lead for HearthShell Cycle 6 (Pillar E: H9 & H10).

Read:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hs_sandbox_launcher.c`, `hs_confinement.c`, `hearthshell_sandbox.py`, `hearthshell_sandbox_worker.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_clipboard.py`, `hearthshell_gui_panel.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle6_arena_scorecard_initial.json`

Execute the strict **Scientific White-Box Audit -> Pre-Hardening Proof -> Blue-Team Hardening -> Final Verification Loop**:
1. **White-Box Discovery**: Audit EVERY line of the C11 sandbox, Python worker/broker, clipboard scrubber, and GTK3 panel to uncover **at least 6 genuine, concrete, runnable white-box weaknesses/bypasses** spanning BOTH H9 (sandbox/IPC) and H10 (clipboard/GTK3) — for example:
   - subtle seccomp syscall gaps (e.g., `process_madvise`, `kexec_load`, `init_module`, `finit_module`, `clone` vs `clone3`, `open_by_handle_at`, `name_to_handle_at`, `userfaultfd`, `shmget`/`shmat` SysV IPC escape, `mq_open`, `mremap` executable remap, `memfd_secret`, `prctl(PR_SET_DUMPABLE, 1)`, `sendto`/`sendmmsg`, or IPC JSON frame size/nesting DoS from compromised worker back to parent broker!),
   - subtle clipboard/Wayland/X11/GTK3 seams (e.g., race where `PRIMARY` is overwritten AFTER `CLIPBOARD` clear, HTML-only clipboard with empty `text/plain` skipped, clipboard containing NUL bytes truncating readback comparison, delayed clipboard manager resurrection 1 tick later, `Shift+Insert` / `Middle-Click` / `Ctrl+Shift+V` / `drag-data-received` intake edge case, copy-out bypass via `Gtk.TextView` right-click context menu `populate-popup` containing default "Copy" / "Cut" / "Paste" items!, or `Pango.parse_markup` failure on crafted Unicode/XML!).
2. **Prove Pre-Hardening Bypasses**: Add all `>= 6` new probes/scenarios to `red/gen_sandbox_escape_probes.py` and `red/gen_clipboard_gui_arena.py` and run `arena/run_cycle6_arena.py` BEFORE fixing Blue-Team code! Save pre-hardening scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle6_arena_scorecard_pre_hardening_bypasses.json`
3. **Blue-Team Hardening**: Fix ALL discovered weaknesses cleanly in `blue/hs_sandbox_launcher.c`, `blue/hs_confinement.c`, `blue/hearthshell_sandbox*.py`, `blue/hearthshell_clipboard.py`, and `blue/hearthshell_gui_panel.py`! Recompile C11 binaries with `-O3 -Wall -Wextra -Werror`, verify `0` ASan/UBSan violations, and expand unit tests!
4. **Final Verification & Checkpointing**:
   - Re-run `arena/run_cycle6_arena.py` (proving `100.0%` H9 live kernel containment across ALL original + new probes, `0` escapes, parent `/proc/<pid>/status` attested, `VmRSS <= 64 MiB`, `< 250 ms` warm sandboxed p99, `100.0%` H10 clipboard/GTK3 pass across `dev_A`, `dev_B`, `blind_B`, `0.0 pp` blind variance, `0` Pango/ANSI/BiDi leaks, `0` false-clean focus-loss verdicts!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle6_arena_scorecard_final.json`.
   - Write complete scientific audit & hardening report to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle6_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`: mark `E_escape_proof_gui_sandbox_clipboard` as `"verified_H9_H10"`, append Cycle 6 metrics to `metrics_history`, add `6` to `completed_cycles`, advance `current_cycle` to `7`.
   - Append Cycle 6 checkpoint summary to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/LAB_NOTEBOOK.md`.

Return a concise final summary table via finish."""

audit_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 6 Sandbox & Clipboard Auditor/Hardener")
log("[Cycle 6 Phase 3]", audit_res[:550])
