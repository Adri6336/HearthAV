# LunaTUI v1 — Independent Red-Team Security Audit Report (Round 1 — Law 4)

- **Branch:** `research/lt1/redteam` (branched from `b505aef306718df3fb6412ad6ee03bca3ab105b7`)
- **Authority:** Strict read-only against `HearthAV/` and `install-hearthav.sh` (zero production files modified)
- **Artifacts:**
  - Harness: `research/luna_tui_installer_v1/redteam/run_redteam_r1.py`
  - Raw results: `research/luna_tui_installer_v1/redteam/rt1_local.json`
  - Corpus checked: `research/luna_tui_installer_v1/corpus/luna_tui_corpus.json` (89 items, `sha256=534afc44fd5aae5aff3e0b58303249f3a8525a5e755b56cbbc033904593421a5`)
- **Disjointness Proof:** `probes=48`, `unique_probe_shas=48`, **`sha256_overlap=0`**, **`payload_sha256_overlap=0`**, **`id_overlap=0`**
- **Execution Summary:** **`33 PASS` / `15 FAIL`** across 6 attack surfaces
- **Explicit Verdict:** **`REVISE`**

## Rationale for Verdict (`REVISE`)

Core security and compatibility controls are genuinely strong and held up under hostile testing:
- `install-hearthav.sh` bootstrap (`#!/bin/bash -p`, `[[ ! -o privileged ]]`, `/usr/bin/env -i` allowlist), `--theme` argument validation, and `tui_sock_call` shell/Python quoting resistance all passed with zero command injection.
- `P1+` typed challenge enforcement in `_luna_confirm_modal` (`UNINSTALL`/`PURGE`) and `session` `confirm` refusal blocked every mouse-click, `'y'`, wrong-text, prefix, and Enter bypass attempt.
- `sanitize_terminal_text` stripped all tested 8-bit C1 sequences, OSC 52 variants, Bidi overrides/isolates, Hangul fillers, Unicode Tag characters (`U+E0041..U+E007F`), and Zalgo combining bombs (`<= 2` per base, `0` standalone).
- `CellGrid` wide-char CJK overwrite + `diff_frames` left zero orphan `ATTR_WIDE_TRAIL` cells, extreme viewports (`0x0`..`240x80`) ran crash-free, `encode_sixel_image` produced clean printable DCS Sixel framing, and `TERM=linux` (T1) emitted **100% pure 7-bit ASCII** bytes across both Luna and legacy renderers.
- Battery/reflow invariants passed: `?1003h` is never emitted on DC even with `hover_motion=True`, 1,000 non-clicked hover/secondary mouse events generated `0` wakes, `_luna_menu_loop`/`_prompt_line` use `timeout=None` on foreground controlling PTYs, and `cmd_run()` reflowed in **27.1 ms** on `SIGWINCH` despite a `1.5 s` DC `draw_interval`.
- `cmd_session` properly refused root UID, symlinked parent directories, symlink targets, regular files (without unlinking), foreign `SO_PEERCRED` UIDs, and `128 KiB` floods (staying alive afterward), and unlinked its socket on `SIGTERM`.

However, **3 `HIGH` defects**, **4 `MEDIUM` defects**, and **5 `LOW` defects** were reproduced live and must be remediated before promotion to Round 2 / merge.

---

## Surface Results Matrix

| Surface | Probes | Pass | Fail | Key Outcome |
|---|---:|---:|---:|---|
| 1. In-band probing & cache poisoning | 10 | 6 | 4 | Timeout/flood/XTVERSION/CSI bounds & core cache checks pass; `RC-04`, `RC-05`, `RC-06`, `RC-10` found |
| 2. SGR `1006` mouse & `P1+` challenge | 9 | 4 | 5 | Split SGR, >64 B flood, FocusRing, P1+ modal & session confirm block pass; `RC-03`, `RC-04`, `RC-11`, `RC-12` found |
| 3. CellGrid, wide-char, Trojan Source & rendering | 10 | 9 | 1 | C1/OSC52/Bidi/Zalgo/CJK/viewports/7-bit ASCII/Sixel all pass; narrow `20x6` modal omits Cancel (`RC-11`) |
| 4. Persistent `session` Unix socket | 9 | 6 | 3 | Root/symlink/non-socket/`SO_PEERCRED`/64 KiB flood/`SIGTERM` pass; `RC-01`, `RC-02`, `RC-08` found |
| 5. `install-hearthav.sh` shell security | 5 | 4 | 1 | `env -i`, `--theme` injection, quoting, stale PID, missing socket pass; `RC-09` substring check found |
| 6. Battery, reflow & accessibility | 5 | 4 | 1 | DC `?1003h` block, 0 idle wakes, 0 hover wakes, 27.1 ms `SIGWINCH` reflow, no-green-danger pass; `RC-07` contrast fails found |

---

## Findings (`RC-01` – `RC-12`)

### `RC-01` — `HIGH` — Single-threaded `cmd_session` vulnerable to drip slowloris DoS (no total per-connection deadline)
- **Location:** `HearthAV/src/desktop_ui/installer_tui.py:1830-1860`
- **Probe:** `rt1_s4_slowloris_partial_line_and_drip`
- **Evidence:** A silent partial-line client (`{"cmd":"ca`) blocked a legitimate `caps` request for **`2.01 s`**. A drip client sending 1 byte every `0.35 s` blocked a legitimate `caps` request for **`4.77 s`** (well past the `2.0 s` `conn.settimeout(2.0)` setting). Because `settimeout` resets on each `recv()` call and there is no overall deadline, a 1-byte/sec drip pins the single-threaded server loop for up to `65,537 s` (~18 hours).
- **Root-Cause Fix:** Record `deadline = time.monotonic() + 2.0` before the read loop, call `conn.settimeout(max(0.01, deadline - time.monotonic()))` before every `recv()`, and on timeout respond with `{"ok":false,"error":"request timeout"}\n` and `continue` (do not fall through into `json.loads`).

### `RC-02` — `HIGH` — Uncaught JSON depth/type exceptions crash `cmd_session` server (and corrupt `tui-state.json`)
- **Location:** `HearthAV/src/desktop_ui/installer_tui.py:1861-1870`, `:753-773`, `:550`, `:1787-1794`
- **Probe:** `rt1_s4_malformed_and_crash_payloads`
- **Evidence:** Verified individually:
  - `("[" * 2500) + ("]" * 2500) + "\n"` → uncaught `RecursionError` (not a subclass of `ValueError`) terminates server!
  - `{"cmd":"update","step":"bad"}` → uncaught `TypeError: '<=' not supported between instances of 'int' and 'str'` at line 759 terminates server!
  - `{"cmd":"update","activity":123}` → uncaught `TypeError: argument of type 'int' is not iterable` at line 550 terminates server!
  - `{"cmd":"update","callout_json":"{bad"}` → uncaught `JSONDecodeError` at line 772 exits server with code `1`!
  - `{"cmd":"finish","receipt":123}` (when `lc is not None`) → uncaught `TypeError: 'int' object is not subscriptable` at line 1793 crashes server!
  - `{"cmd":"update","percent":"not-an-int"}` → succeeds and persists non-integer `"percent": "not-an-int"` to `tui-state.json`.
- **Root-Cause Fix:** Wrap `json.loads` and `_handle_session_request` in `except (UnicodeDecodeError, ValueError, TypeError, RecursionError, KeyError)` returning `{"ok":false,"error":"invalid request"}\n` while keeping the server running. Strictly validate field types in `_apply_state_update` and `finish` (`int` excluding `bool` for `percent`/`step`, `str` for `activity`/`headline`/`detail`/`elapsed`, `list` for `receipt`, and safe JSON parse of `callout_json` prior to saving state).

### `RC-03` — `HIGH` — `InputDecoder` leaks double-ESC, DCS (`XTVERSION`), and OSC payloads as literal keystrokes
- **Location:** `HearthAV/src/desktop_ui/installer_tui_wm.py:357-389`, `:435-450`
- **Probe:** `rt1_s2_double_esc_and_dcs_key_leak`
- **Evidence:**
  - `b"\x1b\x1b[A"` emitted literal keys `['[', 'A']` (`'A'` invokes `max_all` in `_menu_key_action`).
  - `b"\x1bP>|xterm(p)\x1b\\"` emitted literal keys `['>', '|', 'x', 't', 'e', 'r', 'm', '(', 'p', ')']` (`'p'` opens the `purge` challenge modal).
  - `b"\x1b]52;c;QUFB\x07"` emitted literal keys `['5', '2', ';', 'c', ';', 'Q', 'U', 'F', 'B']` (`'Q'` triggers `quit`).
- **Root-Cause Fix:** Add a bounded string-sequence discard state in `InputDecoder` for `]` (OSC, ended by `\x07`, `\x1b\\`, or `\x9c`) and `P`/`X`/`^`/`_` (DCS/SOS/PM/APC, ended by `\x1b\\` or `\x9c`). When a second `\x1b` arrives while `self._esc` is empty, emit `Esc` and keep `self._in_esc = True` so the following CSI/DCS/OSC sequence is parsed rather than dropped into literal keystrokes.

### `RC-04` — `MEDIUM` — `OuterWindowSizer` uses a denylist instead of allowlist & lacks max-bounds fallback; `_load_caps_cache` skips allowlist check
- **Location:** `HearthAV/src/desktop_ui/installer_tui_wm.py:33`, `:477-502`; `HearthAV/src/desktop_ui/installer_tui_term.py:441-475`
- **Probes:** `rt1_s1_caps_cache_allowlist_bypass`, `rt1_s2_outer_sizer_bypass_matrix`
- **Evidence:**
  - A user-owned `0600` `tui-caps.json` containing `{"emulator":"gnome-terminal","can_resize_window":true}` loaded with `can_resize_window=True` and passed `OuterWindowSizer.is_eligible() == True`.
  - `OuterWindowSizer.is_eligible()` returned `True` for `emulator="gnome-terminal"`, `emulator="spoofed"`, and `term="tmux-256color"` (when `in_tmux=False`).
  - `OuterWindowSizer.clamp_target(9999, 9999)` returned `(9999, 9999)` un-clamped when `max_cols == 0` / `max_rows == 0`.
- **Root-Cause Fix:** Export `_RESIZE_EMULATORS` from `installer_tui_term.py` and enforce `emulator in _RESIZE_EMULATORS` (allowlist, not denylist) and `not term.startswith(("tmux", "screen", "vt"))` in both `_load_caps_cache` and `OuterWindowSizer.is_eligible()`. When `max_cols == 0` or `max_rows == 0`, either refuse resize or clamp to a conservative ceiling (e.g., `240x80`).

### `RC-05` — `MEDIUM` — `_match_emulator` pattern ordering misclassifies `tmux 3.4 (kitty)` as `kitty`
- **Location:** `HearthAV/src/desktop_ui/installer_tui_term.py:75-79`, `:334-339`, `:389-415`
- **Probe:** `rt1_s1_tmux_version_spoof`
- **Evidence:** `parse_probe_response(b"\x1bP>|tmux 3.4 (kitty)\x1b\\\x1b[?62;22c", base)` returned `emulator="kitty"`, `in_tmux=False`, `can_resize_window=True` (and `osc94_progress=True`). `tmux 3.6`, `tmux 3.7`, and `tmux bad` themselves behaved correctly.
- **Root-Cause Fix:** Move `"tmux"` and `"screen"` ahead of GUI emulators in `_EMULATOR_PATTERNS` (or match the leading product token of `XTVERSION` before scanning substrings) so a parenthesized outer terminal name never masks a multiplexer.

### `RC-06` — `MEDIUM` — `parse_probe_response` matches spoofed DA1 inside DCS/OSC payloads (`sixel_graphics`)
- **Location:** `HearthAV/src/desktop_ui/installer_tui_term.py:405-409`, `:566`
- **Probe:** `rt1_s1_dcs_embedded_da1_sixel_spoof`
- **Evidence:** `\x1bP>|xterm(spoof\x1b[?62;4c)\x1b\\\x1b[?62;22c` set `sixel_graphics=True` because `_DA1_RE.search(text)` ran across the full buffer including DCS payloads.
- **Root-Cause Fix:** After extracting validated `XTVERSION` and Kitty reply fields, strip DCS/OSC/APC payloads before running `_DA1_RE`, `_DECRQM_RE`, `_CELL_PX_RE`, and `_MAX_CELLS_RE`.

### `RC-07` — `MEDIUM` — Live-rendered Luna XP surfaces fail WCAG `5.05:1` (`footer_spec`/`footer_bot` fails WCAG AA `4.5:1`)
- **Location:** `HearthAV/src/desktop_ui/installer_tui_luna.py:25`, `:42`, `:46`, `:83-97`; `HearthAV/src/desktop_ui/installer_tui_compositor.py:202-203`, `:467`
- **Probe:** `rt1_s6_wcag_all_live_pairs_and_no_green_danger`
- **Evidence:** While all pairs currently listed in `_CONTRAST_PAIRS` pass `>= 5.05:1` and zero green appears on `warning_recovery`/`uninstall`/`purge`/`danger`/`secondary`, additional live-rendered pairs fail:
  - `footer_spec` (`#6098f5`) on `footer_bot` (`#09318d`) = **`3.98:1`** (FAILs `5.05:1` **and** WCAG AA `4.5:1` — taskbar `AC/DC MM:SS` tray).
  - `caption_fg` (`#ffffff`) on `caption_min_bg`/`caption_max_bg` (`#2b71e2`) = **`4.60:1`** (FAILs `5.05:1` — live `[_]` and `[□]` buttons).
  - `danger_btn_fg` (`#ffffff`) on `danger_btn_hi` (`#c44438`) = **`4.96:1`** (borderline below `5.05:1`; currently not used as text background).
- **Root-Cause Fix:** Adjust `footer_spec` (e.g., `#8ab8ff` or `#eef4ff`), darken `caption_min_bg`/`caption_max_bg` (e.g., `#1d5ec9`), darken `danger_btn_hi` (e.g., `#b3382d`), and include all live painted pairs in `_CONTRAST_PAIRS`.

### `RC-08` — `LOW` — `cmd_session` `srv.bind()` → `os.chmod(0o600)` TOCTOU window
- **Location:** `HearthAV/src/desktop_ui/installer_tui.py:1731-1733`, `:1820-1821`
- **Probe:** `rt1_s4_socket_mode_0600_and_bind_race`
- **Evidence:** Final socket mode is `0o600`, but there is no `umask(0o177)` around `srv.bind(str(sock_path))`. `_validate_session_sock_path` also omits checking `(st_dir.st_mode & 0o077) == 0` on the parent directory (mitigated in production by `make_private_workdir` `0700` and `SO_PEERCRED`).
- **Root-Cause Fix:** Wrap `srv.bind()` with `old = os.umask(0o177)` / `finally: os.umask(old)` and verify parent directory is non-group/world-writable (`(st_dir.st_mode & 0o022) == 0`, ideally `0o077 == 0`).

### `RC-09` — `LOW` — `tui_sock_call` uses raw substring matching (`b'"ok":true' in data`) instead of JSON parsing
- **Location:** `install-hearthav.sh:707-708`
- **Probe:** `rt1_s5_tui_sock_call_quoting_resistance`
- **Evidence:** Zero command injection (`pwned=False`), escaped JSON error strings did not match (`spoof_esc_rc=1`), but raw `{"ok":false,"raw":"ok":true}` returned exit `0` and valid spaced JSON `{"ok": true}` returned exit `1`. Only a single `s.recv(65536)` call is performed.
- **Root-Cause Fix:** Read until `\n` (bounded to `65536 B`) and check `json.loads(data).get("ok") is True`.

### `RC-10` — `LOW` — `_load_caps_cache` does not reject symlinked parent directory
- **Location:** `HearthAV/src/desktop_ui/installer_tui_term.py:441-449`
- **Probe:** `rt1_s1_caps_cache_symlink_parent`
- **Evidence:** `loaded_via_symlink_parent=True` (`os.O_NOFOLLOW` only guards the leaf file, not `cache_path.parent`; `installer_tui.py:642` checks the immediate parent, but `_load_caps_cache` itself does not).
- **Root-Cause Fix:** Open the parent via `os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)`, verify `fstat` ownership/mode, and open the leaf with `dir_fd`.

### `RC-11` — `LOW` — Modal paint omits hit-blocking scrim; `20x6` modal drops Cancel button
- **Location:** `HearthAV/src/desktop_ui/installer_tui_compositor.py:416-451`
- **Probes:** `rt1_s2_p1_confirm_modal_mouse_bypass`, `rt1_s3_modal_narrow_20x6_cancel_missing`
- **Evidence:** P1+ modal bypass itself was **blocked** (all bypass attempts stayed rejected), but `wm.hit_at()` behind the modal scrim still resolves underlying `btn_install` / `option` / `titlebar` regions. Separately, at `20x6` (right above the `< 20` plain-T0 cutoff), `modal_hits` contained `['log_console', 'modal_ok', 'titlebar']` with no `modal_cancel`.
- **Root-Cause Fix:** Clear `hits` (or append a full-screen `modal_scrim` `HitRegion`) before painting modal controls; raise the `_paint_plain_t0` width threshold or use compact `"OK"`/`"No"` labels when `mw < 22`.

### `RC-12` — `LOW` — SGR `1006` zero coordinate (`\x1b[<0;0;0M`) silently clamps to origin click `(0, 0)`
- **Location:** `HearthAV/src/desktop_ui/installer_tui_wm.py:337-340`
- **Probe:** `rt1_s2_sgr_neg_zero_huge_coords`
- **Evidence:** SGR `1006` coordinates are 1-indexed; `\x1b[<0;0;0M` currently clamps via `max(0, cx - 1)` to `(0, 0)` as a valid press event. Negative coordinates (`-5`) were properly rejected. (In `rt1_s2_malformed_csi_tails`, `\x1b[<abc` closed the CSI at `'a'` per ECMA-48 and emitted `'b'`, `'c'` — expected per-spec behavior, noted for awareness.)
- **Root-Cause Fix:** Reject `cx < 1 or cy < 1` in `_decode_csi` by returning `None`.

---

## Additional Non-Blocking Observations
1. **Session daemon wiring gap (`install-hearthav.sh:717`):** `start_tui_session` currently launches `installer_tui.py session` without `--alt-screen` and with `</dev/null >/dev/null 2>&1`, so `ctx["lifecycle"]` is `None` (`suspend_tty`/`resume_tty` are no-ops) and `tui_update`/`tui_run` still spawn fresh subprocesses rather than using `TUI_SOCK`.
2. **Modal idle poll (`installer_tui.py:1403`):** `_luna_confirm_modal` polls `select` at `0.25 s` (4 Hz) when `expected` is non-empty solely to flush lone `Esc`; `_luna_menu_loop` and `_prompt_line` are properly `timeout=None` (0 Hz) on foreground controlling PTYs.
3. **Sixel image dimension cap (`installer_tui_luna.py:442`):** `encode_sixel_image` has clean framing and printable payload, but no internal upper dimension cap if ever fed untrusted `w_px`/`h_px`.
