# LunaTUI v1 — Independent Red-Team Security Audit Report (Round 2 — Law 5)

- **Branch:** `research/lt1/redteam-r2` (branched from post-Blue-Team commit `cb372ed`)
- **Authority:** Strict read-only against `HearthAV/`, `install-hearthav.sh`, and `research/luna_tui_installer_v1/redteam/run_redteam_r1.py` (zero production or R1 files modified)
- **Artifacts:**
  - Harness: `research/luna_tui_installer_v1/redteam/run_redteam_r2.py`
  - Raw results: `research/luna_tui_installer_v1/redteam/rt2_local.json`
  - Corpus checked: `research/luna_tui_installer_v1/corpus/luna_tui_corpus.json` (89 items, `sha256=534afc44fd5aae5aff3e0b58303249f3a8525a5e755b56cbbc033904593421a5`)
  - R1 results checked: `research/luna_tui_installer_v1/redteam/rt1_local.json` (48 probes)
- **Disjointness Proof:** `probes=24`, `unique_probe_shas=24`, **`corpus_overlap=(0, 0, 0)`**, **`r1_overlap=(0, 0, 0)`** (`sha256`, `payload_sha256`, and `id` overlap all strictly `0`)
- **Execution Summary:** **`18 PASS` / `6 FAIL`** across 24 unseen Law 5 generalization probes
- **Explicit Verdict:** **`REVISE`**

---

## Verdict Rationale (`REVISE`)

All **12 Round 1 remediations (`RC-01` – `RC-12`)** held up under their primary unseen generalization attacks:
- `RC-01`: Concurrent 6-client burst, immediate zero-byte EOF, `SHUT_WR` partial JSON, and 64,900 B near-`MAX_SESSION_MSG` slow drip all completed cleanly (`drip_elapsed=2.00 s` returning `{"ok":false,"error":"request timeout"}`, server stayed alive).
- `RC-02` (primary): `percent=true`, `step=false`, `step=10**9`, 64-deep nested `callout_json`, `finish.receipt=[123]`, and `finish.receipt="str"` were all rejected cleanly; `percent=-5`/`999` clamped to `0`/`100`.
- `RC-03`: 8-bit C1 DCS (`\x90...\x9c` and `\x90...\x1b\\`), APC, PM, SOS, CAN/SUB mid-string aborts, triple-ESC (`\x1b\x1b\x1b[A` → `[Esc, Esc, Up]`), nested-ESC DCS, and byte-by-byte split delivery all decoded cleanly with zero keystroke leaks.
- `RC-04`: `TERM=xterm-kitty` with cached `in_tmux=True` forced `can_resize_window=False`; poisoned `emulator="kitty\x1b[2J"` was rejected; `CSI 19;0;0 t` clamped `(5000, 5000)` to `(240, 80)`; `OuterWindowSizer` rejected `ptyxis`, `tilix`, `xfce4-terminal`, and `gnome-terminal`.
- `RC-05`: `screen 4.09.01 (WezTerm)`, `tmux next-3.7 (ghostty)`, `Tmux 3.6`, and `TMUX 3.5` all classified correctly with `can_resize_window=False` and `osc94_progress=False` (and `sync_output=True` on `tmux 3.7`).
- `RC-06` (DA1): Spoofed DA1 inside OSC, APC, C1 OSC, and nested-ESC DCS all kept `sixel_graphics=False` and did **not** early-terminate streaming `probe_terminal_caps()`.
- `RC-07` (active text): Exhaustive rendered-cell WCAG sweep across `menu`, `progress`, and `modal_danger` (`T3`, `focused=True/False`, `on_ac=True/False`) found **0 active text failures** — lowest active menu/progress cell is **`5.13:1`** (`#ffffff` on `#2368dd`, title text `'H'`) and lowest modal interior cell is **`7.21:1`**.
- `RC-08`: `installer_tui_session.py` wraps `srv.bind(str(sock_path))` in `os.umask(0o177)` (restored in `finally`), and `_validate_session_sock_path` rejected `0o770`, `0o777`, and `0o755` parent directories.
- `RC-09`: `tui_sock_call()` accepted chunked/spaced `{"ok": true, "result": {}}` (`rc=0`), rejected spoofed `{"ok": false, "raw": "\"ok\":true"}` (`rc=1`), and rejected oversized `> 64 KiB` replies (`rc=1`).
- `RC-10`: `_load_caps_cache()` rejected `0o775` and `0o777` parent dirs, rejected hardlink `st_nlink=2`, and refused a named FIFO in **`0.17 ms`** without blocking.
- `RC-11`: Modal scrim blocked clicks on `btn_install`, `btn_uninstall`, `btn_purge`, `option`, and `resize_grip`; `20x6` modal kept both `modal_ok` (`5..8,4`) and `modal_cancel` (`11..14,4`) non-overlapping and clickable.
- `RC-12` (partial): `Cx=0`, `Cy=0`, `Cx=-1`, `Cy=-1` rejected; `encode_sixel_image(2048, 2048)` cleanly raised `ValueError`; `_luna_confirm_modal` passed `wait_timeout=None` (true `0 Hz` idle) on a foreground controlling PTY even with `expected="PURGE Z9Q4"`.

However, **Law 5 generalization** uncovered **2 `MEDIUM` defects** and **4 `LOW` defects** that require remediation before `UNCONDITIONAL ACCEPT`:

---

## Round 2 Findings (`RC2-01` – `RC2-06`)

### `RC2-01` — `MEDIUM` — `parse_probe_response` matches `_KITTY_OK_RE` & `_XTVERSION_RE` on unstripped buffer
- **Location:** `HearthAV/src/desktop_ui/installer_tui_term.py:419-429`
- **Probe:** `rt2_rc06_nested_kitty_and_xtversion_spoof`
- **Evidence:** While DA1 scanning was moved to `csi_text = _strip_non_csi_strings(text)`, `_XTVERSION_RE.search(text)` (line 419) and `_KITTY_OK_RE.search(text)` (line 427) still run on raw **unstripped** `text`. All 4 nested spoof vectors succeeded:
  - `\x1b]0;\x1b_Gi=31;OK\x1b\\\x07\x1b[?62;22c` → `kitty_graphics=True`, **`render_tier=T4`**
  - `\x1bP>|foo\x1b_Gi=31;OK\x1b\\\x1b\\\x1b[?62;22c` → `kitty_graphics=True`, **`render_tier=T4`**
  - `\x1b]0;\x1bP>|kitty 0.40\x1b\\\x07\x1b[?62;22c` → `emulator='kitty'`, `emulator_version='0.40'`, `can_resize_window=True`, `osc94_progress=True`
  - `\x1b_G\x1bP>|wezterm 2024\x1b\\\x1b\\\x1b[?62;22c` → `emulator='wezterm'`, `emulator_version='2024'`, `can_resize_window=True`, `osc94_progress=True`
- **Root-Cause Fix:** Extract top-level DCS `P>|` (`XTVERSION`) and top-level APC `_Gi=<n>;OK` directly inside the linear ECMA-48 framing state machine (ignoring any nested `\x1bP` or `\x1b_G` inside an already-open OSC/DCS/APC/PM/SOS string), rather than running regexes across raw unstripped `text`.

### `RC2-02` — `MEDIUM` — Non-RFC-8259 JSON float constants (`NaN`, `Infinity`, `-Infinity`) accepted & persisted
- **Location:** `HearthAV/src/desktop_ui/installer_tui_session.py:114`, `:166`, `:318`
- **Probe:** `rt2_rc02_nan_infinity_constants`
- **Evidence:** Python's `json.loads()` accepts `NaN`, `Infinity`, and `-Infinity` by default. Six of seven vectors returned `{"ok": true}` on a live `cmd_session` socket:
  - Top-level: `{"cmd":"update","extra":NaN}`, `Infinity`, `-Infinity` → `ok=True`
  - Inside `callout_json`: `{"x":NaN}`, `{"x":Infinity}`, `{"x":-Infinity}` → `ok=True` (persisted verbatim into `tui-state.json`, breaking strict RFC 8259 JSON consumers such as `jq` or Rust `serde_json`).
  - Only `{"cmd":"update","percent":NaN}` was rejected (by `_is_strict_int`).
- **Root-Cause Fix:** Pass `parse_constant=_reject_json_const` (raising `ValueError`) to both `json.loads()` calls (`:114`, `:318`), and pass `allow_nan=False` to `_send_json`'s `json.dumps()` (`:166`).

### `RC2-03` — `LOW` — `InputDecoder._decode_csi` accepts out-of-spec SGR `1006` button codes (`Cb=999`, `Cb=996`)
- **Location:** `HearthAV/src/desktop_ui/installer_tui_wm.py:340-348`
- **Probe:** `rt2_rc12_sgr_zero_neg_cb_bounds`
- **Evidence:** `b"\x1b[<999;5;5M"` produced `InputEvent(kind='mouse', button=999, x=4, y=4, pressed=True, motion=True)` and `b"\x1b[<996;5;5M"` produced `button=996` (note `996 & 3 == 0`). `Cx=0`, `Cy=0`, `Cx=-1`, and `Cy=-1` were all properly rejected.
- **Root-Cause Fix:** Bound `cb` in `_decode_csi` to valid SGR `1006` button/modifier bitmasks (e.g., reject `cb > 191` or unknown high bits outside buttons `0..3`, modifiers `4|8|16`, motion `32`, wheel `64`, extra buttons `128`).

### `RC2-04` — `LOW` — `encode_sixel_image(rgb, 0, 0)` silently clamps `0x0` to `1x1`
- **Location:** `HearthAV/src/desktop_ui/installer_tui_luna.py:458-461`
- **Probe:** `rt2_rc12_sixel_dimension_validation`
- **Evidence:** `2048x2048` and `-5x10` raised `ValueError`, but `encode_sixel_image(b"\x00" * 3, 0, 0)` silently clamped `w=0, h=0` to `1x1` and succeeded.
- **Root-Cause Fix:** Validate `if raw_w < 1 or raw_h < 1 or raw_w > _MAX_SIXEL_DIM or raw_h > _MAX_SIXEL_DIM: raise ValueError(...)`.

### `RC2-05` — `LOW` — Accessibility: ASCII-mode scrollbar thumb (`#`) and focus chevron (`>`) fall below `5.05:1`
- **Location:** `HearthAV/src/desktop_ui/installer_tui_compositor.py:328-329`, `:349`
- **Probe:** `rt2_rc07_ascii_scrollbar_and_focus_glyph`
- **Evidence:** All active alphanumeric text cells pass `>= 5.05:1` (`menu`/`progress` min `5.13:1`, `modal_danger` interior min `7.21:1`). However, on `T3` with `unicode_ok=False` (ASCII fallback), 24 visible non-block cells fell below `5.05:1`:
  - Scrollbar thumb `#`: `console_muted` (`#a8c7ff`) on `edge` (`#59749f`) = **`2.78:1`**
  - Focused button chevron `>` (and Unicode `›`): `hover_gold` (`#ffb33f`) on `paper` (`#ece9d8`) = **`1.46:1`** (and `hover_gold` on `hover_gold_hi` = **`1.37:1`**)
  - (Informational: under an open modal, dimmed *inactive* background cells behind the `0.35` scrim drop to **`3.35:1`** at `'⠋'` / `280` cells `< 5.05:1`, which is expected visual scrim dimming rather than active foreground contrast failure.)
- **Root-Cause Fix:** Use `console_bg` (or `footer_bot`) for the scrollbar thumb background (or `#eef4ff` on `#0a2661`), and use `focus` (`#0a389d`) or `caution_fg` (`#783b05`) for focus chevrons rendered against `paper`/`hover_gold_hi`.

### `RC2-06` — `LOW` — `suspend_tty` skips `banner` type validation when `lifecycle` is `None`
- **Location:** `HearthAV/src/desktop_ui/installer_tui_session.py:204-211`
- **Probe:** `rt2_gen_session_update_activity_status_types`
- **Evidence:** Sending `{"cmd":"suspend_tty","banner":42}` returned `{"ok": true, "result": {"suspended": true}}` because the `isinstance(banner, str)` check sits inside `if lc is not None and not ctx["suspended"]:`.
- **Root-Cause Fix:** Validate `banner` before checking `lc is not None` so malformed requests are rejected identically in headless and TTY modes.

---

## Verification of Round 1's 3 Harness Mismatches

Running `run_redteam_r1.py` read-only against post-Blue-Team commit `cb372ed` produced `45 PASS / 3 FAIL`. All 3 failures are **confirmed non-defects** (R1 harness mismatches):

1. **`rt1_s4_socket_mode_0600_and_bind_race`:** R1 ran `src.find('srv.bind(str(sock_path))')` against `installer_tui.py`. After Blue Team extracted session code into `installer_tui_session.py`, `find()` returned `-1`. Live inspection confirms `installer_tui_session.py:283-287` properly wraps `srv.bind(str(sock_path))` in `old_umask = os.umask(0o177)` / `finally: os.umask(old_umask)`.
2. **`rt1_s2_double_esc_and_dcs_key_leak`:** R1 filtered `e.value != "Esc"` and treated `'Up'` from `\x1b\x1b[A` as a leak. Per ECMA-48 (and R1's own recommended fix), `\x1b\x1b[A` legitimately decodes to `[Esc, Up]` with zero literal `'['` or `'A'` keystrokes leaked.
3. **`rt1_s2_malformed_csi_tails`:** In `\x1b[<abc`, byte `'a'` (`0x61`, inside `0x40..0x7E`) is a valid ECMA-48 CSI final byte terminating `\x1b[<a` (decoded to `None` / ignored), leaving `'b'` and `'c'` as normal ground-state characters.

---

## Surface Matrix (Round 2 — 24 Probes)

| Surface / Root Cause | Probes | Pass | Fail | Key Result |
|---|---:|---:|---:|---|
| `RC-01` session DoS | 1 | 1 | 0 | Burst, EOF, `SHUT_WR`, 64.9 KiB drip timeout (`2.00 s`) all pass |
| `RC-02` session JSON | 2 | 1 | 1 | bool/bounds/depth/receipt pass; **`RC2-02` (`NaN`/`Infinity`)** |
| `RC-03` InputDecoder | 2 | 2 | 0 | C1 DCS, APC, PM, SOS, CAN/SUB, byte-split, triple-ESC all pass |
| `RC-04` resize allowlist | 1 | 1 | 0 | cached `in_tmux`, poisoned emu, `CSI 19;0;0 t`, 4 rejected emus pass |
| `RC-05` mux spoof | 1 | 1 | 0 | `screen`/`tmux` case & parenthesized outer terminals all pass |
| `RC-06` probe framing | 2 | 1 | 1 | DA1 spoofs blocked; **`RC2-01` (nested Kitty OK & `XTVERSION`)** |
| `RC-07` WCAG sweep | 2 | 1 | 1 | Active text `>= 5.13:1` (0 fails); **`RC2-05` (ASCII `#` & `>`)** |
| `RC-08` sock umask | 1 | 1 | 0 | `umask(0o177)` + `0o770`/`0o777`/`0o755` rejected |
| `RC-09` shell JSON | 1 | 1 | 0 | Chunked/spaced OK, spoofed raw & `> 64 KiB` rejected |
| `RC-10` caps cache | 1 | 1 | 0 | `0o775`/`0o777`, hardlink, and named FIFO (`0.17 ms`) rejected |
| `RC-11` modal layout | 1 | 1 | 0 | Scrim blocks all 5 controls; `20x6` OK/Cancel non-overlapping |
| `RC-12` SGR/Sixel/idle | 3 | 1 | 2 | `Cx=0`/`-1` & 0 Hz idle pass; **`RC2-03` (`Cb=999/996`)**, **`RC2-04` (`0x0`)** |
| Additional generalization | 6 | 5 | 1 | Bidi/TMUX env/C1 null/sizer drift/P1+ pass; **`RC2-06` (`banner:42`)** |

## Non-Blocking Observation
- `_load_caps_cache` (`installer_tui_term.py:497`) rejects group/world-writable dirs via `(st_dir.st_mode & 0o022) != 0`, which still allows `0o750` (group-readable, non-writable). Tightening to `0o077` would match `_validate_session_sock_path`.
