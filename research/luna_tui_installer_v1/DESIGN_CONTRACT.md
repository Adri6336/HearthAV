# LunaTUI v1 (Session 15) — Module DAG, API & Wire Design Contract

## 1. Flat Runtime Module Layout (`HearthAV/src/desktop_ui/`)

All modules stay strictly flat (no subpackages), `<= 2,000` LOC per file (`< 300` LOC per function), `100%` top-level docstrings, zero GTK/GI imports, and strict downward-only DAG (`0` import cycles):

```text
installer_tui.py  (Coordinator, <= 1,700 LOC)
  ├── installer_tui_wm.py         (Layer 2 Engine, <= 650 LOC) ──> installer_tui_term.py
  ├── installer_tui_compositor.py (Layer 2 Engine, <= 750 LOC) ──> installer_tui_luna.py, installer_tui_term.py
  ├── installer_tui_luna.py       (Layer 1 Leaf,   <= 650 LOC) ──> installer_tui_term.py (optional, stdlib math)
  └── installer_tui_term.py       (Layer 1 Leaf,   <= 750 LOC) ──> stdlib ONLY (bundled in HearthAV-Setup.run)
```

> **Shipping Isolation:** `installer_tui_term.py` is bundled in `build-setup.py` because `setup_plan.py`/`setup_ui.py` import it. It MUST NOT import `installer_tui_luna`, `installer_tui_compositor`, or `installer_tui_wm`.

## 2. Backwards Compatibility Rules

1. Existing functions in `installer_tui.py` (`render_menu`, `render_dashboard`, `render_banner_lines`, `_progress_bar`, `build_emblem`, `_Window`, `_clean`, `_truncate`, `_cells`, `_Viewport`) keep 100% unchanged defaults when invoked directly by legacy tests (`test_installer_tui.py`, `test_popos_ux_fixes.py`, `test_hearthsetup_v1.py`).
2. CLI subcommands (`menu`, `run`, `update`, `confirm`, `render`, `banner`, `session`) default to `--theme xp` when interactive color is enabled (`caps.color_tier != "none"`), degrading seamlessly to `T0` plain/classic under `NO_COLOR=1`, `--ascii`, `--theme classic`, `TERM=dumb`, or non-TTY.
3. All new fields on `TerminalCaps` have safe default values so existing callers constructing `TerminalCaps(color_tier, unicode_ok, interactive, term, colorterm)` remain 100% compatible.

## 3. Public Module Contracts

### `installer_tui_term.py` (Layer 1 Leaf — extended)
- `TerminalCaps`: existing 5 fields plus defaulted:
  - `sync_output: bool = False`, `emulator: str = ""`, `emulator_version: str = ""`, `in_tmux: bool = False`, `in_screen: bool = False`, `sgr_mouse: bool = False`, `focus_events: bool = False`, `osc94_progress: bool = False`, `sextants_ok: bool = False`, `kitty_graphics: bool = False`, `sixel_graphics: bool = False`, `cell_w_px: int = 8`, `cell_h_px: int = 16`, `max_rows: int = 0`, `max_cols: int = 0`, `can_resize_window: bool = False`, `render_tier: str = ""`
- `resolve_render_tier(caps: TerminalCaps) -> str` — returns `"T4" | "T3" | "T2" | "T1" | "T0"`.
- `build_probe_sequence(*, include_kitty: bool = True) -> bytes` — pipelined `DECRQM ?2026$p`, `XTVERSION`, `CSI 16/18/19 t`, `CSI ? 1006 $ p`, `CSI ? 1004 $ p`, optional Kitty 1x1 APC query, `DA1 CSI c`.
- `parse_probe_response(raw: bytes, base: TerminalCaps) -> TerminalCaps` — pure bounded parser (`<= 4,096 B`), strict `XTVERSION` allowlist/regex, `tmux` version gating (`sync_output` for `>= 3.7`), procedural sextant allowlist (`ghostty`, `kitty`, `wezterm`, `foot`, `alacritty`), `OSC 9;4` allowlist (`ghostty >= 1.2`, `kitty >= 0.39`, `wezterm`, `konsole`, `vte >= 7900`), `can_resize_window` strictly `False` on `tmux`/`screen`/`linux`/`vte`/SSH.
- `probe_terminal_caps(base: TerminalCaps, *, fd_in: int | None = None, fd_out: int | None = None, cache_path: str | Path | None = None, timeout_ms: int = 40, allow_kitty: bool = True) -> TerminalCaps` — skips probes on non-TTY, `NO_COLOR`, `dumb`/`linux`/`unknown`/legacy VTs; raw `termios` inside `try/finally`; `select()` loop bounded by `4,096 B` and `timeout_ms`; `0600` `O_NOFOLLOW` atomic cache.
- `osc_title_seq(title: str) -> str` — sanitized `OSC 2`.
- `osc_progress_seq(state: int, pct: int = 0) -> str` — `OSC 9;4;st;pr` (`st in 0..4`, `pr in 0..100`).
- `read_cell_pixels(fd: int) -> tuple[int, int, int, int]` — `(cols, rows, w_px, h_px)` from `TIOCGWINSZ`.

### `installer_tui_luna.py` (Layer 1 Leaf — new)
- `LUNA_TOKENS: MappingProxyType` — verbatim hex tokens from `desktop_themes.py` (`LUNA` + `_luna()`).
- `hex_to_rgb(hex_str: str) -> int`, `rgb_tuple(rgb: int) -> tuple[int, int, int]`, `pack_rgb(r, g, b) -> int`.
- `wcag_contrast_ratio(rgb_a: int, rgb_b: int) -> float`.
- `verify_luna_contrast(min_ratio: float = 5.05) -> list[tuple[str, float, bool]]`.
- `button_palette(role: str) -> dict[str, int]` — roles: `"primary_cta"` (Luna green), `"secondary"`, `"warning_recovery"` (Luna blue `#064cca`), `"uninstall"` / `"purge"` / `"danger"` (Danger crimson `#992b20`).
- `blend_src_over(fg_rgb: int, bg_rgb: int, alpha: float) -> int`.
- `bayer4_dither_rgb(rgb: int, x: int, y: int, spread: int = 18) -> int`.
- `render_bliss_canvas(cols: int, rows: int, *, seed: int = 40217, dither_256: bool = False) -> list[tuple[int, int]]` — flat row-major `(top_rgb, bot_rgb)` list of length `rows * cols`, cached strictly by `(cols, rows, seed, dither_256)` (`<= 1.2 ms` median at `120×36`).
- `clear_bliss_cache() -> None`.
- `render_shield_medallion(w_cols: int, h_rows: int, bg_rgb: int, tier: str = "truecolor") -> list[list[tuple[str, int, int]]]`.
- `encode_kitty_image(rgb_bytes: bytes, w_px: int, h_px: int, *, image_id: int = 31, z_index: int = -1) -> bytes`.
- `encode_sixel_image(rgb_bytes: bytes, w_px: int, h_px: int, *, max_colors: int = 16) -> bytes`.

### `installer_tui_compositor.py` (Layer 2 Engine — new)
- Cell attribute bitmask: `ATTR_BOLD = 1`, `ATTR_DIM = 2`, `ATTR_ITALIC = 4`, `ATTR_UNDERLINE = 8`, `ATTR_REVERSE = 16`, `ATTR_WIDE_TRAIL = 32`.
- `CellGrid(cols: int, rows: int)` — flat `list[tuple[str, int, int, int]]` (`glyph, fg, bg, attrs`; `-1` = default terminal color), with `put_text(x, y, text, fg, bg, attrs=0, max_w=None, unicode_ok=True)`, `fill_rect(...)`, `blend_bg_rect(...)`, `set_cell(...)` enforcing wide-char (`W`/`F`) trailing spacer integrity, `clear()`, `copy_from(other)`.
- `paint_luna_frame(grid: CellGrid, view: dict, *, caps, focused: bool = True, on_ac: bool = True, spin_idx: int = 0, rect: tuple[int, int, int, int] | None = None, modal: dict | None = None, hit_regions: list | None = None, sheen_pos: float | None = None) -> list`.
  - Paints Layers 0–5 (Bliss meadow / T1 royal blue / T0 plain, `SrcOver` shadow, rounded cobalt frame + glossy active/dim titlebar + `[_][□][×]`, XP blue left task pane + medallion + step rail, ivory paper + focus halo + chunked green bar + navy `#0a2661` log console + scrollbar + `◢` grip, optional modal with `α=0.35` scrim, Luna taskbar + active pill + hotkey hints + power/clock tray).
- `diff_frames(front: CellGrid | None, back: CellGrid, *, tier: str = "truecolor", sync_output: bool = False) -> bytes` — minimal run-length SGR differential byte sequence with optional `DEC ?2026h..l` framing.
- `write_frame(fd: int, payload: bytes) -> int` — single atomic `os.write()` (chunking cleanly on partial writes or `EAGAIN`/`EINTR`), returning syscall write count.
- `TerminalLifecycle` — LIFO `ExitStack` + signal trampoline (`SIGTERM`, `SIGHUP`, `SIGINT`) + `atexit` backup for `?1049h/l`, `?25l/h`, `?1006h/l`, `?1002h/l` (default on battery/normal) or optional AC `?1003h/l`, `?1004h/l`, `OSC 2`, `OSC 9;4;0` reset, raw `termios` restore, optional `OuterWindowSizer` restore, and clean primary-screen exit receipt.

### `installer_tui_wm.py` (Layer 2 Engine — new)
- `DialogRect(x: int, y: int, w: int, h: int)`.
- `HitRegion(x0: int, y0: int, x1: int, y1: int, kind: str, target: str = "")`.
- `classify_breakpoint(cols: int, rows: int) -> str` — `"xl_desktop" | "standard_floating" | "compact_edge" | "minimal_narrow" | "micro_plain"`.
- `fit_page(page_kind: str, term_cols: int, term_rows: int, cell_aspect: float = 2.0, *, user_rect: DialogRect | None = None, maximized: bool = False) -> tuple[DialogRect, str]`.
- `WindowManager` — manages `user_rect`, `maximized`, `restore_rect`, active drag state (`"move" | "resize" | None`), `scroll_offset`, `focused` window state, `hit_regions`, `resolve_rect(page_kind, cols, rows, cell_aspect)`, `handle_mouse(ev)` returning structured UI actions (`toggle`, `move`, `resize`, `maximize`, `close`, `install`, `max_all`, `uninstall`, `purge`, `scroll`, `modal_ok`, `modal_cancel`).
- `FocusRing(items: Sequence[str])` — `Tab`/`Shift+Tab`/`Up`/`Down`/`Home`/`End` navigation.
- `InputEvent(kind: str, value: str = "", button: int = 0, x: int = 0, y: int = 0, pressed: bool = False, motion: bool = False)`.
- `InputDecoder` — streaming state machine handling UTF-8 chars, SGR `1006` mouse (`\x1b[<Cb;Cx;CyM/m`), focus `CSI I`/`CSI O`, arrow/PgUp/PgDn/Home/End/Tab/BackTab/F10/Esc/Enter/Backspace/Ctrl+C/Ctrl+D/Ctrl+U, bounded partial escape buffer with safe timeout flush.
- `OuterWindowSizer` — strictly opt-in (`enabled=False` default), skips `tmux`/`screen`/SSH/`TERM=linux`/VTE/Wayland, clamps `<= 85%` of `CSI 19 t`, verifies `SIGWINCH`/`TIOCGWINSZ` within `50 ms`, restores only if current dimensions still equal installer's requested dimensions.

## 4. Persistent Session Wire Protocol (`installer_tui.py session`)

- Unix domain `SOCK_STREAM` at `--sock "$WORK_DIR/tui.sock"` (`0600` file inside `0700` `$WORK_DIR`).
- Reject symlink socket path, verify `SO_PEERCRED` (`peer_uid == os.getuid()` and `peer_uid != 0`) BEFORE parsing payload.
- Newline-delimited JSON, bounded `<= 65,536` bytes per message.
- Commands: `caps`, `menu`, `update`, `run_step`, `confirm`, `suspend_tty`, `resume_tty`, `finish`, `shutdown`.
- Replies: `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`.
- `suspend_tty`: exits alt-screen, disables mouse/focus, restores canonical `termios`, shows cursor, prints concise password prompt banner line, replies `ok`.
- `resume_tty`: re-enters alt-screen, re-enables mouse/focus, hides cursor, invalidates front buffer, repaints full retained Luna XP frame, replies `ok`.
