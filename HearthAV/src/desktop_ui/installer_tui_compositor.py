# SPDX-License-Identifier: GPL-2.0-only
"""Layer-2 CellGrid compositor, 6-layer Luna XP painter, RLE diff renderer & LIFO TTY lifecycle."""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import atexit, errno, os, select, signal, sys, termios, unicodedata
from typing import Any, Callable, Sequence

from installer_tui_luna import (
    LUNA_TOKENS, bayer4_dither_rgb, blend_src_over, button_palette,
    hex_to_rgb, render_bliss_canvas, render_shield_medallion,
)
from installer_tui_term import (
    osc_title_seq, resolve_render_tier, rgb_to_ansi16, rgb_to_xterm256, sanitize_terminal_text,
)

# Cell attribute bitmask
ATTR_BOLD, ATTR_DIM, ATTR_ITALIC, ATTR_UNDERLINE, ATTR_REVERSE, ATTR_WIDE_TRAIL = 1, 2, 4, 8, 16, 32

_DEFAULT_COLOR, _EMPTY_CELL = -1, (" ", -1, -1, 0)
_RGB: dict[str, int] = {k: hex_to_rgb(v) for k, v in LUNA_TOKENS.items()}
_SHADOW_RGB, _SCRIM_RGB, _LOG_FG_RGB, _SHEEN_RGB = _RGB["shadow"], _RGB["scrim"], 0xF6FCFF, 0xD8FFAE
_SPINNER_UNICODE, _SPINNER_ASCII = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"), ("|", "/", "-", "\\")
_TIER_TO_COLOR = {"T4": "truecolor", "T3": "truecolor", "T2": "256color", "T1": "16color", "T0": "none"}


@dataclass(frozen=True)
class HitRegion:
    """Clickable viewport rectangle produced by the compositor (0-indexed inclusive bounds)."""
    x0: int; y0: int; x1: int; y1: int; kind: str; target: str = ""


def _char_width(ch: str) -> int:
    if not ch:
        return 0
    if ord(ch) < 0x7F:
        return 1
    if unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _resolve_tier_safe(caps: Any) -> str:
    explicit = getattr(caps, "render_tier", "")
    return explicit if explicit in _TIER_TO_COLOR else resolve_render_tier(caps)


def _normalize_color_tier(tier: str) -> str:
    if tier in _TIER_TO_COLOR:
        return _TIER_TO_COLOR[tier]
    return tier if tier in ("truecolor", "256color", "16color", "none") else ("none" if tier == "mono" else "truecolor")


def _dither(rgb: int, x: int, y: int, tier: str) -> int:
    return bayer4_dither_rgb(rgb, x, y, spread=18) if tier == "T2" else rgb


def _lerp_rgb(rgb_a: int, rgb_b: int, t: float) -> int:
    return blend_src_over(rgb_b, rgb_a, 0.0 if t <= 0.0 else (1.0 if t >= 1.0 else t))


def _format_elapsed(started_at: float | None, now: float | None = None) -> str:
    if not isinstance(started_at, (int, float)) or started_at <= 0:
        return "00:00"
    secs = max(0, int((started_at if now is None else now) - started_at))
    return f"{secs // 60:02d}:{secs % 60:02d}"


MAX_GRID_COLS = 512
MAX_GRID_ROWS = 256


class CellGrid:
    """Retained flat cell buffer preserving wide-char (CJK/fullwidth) trailing spacer integrity."""
    __slots__ = ("cols", "rows", "cells")

    def __init__(self, cols: int, rows: int) -> None:
        self.cols = max(0, min(MAX_GRID_COLS, int(cols)))
        self.rows = max(0, min(MAX_GRID_ROWS, int(rows)))
        self.cells: list[tuple[str, int, int, int]] = [_EMPTY_CELL] * (self.cols * self.rows)

    def clear(self, glyph: str = " ", fg: int = _DEFAULT_COLOR, bg: int = _DEFAULT_COLOR, attrs: int = 0) -> None:
        self.cells = [(glyph or " ", int(fg), int(bg), int(attrs) & ~ATTR_WIDE_TRAIL)] * (self.cols * self.rows)

    def resize(self, cols: int, rows: int) -> None:
        self.cols = max(0, min(MAX_GRID_COLS, int(cols)))
        self.rows = max(0, min(MAX_GRID_ROWS, int(rows)))
        self.cells = [_EMPTY_CELL] * (self.cols * self.rows)

    def copy_from(self, other: "CellGrid") -> None:
        self.cols, self.rows, self.cells = other.cols, other.rows, list(other.cells)

    def get_cell(self, x: int, y: int) -> tuple[str, int, int, int]:
        return self.cells[y * self.cols + x] if (0 <= x < self.cols and 0 <= y < self.rows) else _EMPTY_CELL

    def _clear_wide_partner(self, x: int, y: int) -> None:
        idx = y * self.cols + x
        cur_g, cur_fg, cur_bg, cur_a = self.cells[idx]
        if (cur_a & ATTR_WIDE_TRAIL) and x > 0:
            self.cells[idx - 1] = (" ", cur_fg, cur_bg, 0)
        elif x + 1 < self.cols and ((self.cells[idx + 1][3] & ATTR_WIDE_TRAIL) or _char_width(cur_g[:1]) == 2):
            self.cells[idx + 1] = (" ", cur_fg, cur_bg, 0)

    def set_cell(self, x: int, y: int, glyph: str, fg: int, bg: int, attrs: int = 0) -> None:
        if not (0 <= x < self.cols and 0 <= y < self.rows):
            return
        clean_attrs, ch = int(attrs) & ~ATTR_WIDE_TRAIL, (glyph or " ")
        self._clear_wide_partner(x, y)
        idx = y * self.cols + x
        if _char_width(ch[:1]) == 2:
            if x >= self.cols - 1:
                self.cells[idx] = (" ", fg, bg, clean_attrs)
                return
            self._clear_wide_partner(x + 1, y)
            self.cells[idx], self.cells[idx + 1] = (ch, fg, bg, clean_attrs), (" ", fg, bg, clean_attrs | ATTR_WIDE_TRAIL)
        else:
            self.cells[idx] = (ch, fg, bg, clean_attrs)

    def put_text(self, x: int, y: int, text: object, fg: int, bg: int, attrs: int = 0,
                 max_w: int | None = None, unicode_ok: bool = True) -> int:
        if not (0 <= y < self.rows) or x >= self.cols:
            return 0
        limit_x = self.cols if max_w is None else min(self.cols, x + max(0, int(max_w)))
        if limit_x <= x:
            return 0
        clean = sanitize_terminal_text(text, unicode_ok=unicode_ok, max_len=max(64, (limit_x - max(0, x)) * 4))
        cx, last_x = x, -1
        for ch in clean:
            cw = _char_width(ch)
            if cw == 0:
                if 0 <= last_x < self.cols:
                    idx = y * self.cols + last_x
                    og, ofg, obg, oa = self.cells[idx]
                    if not (oa & ATTR_WIDE_TRAIL) and len(og) < 4:
                        self.cells[idx] = (og + ch, ofg, obg, oa)
                continue
            if cx + cw > limit_x:
                break
            if cx >= 0:
                self.set_cell(cx, y, ch, fg, bg, attrs)
                last_x = cx
            cx += cw
        return max(0, cx - x)

    def fill_rect(self, x: int, y: int, w: int, h: int, glyph: str, fg: int, bg: int, attrs: int = 0) -> None:
        x0, y0 = max(0, int(x)), max(0, int(y))
        x1, y1 = min(self.cols, int(x) + max(0, int(w))), min(self.rows, int(y) + max(0, int(h)))
        for ry in range(y0, y1):
            for rx in range(x0, x1):
                self.set_cell(rx, ry, glyph, fg, bg, attrs)

    def blend_bg_rect(self, x: int, y: int, w: int, h: int, overlay_rgb: int, alpha: float) -> None:
        x0, y0 = max(0, int(x)), max(0, int(y))
        x1, y1 = min(self.cols, int(x) + max(0, int(w))), min(self.rows, int(y) + max(0, int(h)))
        cells, cols = self.cells, self.cols
        for ry in range(y0, y1):
            off = ry * cols
            for rx in range(x0, x1):
                g, fg, bg, a = cells[off + rx]
                cells[off + rx] = (g, fg if fg < 0 else blend_src_over(overlay_rgb, fg, alpha * 0.55),
                                   blend_src_over(overlay_rgb, 0x000000 if bg < 0 else bg, alpha), a)


def _paint_backdrop(grid: CellGrid, tier: str, unicode_ok: bool) -> None:
    if tier == "T0":
        grid.clear(" ", _DEFAULT_COLOR, _DEFAULT_COLOR, 0)
    elif tier == "T1":
        grid.clear(" ", _RGB["title_fg"], _RGB["backdrop_t1"], 0)
    else:
        cells = grid.cells
        for idx, (top, bot) in enumerate(render_bliss_canvas(grid.cols, grid.rows, seed=40217, dither_256=(tier == "T2"))):
            cells[idx] = ("▀", top, bot, 0) if (unicode_ok and top != bot) else (" ", top, bot, 0)


def _paint_shadow(grid: CellGrid, x: int, y: int, w: int, h: int, tier: str) -> None:
    if tier in ("T2", "T3", "T4") and not (w >= grid.cols and h >= grid.rows - 1):
        grid.blend_bg_rect(x + 2, y + h, w - 1, 1, _SHADOW_RGB, 0.42)
        grid.blend_bg_rect(x + w, y + 1, 2, h, _SHADOW_RGB, 0.42)
        grid.blend_bg_rect(x + 3, y + h + 1, w, 1, _SHADOW_RGB, 0.20)
        grid.blend_bg_rect(x + w + 2, y + 2, 1, h, _SHADOW_RGB, 0.20)


def _paint_frame_and_titlebar(grid: CellGrid, x: int, y: int, w: int, h: int, view: dict[str, Any], *,
                              tier: str, unicode_ok: bool, focused: bool, hits: list[HitRegion]) -> None:
    use_box, is_t0 = (unicode_ok and tier not in ("T1", "T0")), (tier == "T0")
    tl, tr, bl, br, hz, vt = ("╭", "╮", "╰", "╯", "─", "│") if use_box else ("+", "+", "+", "+", "-", "|")
    paper_bg = _DEFAULT_COLOR if is_t0 else _RGB["paper"]
    edge_fg = _DEFAULT_COLOR if is_t0 else (_RGB["frame_border"] if focused else _RGB["inactive_title_bg"])
    frame_bg = _DEFAULT_COLOR if is_t0 else (_RGB["frame_outer"] if focused else _RGB["inactive_title_bg"])
    t_l = _RGB["title_top"] if focused else _RGB["inactive_title_bg"]
    t_m = _RGB["title_mid"] if focused else _RGB["inactive_title_bg"]
    t_r = _RGB["title_bot"] if focused else _RGB["inactive_title_bg"]
    t_fg = _RGB["title_fg"] if focused else _RGB["inactive_title_fg"]
    for rx in range(x, x + w):
        f = (rx - x) / max(1, w - 1)
        cbg = _lerp_rgb(t_l, t_m, f * 2.0) if f < 0.5 else _lerp_rgb(t_m, t_r, (f - 0.5) * 2.0)
        grid.set_cell(rx, y, " ", t_fg, _DEFAULT_COLOR if is_t0 else _dither(cbg, rx, y, tier), ATTR_BOLD)
    if w >= 2:
        cfg = _RGB["title_spec"] if tier not in ("T0", "T1") else t_fg
        grid.set_cell(x, y, tl, cfg, _DEFAULT_COLOR if is_t0 else t_l, 0)
        grid.set_cell(x + w - 1, y, tr, cfg, _DEFAULT_COLOR if is_t0 else t_r, 0)
    title_max = max(0, w - 4)
    if w >= 24:
        cpal, cx = button_palette("danger"), x + w - 2
        for lbl, bbg, bfg, kind in (
            ("[×]" if use_box else "[X]", cpal["bg"], cpal["fg"], "btn_close"),
            ("[□]" if use_box else "[+]", _RGB["caption_max_bg"], _RGB["caption_fg"], "btn_max"),
            ("[_]", _RGB["caption_min_bg"], _RGB["caption_fg"], "btn_min"),
        ):
            bx0 = cx - len(lbl) + 1
            if bx0 <= x + 2:
                break
            grid.put_text(bx0, y, lbl, _DEFAULT_COLOR if is_t0 else bfg, _DEFAULT_COLOR if is_t0 else bbg, ATTR_BOLD, unicode_ok=use_box)
            hits.append(HitRegion(bx0, y, cx, y, kind, kind))
            cx = bx0 - 2
        title_max = max(0, cx - (x + 2))
        if cx >= x + 2:
            hits.append(HitRegion(x, y, cx, y, "titlebar", "titlebar"))
    else:
        hits.append(HitRegion(x, y, x + w - 1, y, "titlebar", "titlebar"))
    ver = str(view.get("version") or "").strip()
    if title_max > 0:
        grid.put_text(x + 2, y, f" HearthAV Setup {ver}".rstrip(), _DEFAULT_COLOR if is_t0 else t_fg,
                      _DEFAULT_COLOR if is_t0 else t_l, ATTR_BOLD | ATTR_ITALIC, max_w=title_max, unicode_ok=unicode_ok)
    if h > 2 and w > 2:
        grid.fill_rect(x + 1, y + 1, w - 2, h - 2, " ", _DEFAULT_COLOR if is_t0 else _RGB["ink"], paper_bg, 0)
    for ry in range(y + 1, y + h - 1):
        grid.set_cell(x, ry, vt, edge_fg, frame_bg, 0)
        if w > 1:
            grid.set_cell(x + w - 1, ry, vt, edge_fg, frame_bg, 0)
    if h > 1:
        for rx in range(x + 1, x + w - 1):
            grid.set_cell(rx, y + h - 1, hz, edge_fg, frame_bg, 0)
        grid.set_cell(x, y + h - 1, bl, edge_fg, frame_bg, 0)
        if w > 1:
            grid.set_cell(x + w - 1, y + h - 1, br, edge_fg, frame_bg, 0)


def _paint_left_pane(grid: CellGrid, x: int, y: int, w: int, h: int, view: dict[str, Any], *,
                     tier: str, unicode_ok: bool, spin_idx: int) -> None:
    if w < 10 or h < 4:
        return
    is_t0, top_rgb, bot_rgb = (tier == "T0"), _RGB["side_top"], _RGB["side_bot"]
    for ry in range(y, y + h):
        rbg = _DEFAULT_COLOR if is_t0 else _lerp_rgb(top_rgb, bot_rgb, (ry - y) / max(1, h - 1))
        for rx in range(x, x + w):
            grid.set_cell(rx, ry, " ", _DEFAULT_COLOR if is_t0 else _RGB["ink"], _dither(rbg, rx, ry, tier), 0)
    cy = y
    if h >= 8:
        mw, mh = min(w - 4, 14), min(4, max(2, h // 6))
        mx = x + (w - mw) // 2
        mt = "mono" if (not unicode_ok or tier in ("T0", "T1")) else _normalize_color_tier(tier)
        for dy, row in enumerate(render_shield_medallion(mw, mh, _RGB["side_top"], mt)):
            for dx, (g, fg, bg) in enumerate(row):
                if not unicode_ok and tier in ("T2", "T3", "T4"):
                    # Keep colored ASCII-mode medallions crisp as solid pixel cells instead of low-contrast '#' text.
                    grid.set_cell(mx + dx, cy + dy, " ", _DEFAULT_COLOR, fg if g != " " else bg, 0)
                else:
                    grid.set_cell(mx + dx, cy + dy, g, _DEFAULT_COLOR if is_t0 else fg, _DEFAULT_COLOR if is_t0 else bg, 0)
        cy += mh + 1
    if cy < y + h:
        hbg, hfg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if is_t0 else (_RGB["side_cap_bot"], _RGB["side_cap_fg"])
        grid.fill_rect(x + 1, cy, max(1, w - 2), 1, " ", hfg, hbg, ATTR_BOLD)
        grid.put_text(x + 2, cy, "Install Steps", hfg, hbg, ATTR_BOLD, max_w=w - 3, unicode_ok=unicode_ok)
        cy += 1
    s_uni = unicode_ok and tier not in ("T1", "T0")
    frames = _SPINNER_UNICODE if s_uni else _SPINNER_ASCII
    for step in (view.get("steps") or []):
        if cy >= y + h - 1:
            break
        st = str(step.get("status", "pending")).lower()
        icon, ifg = (("✓" if s_uni else "+"), _RGB["safe_fg"]) if st in ("ok", "done", "complete") else (
            (frames[spin_idx % len(frames)], _RGB["primary"]) if st == "running" else (
            (("✗" if s_uni else "!"), _RGB["danger_fg"]) if st in ("fail", "failed", "error") else (
            ("○" if s_uni else "-"), _RGB["muted"])))
        rbg = _DEFAULT_COLOR if is_t0 else _lerp_rgb(top_rgb, bot_rgb, (cy - y) / max(1, h - 1))
        grid.put_text(x + 1, cy, icon, _DEFAULT_COLOR if is_t0 else ifg, rbg, ATTR_BOLD, max_w=2, unicode_ok=unicode_ok)
        tfg = _DEFAULT_COLOR if is_t0 else (_RGB["side_btn_fg"] if st == "running" else _RGB["ink"])
        grid.put_text(x + 3, cy, str(step.get("title", "")), tfg, rbg, ATTR_BOLD if st == "running" else 0, max_w=w - 4, unicode_ok=unicode_ok)
        cy += 1
    specs = view.get("specs") or []
    if specs and y + h - cy >= 2:
        sy = y + h - min(len(specs), y + h - cy) - 1
        for sp in specs[: max(0, y + h - sy)]:
            rbg = _DEFAULT_COLOR if is_t0 else _lerp_rgb(top_rgb, bot_rgb, (sy - y) / max(1, h - 1))
            grid.put_text(x + 1, sy, f"{sp.get('label', '')}: {sp.get('value', '')}",
                          _DEFAULT_COLOR if is_t0 else _RGB["muted"], rbg, 0, max_w=w - 2, unicode_ok=unicode_ok)
            sy += 1


def _paint_progress_bar(grid: CellGrid, x: int, y: int, w: int, pct: int, *,
                        tier: str, unicode_ok: bool, on_ac: bool, sheen_pos: float | None) -> None:
    if w < 6:
        return
    c, label = max(0, min(100, int(pct))), f" {max(0, min(100, int(pct))):3d}%"
    bw = max(2, w - len(label))
    if tier in ("T0", "T1") or not unicode_ok:
        inn = max(1, bw - 2)
        f = (inn * c) // 100
        grid.put_text(x, y, f"[{'#' * f}{'-' * (inn - f)}]{label}",
                      _DEFAULT_COLOR if tier == "T0" else _RGB["ink"], _DEFAULT_COLOR if tier == "T0" else _RGB["paper"], 0, max_w=w, unicode_ok=False)
        return
    tr, gap, fa, fb = _RGB["progress_trough"], _RGB["progress_gap"], _RGB["progress_fill"], _RGB["progress_fill_hi"]
    fc = (bw * c) // 100
    sc = int(sheen_pos * max(1, fc)) if (on_ac and sheen_pos is not None and fc > 0) else -1
    for i in range(bw):
        if i < fc:
            if (i % 3) == 2 and i + 1 < fc:
                grid.set_cell(x + i, y, "▏", _RGB["progress_border"], gap, 0)
            elif sc >= 0 and abs(i - sc) <= 1:
                grid.set_cell(x + i, y, "▓", _SHEEN_RGB, fb, ATTR_BOLD)
            else:
                grid.set_cell(x + i, y, "█", fa if (i % 3) == 0 else fb, tr, 0)
        else:
            grid.set_cell(x + i, y, "░", _RGB["progress_edge"], tr, 0)
    grid.put_text(x + bw, y, label, _RGB["ink"], _RGB["paper"], ATTR_BOLD, max_w=len(label), unicode_ok=True)


def _paint_log_console(grid: CellGrid, x: int, y: int, w: int, h: int, lines: Sequence[Any], *,
                       tier: str, unicode_ok: bool, scroll_offset: int, hits: list[HitRegion]) -> None:
    if w < 6 or h < 1:
        return
    bg, fg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if tier == "T0" else (_RGB["console_bg"], _LOG_FG_RGB)
    grid.fill_rect(x, y, w, h, " ", fg, bg, 0)
    tw, total = (w - 1 if (w >= 10 and h >= 2) else w), len(lines)
    max_off = max(0, total - h)
    off, pad = max(0, min(max_off, int(scroll_offset))), (1 if tw > 4 else 0)
    for idx, line in enumerate(lines[max(0, total - h - off) : total - off][:h]):
        grid.put_text(x + pad, y + idx, line, fg, bg, 0, max_w=max(1, tw - pad), unicode_ok=unicode_ok)
    hits.append(HitRegion(x, y, x + tw - 1, y + h - 1, "log_console", "log_console"))
    if tw < w:
        sx, th = x + w - 1, (max(1, (h * h) // max(1, total)) if total > h else h)
        ty = y + (0 if max_off == 0 else ((h - th) * (max_off - off)) // max_off)
        tc, hc = ("░", "█") if (unicode_ok and tier not in ("T1", "T0")) else (":", "#")
        for ry in range(y, y + h):
            hit_t = ty <= ry < ty + th
            sb_fg = _DEFAULT_COLOR if tier == "T0" else (0xFFFFFF if hit_t else _RGB["console_muted"])
            sb_bg = (_RGB["console_bg"] if tier != "T0" else _DEFAULT_COLOR) if not hit_t else (0x1E4FA3 if tier != "T0" else _DEFAULT_COLOR)
            grid.set_cell(sx, ry, hc if hit_t else tc, sb_fg, sb_bg, 0)
        hits.append(HitRegion(sx, y, sx, y + h - 1, "scrollbar", "scrollbar"))


def _paint_cta_buttons(grid: CellGrid, x: int, y: int, w: int, mode: str, *,
                       tier: str, unicode_ok: bool, focused_id: str, hits: list[HitRegion]) -> None:
    if w < 12:
        return
    specs = (
        ((" Install ", "primary_cta", "btn_install"), (" Max All ", "warning_recovery", "btn_max_all"),
         (" Uninstall ", "uninstall", "btn_uninstall"), (" Purge ", "purge", "btn_purge"))
        if mode == "menu" else ((" Hide Log ", "secondary", "btn_max_all"), (" Cancel ", "danger", "btn_uninstall"))
    )
    cx = x
    for lbl, role, kind in specs:
        if cx + len(lbl) > x + w:
            break
        pal, foc = button_palette(role), (focused_id == kind)
        fg, bg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if tier == "T0" else (pal["fg"], pal["bg"])
        if foc and tier not in ("T0", "T1"):
            grid.put_text(max(x, cx - 1), y, "›" if unicode_ok else ">", 0x7A3B00, _RGB["paper"], ATTR_BOLD, max_w=1, unicode_ok=unicode_ok)
        grid.put_text(cx, y, lbl, fg, bg, ATTR_BOLD | (ATTR_REVERSE if (foc and tier == "T0") else 0), max_w=len(lbl), unicode_ok=unicode_ok)
        hits.append(HitRegion(cx, y, cx + len(lbl) - 1, y, kind, kind))
        cx += len(lbl) + 2


def _paint_options(grid: CellGrid, x: int, y: int, w: int, max_rows: int, options: Sequence[dict[str, Any]], *,
                   tier: str, unicode_ok: bool, focused_id: str, hits: list[HitRegion]) -> int:
    if max_rows <= 0 or w < 8 or not options:
        return 0
    for idx, opt in enumerate(options[:max_rows]):
        oid, avail, en = str(opt.get("id", "")), bool(opt.get("available", True)), bool(opt.get("enabled", False))
        mark = ("[✓]" if (unicode_ok and tier != "T1") else "[x]") if en else ("[-]" if not avail else "[ ]")
        if opt.get("mandatory") and en and (tier == "T1" or not unicode_ok):
            mark = "[*]"
        foc = focused_id == oid
        if tier == "T0":
            rfg, rbg, attrs = _DEFAULT_COLOR, _DEFAULT_COLOR, (ATTR_REVERSE if foc else 0)
        elif foc:
            rfg, rbg, attrs = _RGB["ink"], _RGB["hover_gold_hi"], ATTR_BOLD
            grid.fill_rect(x, y + idx, w, 1, " ", rfg, rbg, 0)
            grid.set_cell(x, y + idx, "▍" if (unicode_ok and tier != "T1") else ">", _RGB["hover_gold"], rbg, ATTR_BOLD)
        else:
            rfg, rbg, attrs = (_RGB["ink"] if avail else _RGB["muted"]), _RGB["paper"], 0
        grid.put_text(x + (1 if foc else 0), y + idx, f" {mark} {opt.get('label', oid)}", rfg, rbg, attrs, max_w=w - 1, unicode_ok=unicode_ok)
        hits.append(HitRegion(x, y + idx, x + w - 1, y + idx, "option", oid))
    return min(max_rows, len(options))


def _wrap_cell_text(text: object, max_w: int, *, unicode_ok: bool) -> list[str]:
    """Word-wrap sanitized text strictly within `max_w` display columns without dropping paths."""
    limit = max(1, int(max_w))
    raw = sanitize_terminal_text(text, unicode_ok=unicode_ok, max_len=4096).strip()
    if not raw:
        return [""]
    lines: list[str] = []
    rem = raw
    while rem:
        used = 0
        pos = 0
        while pos < len(rem):
            cw = _char_width(rem[pos])
            if used + cw > limit:
                break
            used += cw
            pos += 1
        if pos == 0:
            lines.append("?")
            rem = rem[1:]
            continue
        if pos < len(rem) and rem[pos] != " ":
            space = rem.rfind(" ", 0, pos)
            if space > 0:
                pos = space
        lines.append(rem[:pos].rstrip())
        rem = rem[pos:].lstrip()
    return lines or [""]


def _callout_palette(tone: str, is_t0: bool) -> tuple[str, int, int, int, int]:
    """Return `(badge, hdr_fg, hdr_bg, band_fg, band_bg)` with WCAG >= 5.05:1 and zero green on fail/warn."""
    t = str(tone or "warn").lower()
    if t == "fail":
        badge = "ERROR"
        hpal, bfg, bbg = button_palette("danger"), _RGB["danger_fg"], _RGB["danger_bg"]
        hfg, hbg = hpal["fg"], hpal["bg"]
    elif t == "ok":
        badge = "COMPLETE"
        hpal, bfg, bbg = button_palette("primary_cta"), _RGB["safe_fg"], _RGB["safe_bg"]
        hfg, hbg = hpal["fg"], hpal["bg"]
    elif t == "preview":
        badge = "PREVIEW"
        hfg, hbg = _RGB["side_cap_fg"], _RGB["side_cap_bot"]
        bfg, bbg = _RGB["ink"], _RGB["side_top"]
    else:
        badge = "CHECK STATUS"
        hpal, bfg, bbg = button_palette("warning_recovery"), _RGB["caution_fg"], _RGB["caution_bg"]
        hfg, hbg = hpal["fg"], hpal["bg"]
    if is_t0:
        return badge, _DEFAULT_COLOR, _DEFAULT_COLOR, _DEFAULT_COLOR, _DEFAULT_COLOR
    return badge, hfg, hbg, bfg, bbg


def _is_diagnostic_line(line: str) -> bool:
    """True when a callout line looks like a compiler, Cargo, or shell diagnostic."""
    s = line.strip()
    if not s:
        return False
    low = s.lower()
    return (
        low.startswith(("error:", "error[", "fatal:", "sudo:", "e: ", "dpkg:", "subprocess.", "caused by:", "traceback "))
        or ": error:" in low
        or "panicked at" in low
        or s.startswith("./")
        or s.startswith("/home/")
        or s.startswith("```")
    )


def _paint_callout_panel(
    grid: CellGrid, x: int, y: int, w: int, h: int, view: dict[str, Any], callout: dict[str, Any],
    *, tier: str, unicode_ok: bool,
) -> None:
    """Render fail/warn/ok/preview callouts natively inside the Luna XP paper pane."""
    if w < 4 or h < 1:
        return
    is_t0 = tier == "T0"
    paper = _DEFAULT_COLOR if is_t0 else _RGB["paper"]
    ink = _DEFAULT_COLOR if is_t0 else _RGB["ink"]
    tone = str(callout.get("tone") or "warn").lower()
    if view.get("mode") == "preview":
        tone = "preview"
    badge, hfg, hbg, bfg, bbg = _callout_palette(tone, is_t0)
    raw_lines = [str(ln) for ln in (callout.get("lines") or [])]
    footer_msg = ""
    if raw_lines and raw_lines[-1].startswith("Full log: "):
        footer_msg = raw_lines.pop()
    title = str(callout.get("title") or "Notice")

    cy = y
    bot = y + h
    inner_x = x + (1 if w >= 12 else 0)
    inner_w = max(1, w - (2 if w >= 12 else 0))

    # Header status bar (matches Luna XP section chrome with strict semantic tone).
    if cy < bot:
        grid.fill_rect(x, cy, w, 1, " ", hfg, hbg, ATTR_BOLD)
        hdr_text = f" / {badge}" if w >= 16 else badge
        grid.put_text(x, cy, hdr_text, hfg, hbg, ATTR_BOLD, max_w=w, unicode_ok=unicode_ok)
        cy += 1

    # Reserve pinned log footer row so the log path stays visible on short terminals.
    footer_rows: list[str] = []
    if footer_msg and cy < bot:
        f_limit = max(1, (bot - cy) // 3) if (bot - cy) >= 3 else 1
        footer_rows = _wrap_cell_text(footer_msg, inner_w, unicode_ok=unicode_ok)[-f_limit:]
    c_bot = max(cy, bot - len(footer_rows))

    # Highlighted callout title band.
    title_rows = _wrap_cell_text(title, inner_w, unicode_ok=unicode_ok)
    for row_txt in title_rows:
        if cy >= c_bot:
            break
        grid.fill_rect(x, cy, w, 1, " ", bfg, bbg, ATTR_BOLD)
        grid.put_text(inner_x, cy, row_txt, bfg, bbg, ATTR_BOLD, max_w=inner_w, unicode_ok=unicode_ok)
        cy += 1

    if cy < c_bot and (c_bot - cy) >= 2:
        cy += 1

    # Optional preview specs.
    if tone == "preview":
        for item in (view.get("specs") or []):
            if cy >= c_bot:
                break
            spec_line = f"{item.get('label', ''):<9} {item.get('value', '')}"
            for row_txt in _wrap_cell_text(spec_line, inner_w, unicode_ok=unicode_ok):
                if cy >= c_bot:
                    break
                grid.put_text(inner_x, cy, row_txt, ink, paper, 0, max_w=inner_w, unicode_ok=unicode_ok)
                cy += 1

    # Separate diagnostic lines into recessed dark-blue Luna console and guidance onto cream paper.
    diag_lines: list[str] = []
    guide_lines: list[str] = []
    for ln in raw_lines:
        if tone == "fail" and _is_diagnostic_line(ln):
            diag_lines.append(ln)
        else:
            guide_lines.append(ln)

    if diag_lines and cy < c_bot:
        wrapped_diag: list[str] = []
        for ln in diag_lines:
            wrapped_diag.extend(_wrap_cell_text(ln, max(1, inner_w - 2), unicode_ok=unicode_ok))
        reserve_guide = min(len(guide_lines), max(0, (c_bot - cy) // 3)) if guide_lines else 0
        box_h = min(len(wrapped_diag), max(1, c_bot - cy - reserve_guide))
        cbg, cfg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if is_t0 else (_RGB["console_bg"], _LOG_FG_RGB)
        grid.fill_rect(inner_x, cy, inner_w, box_h, " ", cfg, cbg, 0)
        pad = 1 if inner_w >= 6 else 0
        for row_txt in wrapped_diag[:box_h]:
            grid.put_text(inner_x + pad, cy, row_txt, cfg, cbg, 0, max_w=max(1, inner_w - 2 * pad), unicode_ok=unicode_ok)
            cy += 1
        if guide_lines and cy < c_bot:
            cy += 1

    for ln in guide_lines:
        for row_txt in _wrap_cell_text(ln, inner_w, unicode_ok=unicode_ok):
            if cy >= c_bot:
                break
            grid.put_text(inner_x, cy, row_txt, ink, paper, 0, max_w=inner_w, unicode_ok=unicode_ok)
            cy += 1

    warn_msg = str(view.get("setup_warning") or "").strip()
    if warn_msg and cy < c_bot:
        wfg, wbg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if is_t0 else (_RGB["caution_fg"], _RGB["caution_bg"])
        for row_txt in _wrap_cell_text("WARNING: " + warn_msg, inner_w, unicode_ok=unicode_ok):
            if cy >= c_bot:
                break
            grid.fill_rect(x, cy, w, 1, " ", wfg, wbg, ATTR_BOLD)
            grid.put_text(inner_x, cy, row_txt, wfg, wbg, ATTR_BOLD, max_w=inner_w, unicode_ok=unicode_ok)
            cy += 1

    # Pinned footer strip for the full log path.
    if footer_rows:
        fbg = _DEFAULT_COLOR if is_t0 else _RGB["tab_paper"]
        ffg = _DEFAULT_COLOR if is_t0 else _RGB["ink"]
        fy = bot - len(footer_rows)
        grid.fill_rect(x, fy, w, len(footer_rows), " ", ffg, fbg, 0)
        for idx, row_txt in enumerate(footer_rows):
            grid.put_text(inner_x, fy + idx, row_txt, ffg, fbg, ATTR_BOLD if idx == 0 else 0, max_w=inner_w, unicode_ok=unicode_ok)


def _paint_body(grid: CellGrid, x: int, y: int, w: int, h: int, view: dict[str, Any], *,
                tier: str, unicode_ok: bool, on_ac: bool, spin_idx: int,
                sheen_pos: float | None, hits: list[HitRegion]) -> None:
    if w <= 0 or h <= 0:
        return
    use_pane = w >= 72 and h >= 14
    pw = max(22, min(28, w // 3)) if use_pane else 0
    if use_pane:
        _paint_left_pane(grid, x, y, pw, h, view, tier=tier, unicode_ok=unicode_ok, spin_idx=spin_idx)
    bx, bw = x + pw + (1 if use_pane else 0), w - pw - (1 if use_pane else 0)
    if bw < 2:
        return
    callout = view.get("callout")
    if isinstance(callout, dict) and callout:
        _paint_callout_panel(grid, bx, y, bw, h, view, callout, tier=tier, unicode_ok=unicode_ok)
        gx, gy = x + w, y + h
        if gx < grid.cols and gy < grid.rows and w >= 16 and h >= 6:
            grid.set_cell(gx, gy, "◢" if (unicode_ok and tier not in ("T1", "T0")) else "/", _RGB["ink"] if tier in ("T0", "T1") else _RGB["title_spec"], _DEFAULT_COLOR if tier == "T0" else _RGB["frame_outer"], ATTR_BOLD)
            hits.append(HitRegion(gx, gy, gx, gy, "resize_grip", "resize_grip"))
        return
    paper, ink = (_DEFAULT_COLOR, _DEFAULT_COLOR) if tier == "T0" else (_RGB["paper"], _RGB["ink"])
    mode, foc_id, cy, bot = str(view.get("mode", "install")).lower(), str(view.get("focused_id", "")), y, y + h
    if cy < bot:
        grid.put_text(bx + 1, cy, str(view.get("headline") or "HearthAV Installer"), _DEFAULT_COLOR if tier == "T0" else _RGB["focus"], paper, ATTR_BOLD, max_w=max(1, bw - 2), unicode_ok=unicode_ok)
        cy += 1
    pct = int(view.get("percent", 0) or 0)
    if cy < bot and (mode != "menu" or pct > 0):
        _paint_progress_bar(grid, bx + 1, cy, max(6, bw - 2), pct, tier=tier, unicode_ok=unicode_ok, on_ac=on_ac, sheen_pos=sheen_pos)
        cy += 1
    cy += 1 if cy + 2 < bot else 0
    cta_y = bot - 1 if (bot - cy >= 2) else -1
    c_bot = cta_y - 1 if (cta_y >= 0 and cta_y - cy >= 3) else (cta_y if cta_y >= 0 else bot)
    opts, act, ah = (view.get("options") or []), (view.get("activity") or []), max(0, c_bot - cy)
    if mode == "menu" and opts and ah >= 2:
        cy += _paint_options(grid, bx + 1, cy, max(1, bw - 2), min(len(opts), max(2, ah // 2 + 1)) if act else min(len(opts), ah), opts, tier=tier, unicode_ok=unicode_ok, focused_id=foc_id, hits=hits)
        cy += 1 if (cy < c_bot and act) else 0
    if cy < c_bot and act:
        _paint_log_console(grid, bx + 1, cy, max(1, bw - 2), max(1, c_bot - cy), act, tier=tier, unicode_ok=unicode_ok, scroll_offset=int(view.get("scroll_offset", 0) or 0), hits=hits)
    if 0 <= cta_y < bot:
        _paint_cta_buttons(grid, bx + 1, cta_y, max(1, bw - 2), mode, tier=tier, unicode_ok=unicode_ok, focused_id=foc_id, hits=hits)
    gx, gy = x + w, y + h
    if gx < grid.cols and gy < grid.rows and w >= 16 and h >= 6:
        grid.set_cell(gx, gy, "◢" if (unicode_ok and tier not in ("T1", "T0")) else "/", ink if tier in ("T0", "T1") else _RGB["title_spec"], _DEFAULT_COLOR if tier == "T0" else _RGB["frame_outer"], ATTR_BOLD)
        hits.append(HitRegion(gx, gy, gx, gy, "resize_grip", "resize_grip"))


def _paint_modal_links_card(
    grid: CellGrid, mx: int, my: int, mw: int, btn_y: int, modal: dict[str, Any],
    *, is_t0: bool, unicode_ok: bool, hits: list[HitRegion],
) -> int:
    """Paint the recessed Ways to give card with clickable `modal_link` HitRegions."""
    paper = _DEFAULT_COLOR if is_t0 else _RGB["paper"]
    ink = _DEFAULT_COLOR if is_t0 else _RGB["ink"]
    card_bg = _DEFAULT_COLOR if is_t0 else _RGB["tab_paper"]
    accent_fg = _DEFAULT_COLOR if is_t0 else _RGB["tab_gold"]
    eyebrow_fg = _DEFAULT_COLOR if is_t0 else _RGB["caution_fg"]
    link_fg = _DEFAULT_COLOR if is_t0 else _RGB["focus"]
    muted_fg = _DEFAULT_COLOR if is_t0 else _RGB["muted"]
    safe_fg = _DEFAULT_COLOR if is_t0 else _RGB["safe_fg"]
    links = list(modal.get("links") or [])
    cta_heading = str(modal.get("cta_heading") or "")
    cta_lines = list(modal.get("cta_lines") or [])
    cy = my + 2
    for idx, line in enumerate(modal.get("lines") or []):
        if cy >= btn_y - 1:
            break
        grid.put_text(mx + 2, cy, line, ink, paper, ATTR_BOLD if idx == 0 else 0, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
        cy += 1
    if cy + 1 < btn_y - 1:
        cy += 1
    cx0, cw = mx + 2, max(4, mw - 4)
    # Build ordered rows inside the recessed card
    card_rows: list[tuple[str, Any]] = []
    if cta_heading:
        card_rows.append(("eyebrow", cta_heading))
    for line in cta_lines:
        card_rows.append(("cta", str(line)))
    seen_groups: set[str] = set()
    group_titles = {
        "dev": "Support HearthAV development:",
        "rainn": "Support victims of abuse and violation:",
    }
    for item in links:
        grp = str(item.get("group") or "")
        if grp in group_titles and grp not in seen_groups:
            seen_groups.add(grp)
            card_rows.append(("group", group_titles[grp]))
        card_rows.append(("link", item))
    avail_card_h = max(0, btn_y - 2 - cy)
    draw_rows = card_rows[:avail_card_h]
    if draw_rows:
        grid.fill_rect(cx0, cy, cw, len(draw_rows), " ", ink, card_bg, 0)
        accent_ch = "▌" if (unicode_ok and not is_t0) else "|"
        inner_x = cx0 + 2
        inner_w = max(1, cw - 3)
        for kind, payload in draw_rows:
            if cy >= btn_y - 1:
                break
            grid.set_cell(cx0, cy, accent_ch, accent_fg, card_bg, 0)
            if kind == "eyebrow":
                grid.put_text(inner_x, cy, payload, eyebrow_fg, card_bg, ATTR_BOLD, max_w=inner_w, unicode_ok=unicode_ok)
            elif kind == "cta":
                grid.put_text(inner_x, cy, payload, ink, card_bg, 0, max_w=inner_w, unicode_ok=unicode_ok)
            elif kind == "group":
                grid.put_text(inner_x, cy, payload, ink, card_bg, ATTR_BOLD, max_w=inner_w, unicode_ok=unicode_ok)
            elif kind == "link":
                key = str(payload.get("key") or "")
                lbl = str(payload.get("label") or "")
                url = str(payload.get("url") or "")
                prefix = f"[{key}] " if key else ""
                px = inner_x
                if prefix:
                    used = grid.put_text(px, cy, prefix, eyebrow_fg, card_bg, ATTR_BOLD, max_w=inner_w, unicode_ok=unicode_ok)
                    px += used
                rem = max(0, (inner_x + inner_w) - px)
                if lbl and url and len(lbl) + 2 + len(url) <= rem:
                    gap = max(2, min(26 - len(lbl), rem - len(lbl) - len(url)))
                    lused = grid.put_text(px, cy, lbl, link_fg, card_bg, ATTR_UNDERLINE | ATTR_BOLD, max_w=rem, unicode_ok=unicode_ok)
                    gap_used = grid.put_text(px + lused, cy, " " * gap, link_fg, card_bg, 0, max_w=max(0, rem - lused), unicode_ok=unicode_ok)
                    uused = grid.put_text(px + lused + gap_used, cy, url, link_fg, card_bg, ATTR_UNDERLINE, max_w=max(0, rem - lused - gap_used), unicode_ok=unicode_ok)
                    span = lused + gap_used + uused
                    if span > 0 and url:
                        hits.append(HitRegion(px, cy, min(cx0 + cw - 1, px + span - 1), cy, "modal_link", url))
                else:
                    display = lbl if (len(lbl) <= rem and rem < len(url)) else (url or lbl)
                    used = grid.put_text(px, cy, display, link_fg, card_bg, ATTR_UNDERLINE, max_w=rem, unicode_ok=unicode_ok)
                    if used > 0 and url:
                        hits.append(HitRegion(px, cy, min(cx0 + cw - 1, px + used - 1), cy, "modal_link", url))
            cy += 1
    status = str(modal.get("status") or "")
    if cy < btn_y:
        hint_y = btn_y - 1
        msg = status or "Click any link (or press 1-4) to open in your browser."
        grid.put_text(mx + 2, hint_y, msg, safe_fg if status else muted_fg, paper, ATTR_BOLD if status else 0, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
    return cy


def _paint_modal(grid: CellGrid, modal: dict[str, Any], *, tier: str, unicode_ok: bool, hits: list[HitRegion]) -> None:
    if tier in ("T2", "T3", "T4"):
        grid.blend_bg_rect(0, 0, grid.cols, grid.rows, _SCRIM_RGB, 0.35)
    # Full-viewport hit-blocking scrim prevents clicking underlying controls behind an open modal.
    hits.append(HitRegion(0, 0, max(0, grid.cols - 1), max(0, grid.rows - 1), "modal_scrim", "modal_scrim"))
    cols, rows, is_t0 = grid.cols, grid.rows, (tier == "T0")
    links = list(modal.get("links") or [])
    tone = str(modal.get("tone", "info")).lower()
    danger = tone in ("danger", "error", "purge", "uninstall")
    hpal = button_palette("danger" if danger else ("primary_cta" if tone in ("ok", "success") else "warning_recovery"))
    paper, ink = (_DEFAULT_COLOR if is_t0 else _RGB["paper"]), (_DEFAULT_COLOR if is_t0 else _RGB["ink"])
    lines, has_ch = list(modal.get("lines") or []), bool(modal.get("challenge_prompt"))
    if links:
        mw = min(cols - 2 if cols >= 6 else cols, max(20, min(78, cols - 6)))
        card_count = (1 if modal.get("cta_heading") else 0) + len(modal.get("cta_lines") or []) + len({str(i.get("group") or "") for i in links if i.get("group") in ("dev", "rainn")}) + len(links)
        desired_h = 2 + len(lines) + 1 + card_count + 5
        mh = min(rows - 1 if rows >= 4 else rows, max(7, desired_h))
        mx, my = max(0, (cols - mw) // 2), max(0, (rows - 1 - mh) // 2)
        if not is_t0 and tier in ("T2", "T3", "T4"):
            grid.fill_rect(mx + 1, my + 1, mw, mh, " ", _SHADOW_RGB, _SHADOW_RGB, 0)
        grid.fill_rect(mx, my, mw, mh, " ", ink, paper, 0)
        if not is_t0 and mw >= 4 and mh >= 4:
            edge_fg = _RGB["cta_edge"] if tone in ("ok", "success") else _RGB["frame_border"]
            for rx in range(mx, mx + mw):
                grid.set_cell(rx, my + mh - 1, "▀", paper, edge_fg, 0)
            for ry in range(my + 1, my + mh):
                grid.set_cell(mx, ry, "▌", edge_fg, paper, 0)
                grid.set_cell(mx + mw - 1, ry, "▐", edge_fg, paper, 0)
        if mw >= 2 and mh >= 1:
            hbg, hfg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if is_t0 else (hpal["bg"], hpal["fg"])
            grid.fill_rect(mx, my, mw, 1, " ", hfg, hbg, ATTR_BOLD)
            grid.put_text(mx + 2, my, str(modal.get("title") or "HearthAV"), hfg, hbg, ATTR_BOLD, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
        by = my + mh - 2 if mh >= 8 else my + mh - 1
        _paint_modal_links_card(grid, mx, my, mw, by, modal, is_t0=is_t0, unicode_ok=unicode_ok, hits=hits)
    else:
        mw = min(cols - 2 if cols >= 6 else cols, max(20, min(64, cols - 8)))
        mh = min(rows - 1 if rows >= 4 else rows, max(5, 5 + len(lines) + (2 if has_ch else 0)))
        mx, my = max(0, (cols - mw) // 2), max(0, (rows - 1 - mh) // 2)
        grid.fill_rect(mx, my, mw, mh, " ", ink, paper, 0)
        if mw >= 2 and mh >= 1:
            hbg, hfg = (_DEFAULT_COLOR, _DEFAULT_COLOR) if is_t0 else (hpal["bg"], hpal["fg"])
            grid.fill_rect(mx, my, mw, 1, " ", hfg, hbg, ATTR_BOLD)
            grid.put_text(mx + 2, my, str(modal.get("title") or "Confirm"), hfg, hbg, ATTR_BOLD, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
        cy = my + 1
        for line in lines[: max(0, mh - (4 if has_ch else 2))]:
            grid.put_text(mx + 2, cy, line, ink, paper, 0, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
            cy += 1
        if has_ch and cy + 1 < my + mh - 1:
            grid.put_text(mx + 2, cy, str(modal["challenge_prompt"]), ink if is_t0 else _RGB["danger_fg"], paper, ATTR_BOLD, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
            cbg, cfg = (_DEFAULT_COLOR, ink) if is_t0 else (_RGB["console_bg"], _LOG_FG_RGB)
            grid.fill_rect(mx + 2, cy + 1, max(4, mw - 4), 1, " ", cfg, cbg, 0)
            grid.put_text(mx + 2, cy + 1, str(modal.get("typed", "")), cfg, cbg, 0, max_w=max(1, mw - 4), unicode_ok=unicode_ok)
        by = my + mh - 1
    if by > my and mw >= 16:
        btns = modal.get("buttons") or ("Confirm", "Cancel")
        if mw < 22:
            ok_lbl, ca_lbl = " OK ", " No "
        else:
            ok_lbl, ca_lbl = f" {btns[0]} ", f" {btns[1] if len(btns) > 1 else 'Cancel'} "
        opal, spal = button_palette("danger" if danger else "primary_cta"), button_palette("secondary")
        cx = mx + max(1 if mw < 22 else 2, (mw - (len(ok_lbl) + len(ca_lbl) + 2)) // 2)
        grid.put_text(cx, by, ok_lbl, _DEFAULT_COLOR if is_t0 else opal["fg"], _DEFAULT_COLOR if is_t0 else opal["bg"], ATTR_BOLD, unicode_ok=unicode_ok)
        hits.append(HitRegion(cx, by, cx + len(ok_lbl) - 1, by, "modal_ok", "modal_ok"))
        cx2 = cx + len(ok_lbl) + 2
        if cx2 + len(ca_lbl) <= mx + mw:
            grid.put_text(cx2, by, ca_lbl, _DEFAULT_COLOR if is_t0 else spal["fg"], _DEFAULT_COLOR if is_t0 else spal["bg"], ATTR_BOLD, unicode_ok=unicode_ok)
            hits.append(HitRegion(cx2, by, cx2 + len(ca_lbl) - 1, by, "modal_cancel", "modal_cancel"))


def _paint_taskbar(grid: CellGrid, view: dict[str, Any], *, tier: str, unicode_ok: bool, on_ac: bool) -> None:
    y, w = grid.rows - 1, grid.cols
    if y < 0 or w <= 0:
        return
    pct, pwr = max(0, min(100, int(view.get("percent", 0) or 0))), ("AC" if on_ac else "DC")
    callout = view.get("callout") if isinstance(view.get("callout"), dict) else None
    tone = str(callout.get("tone") or "warn").lower() if callout else ""
    if tier == "T0":
        tag = f"Stopped" if tone == "fail" else ("Complete" if tone == "ok" else ("Attention" if tone == "warn" else f"{pct}%"))
        grid.put_text(0, y, f"HearthAV {tag} | Tab Space Enter | {pwr} {_format_elapsed(view.get('started_at'))}", _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=w, unicode_ok=False)
        return
    t_bg, t_fg = _RGB["footer_mid"], _RGB["footer_fg"]
    for rx in range(w):
        grid.set_cell(rx, y, " ", t_fg, _dither(_lerp_rgb(_RGB["footer_top"], _RGB["footer_bot"], rx / max(1, w - 1)) if tier != "T1" else t_bg, rx, y, tier), 0)
    if tone == "fail":
        pill, ppal = " HearthAV Stopped ", button_palette("danger")
        pill_fg, pill_bg = ppal["fg"], ppal["bg"]
        hint_uni, hint_asc = "See error details & full log above", "See error details above"
    elif tone == "ok":
        pill, ppal = " HearthAV Complete ", button_palette("primary_cta")
        pill_fg, pill_bg = ppal["fg"], ppal["bg"]
        hint_uni, hint_asc = "Installation finished", "Installation finished"
    elif tone == "warn":
        pill, ppal = " HearthAV Attention ", button_palette("warning_recovery")
        pill_fg, pill_bg = ppal["fg"], ppal["bg"]
        hint_uni, hint_asc = "Review status details above", "Review status above"
    else:
        pill, pill_fg, pill_bg = f" HearthAV {pct}% ", t_fg, _RGB["footer_edge"]
        hint_uni, hint_asc = "Tab · Space · Enter · Mouse", "Tab Space Enter Mouse"
    tray = f" {pwr} {_format_elapsed(view.get('started_at'))} "
    grid.put_text(1 if w > len(pill) + 1 else 0, y, pill, pill_fg, pill_bg, ATTR_BOLD, max_w=max(1, w - 1), unicode_ok=unicode_ok)
    if w >= len(pill) + len(tray) + 4:
        grid.put_text(w - len(tray), y, tray, t_fg if tier == "T1" else _RGB["footer_spec"], _RGB["footer_bot"], ATTR_BOLD, max_w=len(tray), unicode_ok=unicode_ok)
    mid_x, mid_w = len(pill) + 3, w - len(tray) - len(pill) - 5
    if mid_w >= 12:
        grid.put_text(mid_x, y, hint_uni if unicode_ok else hint_asc, _RGB["console_muted"], t_bg, 0, max_w=mid_w, unicode_ok=unicode_ok)


def _paint_plain_t0(grid: CellGrid, view: dict[str, Any], modal: dict[str, Any] | None) -> list[HitRegion]:
    grid.clear(" ", _DEFAULT_COLOR, _DEFAULT_COLOR, 0)
    hits: list[HitRegion] = []
    callout = view.get("callout") if isinstance(view.get("callout"), dict) else None
    if callout and not modal:
        title = str(callout.get("title") or "Notice")
        lines = [str(x) for x in (callout.get("lines") or [])]
        if grid.rows >= 1:
            grid.put_text(0, 0, title, _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=grid.cols, unicode_ok=False)
        for r in range(1, grid.rows):
            if r - 1 < len(lines):
                grid.put_text(0, r, lines[r - 1], _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=grid.cols, unicode_ok=False)
        return hits
    headline = str(modal.get("title") if modal else (view.get("headline") or "HearthAV"))
    pct = max(0, min(100, int(view.get("percent", 0) or 0)))
    if grid.rows >= 1:
        grid.put_text(0, 0, f"{headline} {pct}%", _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=grid.cols, unicode_ok=False)
    if grid.rows >= 2:
        act = (modal.get("lines") if modal else view.get("activity")) or []
        grid.put_text(0, 1, str(act[-1]) if act else "Ready", _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=grid.cols, unicode_ok=False)
    opts = view.get("options") or []
    for r in range(2, grid.rows):
        if r - 2 < len(opts):
            o = opts[r - 2]
            grid.put_text(0, r, f"{'[x]' if o.get('enabled') else '[ ]'} {o.get('label', '')}", _DEFAULT_COLOR, _DEFAULT_COLOR, 0, max_w=grid.cols, unicode_ok=False)
            hits.append(HitRegion(0, r, grid.cols - 1, r, "option", str(o.get("id", ""))))
    return hits


def paint_luna_frame(
    grid: CellGrid, view: dict[str, Any], *, caps: Any, focused: bool = True, on_ac: bool = True,
    spin_idx: int = 0, rect: tuple[int, int, int, int] | None = None, modal: dict[str, Any] | None = None,
    hit_regions: list[HitRegion] | None = None, sheen_pos: float | None = None,
) -> list[HitRegion]:
    """Paint Layers 0..5 into `grid` safely across all sizes (15x2..240x80) and tiers T4..T0."""
    out = hit_regions if hit_regions is not None else []
    out.clear()
    if grid.cols <= 0 or grid.rows <= 0:
        return out
    tier = _resolve_tier_safe(caps)
    uok = bool(getattr(caps, "unicode_ok", False)) and tier not in ("T0", "T1")
    if tier == "T0" or grid.cols < 20 or grid.rows < 6:
        out.extend(_paint_plain_t0(grid, view, modal))
        return out
    _paint_backdrop(grid, tier, uok)
    ah = max(1, grid.rows - 1)
    if rect is None:
        dw, dh = (min(108, grid.cols - 8), min(30, ah - 4)) if (grid.cols >= 112 and grid.rows >= 34) else (
                 (min(96, grid.cols - 4), min(28, ah - 2)) if (grid.cols >= 84 and grid.rows >= 26) else (grid.cols, ah))
        dx, dy = max(0, (grid.cols - dw) // 2), max(0, (ah - dh) // 2)
    else:
        dw, dh = max(4, min(grid.cols, int(rect[2]))), max(3, min(ah, int(rect[3])))
        dx, dy = max(0, min(grid.cols - dw, int(rect[0]))), max(0, min(ah - dh, int(rect[1])))
    _paint_shadow(grid, dx, dy, dw, dh, tier)
    _paint_frame_and_titlebar(grid, dx, dy, dw, dh, view, tier=tier, unicode_ok=uok, focused=focused, hits=out)
    if dw > 2 and dh > 2:
        _paint_body(grid, dx + 1, dy + 1, dw - 2, dh - 2, view, tier=tier, unicode_ok=uok, on_ac=on_ac, spin_idx=spin_idx, sheen_pos=sheen_pos, hits=out)
    if modal is not None:
        _paint_modal(grid, modal, tier=tier, unicode_ok=uok, hits=out)
    _paint_taskbar(grid, view, tier=tier, unicode_ok=uok, on_ac=on_ac)
    return out


def _color_code(rgb: int, *, is_bg: bool, color_tier: str) -> str:
    if rgb < 0:
        return "49" if is_bg else "39"
    if color_tier == "truecolor":
        return f"{'48' if is_bg else '38'};2;{(rgb >> 16) & 255};{(rgb >> 8) & 255};{rgb & 255}"
    if color_tier == "256color":
        return f"{'48' if is_bg else '38'};5;{rgb_to_xterm256(rgb)}"
    if color_tier == "16color":
        idx = rgb_to_ansi16(rgb)
        return str(((40 if is_bg else 30) + idx) if idx < 8 else ((100 if is_bg else 90) + idx - 8))
    return ""


def _sgr_delta(cur_fg: int, cur_bg: int, cur_a: int, fg: int, bg: int, a: int,
               color_tier: str, fg_c: dict[int, str], bg_c: dict[int, str]) -> str:
    if color_tier == "none":
        return ""
    parts: list[str] = ["0"] if (cur_a & ~a) else []
    if parts:
        cur_fg = cur_bg = _DEFAULT_COLOR
        cur_a = 0
    add_a = a & ~cur_a
    parts.extend(c for bit, c in ((ATTR_BOLD, "1"), (ATTR_DIM, "2"), (ATTR_ITALIC, "3"), (ATTR_UNDERLINE, "4"), (ATTR_REVERSE, "7")) if add_a & bit)
    if fg != cur_fg:
        parts.append(fg_c.setdefault(fg, _color_code(fg, is_bg=False, color_tier=color_tier)))
    if bg != cur_bg:
        parts.append(bg_c.setdefault(bg, _color_code(bg, is_bg=True, color_tier=color_tier)))
    return f"\x1b[{';'.join(p for p in parts if p)}m" if any(parts) else ""


def diff_frames(front: CellGrid | None, back: CellGrid, *, tier: str = "truecolor", sync_output: bool = False) -> bytes:
    """Compute minimal contiguous dirty-span SGR byte diff with optional DEC ?2026h..l framing."""
    ct, cols, rows = _normalize_color_tier(tier), back.cols, back.rows
    f_cells = front.cells if (front is not None and front.cols == cols and front.rows == rows) else None
    b_cells, out, cur_x, cur_y, cur_fg, cur_bg, cur_a = back.cells, [], -1, -1, _DEFAULT_COLOR, _DEFAULT_COLOR, 0
    fg_c: dict[int, str] = {}
    bg_c: dict[int, str] = {}
    for y in range(rows):
        off = y * cols
        for x in range(cols):
            idx = off + x
            cell = b_cells[idx]
            if f_cells is not None and f_cells[idx] == cell:
                continue
            glyph, fg, bg, attrs = cell
            if attrs & ATTR_WIDE_TRAIL:
                continue
            ea = attrs & ~ATTR_WIDE_TRAIL
            if y != cur_y or x != cur_x:
                out.append(f"\x1b[{y + 1};{x + 1}H")
            if ct != "none" and (fg != cur_fg or bg != cur_bg or ea != cur_a):
                sgr = _sgr_delta(cur_fg, cur_bg, cur_a, fg, bg, ea, ct, fg_c, bg_c)
                if sgr:
                    out.append(sgr)
                cur_fg, cur_bg, cur_a = fg, bg, ea
            out.append(glyph)
            cur_x, cur_y = x + (1 if (len(glyph) == 1 and ord(glyph) < 0x7F) else max(1, _char_width(glyph[:1]))), y
    if ct != "none" and (cur_fg != _DEFAULT_COLOR or cur_bg != _DEFAULT_COLOR or cur_a != 0):
        out.append("\x1b[0m")
    body = "".join(out).encode("utf-8")
    return (b"\x1b[?2026h" + body + b"\x1b[?2026l") if (sync_output and ct != "none") else body


def write_frame(fd: int, payload: bytes) -> int:
    """Write a rendered frame in a single atomic `os.write()` syscall (retrying only partial/EINTR)."""
    if not payload:
        return 0
    view, written, calls = memoryview(payload), 0, 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
            calls += 1
            if n <= 0:
                break
            written += n
        except (InterruptedError, BlockingIOError) as exc:
            if isinstance(exc, BlockingIOError):
                select.select([], [fd], [], 0.05)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                select.select([], [fd], [], 0.05)
                continue
            raise
    return calls


class TerminalLifecycle:
    """LIFO ExitStack + signal trampoline managing alt-screen, ?1002h/?1006h mouse, termios & receipt."""
    ENTER_ALT, EXIT_ALT, HIDE_CURSOR, SHOW_CURSOR = "\x1b[?1049h", "\x1b[?1049l", "\x1b[?25l", "\x1b[?25h"
    ENABLE_MOUSE_BTN, DISABLE_MOUSE_BTN = "\x1b[?1002h", "\x1b[?1002l"
    ENABLE_MOUSE_ANY, DISABLE_MOUSE_ANY = "\x1b[?1003h", "\x1b[?1003l"
    ENABLE_SGR_MOUSE, DISABLE_SGR_MOUSE = "\x1b[?1006h", "\x1b[?1006l"
    ENABLE_FOCUS, DISABLE_FOCUS, RESET_PROGRESS = "\x1b[?1004h", "\x1b[?1004l", "\x1b]9;4;0\x07"

    def __init__(self, *, fd_in: int | None = None, fd_out: int | None = None, title: str = "HearthAV Setup",
                 on_ac: bool = True, hover_motion: bool = False, alt_screen: bool = True,
                 enable_mouse: bool = True, enable_focus: bool = True, outer_sizer: Any | None = None) -> None:
        self._fd_in = sys.stdin.fileno() if fd_in is None else int(fd_in)
        self._fd_out = sys.stdout.fileno() if fd_out is None else int(fd_out)
        self._title, self._on_ac = str(title), bool(on_ac)
        self._hover_motion = bool(hover_motion and on_ac)  # Never ?1003h on DC; default ?1002h.
        self._alt_screen, self._enable_mouse, self._enable_focus = bool(alt_screen), bool(enable_mouse), bool(enable_focus)
        self._outer_sizer, self._stack, self._orig_termios, self._prev_handlers = outer_sizer, ExitStack(), None, {}
        self._active = self._suspended = False

    @classmethod
    def teardown_sequence(cls, *, hover_motion: bool = False, on_ac: bool = True, alt_screen: bool = True,
                          enable_mouse: bool = True, enable_focus: bool = True, reset_progress: bool = True) -> str:
        """Pure helper returning exact LIFO exit escape sequence string."""
        parts = ["\x1b]9;4;0\x07"] if reset_progress else []
        if enable_focus:
            parts.append("\x1b[?1004l")
        if enable_mouse:
            parts.extend(("\x1b[?1006l", "\x1b[?1003l" if (hover_motion and on_ac) else "\x1b[?1002l"))
        parts.append("\x1b[?25h")
        return "".join(parts + (["\x1b[?1049l"] if alt_screen else []))

    def enter_sequence(self) -> str:
        parts = (["\x1b[?1049h"] if self._alt_screen else []) + ["\x1b[?25l"]
        if self._title:
            parts.append(osc_title_seq(self._title))
        if self._enable_mouse:
            parts.extend(("\x1b[?1003h" if (self._hover_motion and self._on_ac) else "\x1b[?1002h", "\x1b[?1006h"))
        return "".join(parts + (["\x1b[?1004h"] if self._enable_focus else []))

    def _emit_seq(self, seq: str) -> None:
        if seq:
            try:
                write_frame(self._fd_out, seq.encode("utf-8"))
            except OSError:
                pass

    def _set_raw_termios(self) -> None:
        try:
            if not os.isatty(self._fd_in):
                return
            orig = termios.tcgetattr(self._fd_in)
            raw = list(orig)
            raw[6] = list(orig[6])
            raw[0] &= ~(termios.ICRNL | termios.IXON | termios.BRKINT | termios.INPCK | termios.ISTRIP)
            raw[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN | termios.ISIG)
            raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
            self._orig_termios = orig
            termios.tcsetattr(self._fd_in, termios.TCSANOW, raw)
        except (OSError, termios.error):
            self._orig_termios = None

    def _restore_termios(self) -> None:
        if self._orig_termios is not None:
            try:
                termios.tcsetattr(self._fd_in, termios.TCSANOW, self._orig_termios)
            except (OSError, termios.error):
                pass
    def _signal_trampoline(self, signum: int, _frame: Any) -> None:
        self.__exit__(None, None, None)
        prev = self._prev_handlers.get(signum)
        if callable(prev):
            prev(signum, _frame)
        elif prev == signal.SIG_DFL:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
    def _emit_teardown(self, *, reset_progress: bool = True) -> None:
        self._emit_seq(self.teardown_sequence(
            hover_motion=self._hover_motion, on_ac=self._on_ac, alt_screen=self._alt_screen,
            enable_mouse=self._enable_mouse, enable_focus=self._enable_focus, reset_progress=reset_progress))
    def __enter__(self) -> "TerminalLifecycle":
        if self._active:
            return self
        self._active, self._suspended = True, False
        self._set_raw_termios()
        self._stack.callback(self._restore_termios)
        if self._outer_sizer is not None and hasattr(self._outer_sizer, "restore"):
            self._stack.callback(self._outer_sizer.restore)
        self._emit_seq(self.enter_sequence())
        self._stack.callback(self._emit_teardown)
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            try:
                self._prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, self._signal_trampoline)
            except (OSError, ValueError):
                pass
        atexit.register(self._atexit_guard)
        return self
    def _atexit_guard(self) -> None:
        if self._active:
            self.__exit__(None, None, None)
    def suspend(self, prompt_banner: str = "") -> None:
        """Cleanly exit alt-screen & restore canonical termios for sudo/run0/doas handoff."""
        if self._active and not self._suspended:
            self._emit_teardown(reset_progress=False)
            self._restore_termios()
            if prompt_banner:
                self._emit_seq(sanitize_terminal_text(prompt_banner, unicode_ok=True, max_len=240) + "\n")
            self._suspended = True
    def resume(self) -> None:
        """Re-enter alt-screen, raw termios, mouse & focus after elevation prompt returns."""
        if self._active and self._suspended:
            self._set_raw_termios()
            self._emit_seq(self.enter_sequence())
            self._suspended = False
    def print_receipt(self, lines: Sequence[str], writer: Callable[[str], None] | None = None) -> None:
        emit = writer if writer is not None else (lambda s: self._emit_seq(s + "\n"))
        for line in lines:
            emit(sanitize_terminal_text(line, unicode_ok=True, max_len=256))
    def __exit__(self, *_exc: object) -> None:
        if not self._active:
            return
        self._active = False
        atexit.unregister(self._atexit_guard)
        for sig, prev in self._prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
        self._prev_handlers.clear()
        self._stack.close()
        self._orig_termios = None
