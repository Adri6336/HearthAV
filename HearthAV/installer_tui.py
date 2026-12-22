#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""HearthAV terminal installer UI — Neofetch sunburst emblem & clean live dashboard.

Inspired by ChessyCiv's NSPartitionMan terminal (`make_nspm_art.py` + `terminal.cpp`):
- Procedural sunburst rays radiating from solid block `HEARTH` lettering with lit top-left
  edges and tapered underlines.
- Neofetch-style side-by-side specification list ending with two 8-color swatch rows.
- Fixed-height live installation dashboard (`[  OK  ]` / `[ ⠋ 42%]` / `[ ···· ]`) with a
  unified progress bar and a compact 4-line activity tail so raw compiler/package output
  never floods the terminal (full logs are always preserved to disk).
"""
import argparse
import collections
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time

# ── Palette (ChessyCiv terminal cyan/magenta rays + HearthAV forged-ember gold/orange) ──
RESET = "\x1b[0m"
BOLD = "\x1b[1m"


def _fg(r, g, b):
    return f"\x1b[38;2;{r};{g};{b}m"


def _bg(r, g, b):
    return f"\x1b[48;2;{r};{g};{b}m"


INK = {
    "text": _fg(200, 210, 232),        # #c8d2e8 (kText)
    "dim": _fg(110, 119, 153),         # #6e7799 (kDim)
    "bright": BOLD + _fg(242, 246, 255),  # #f2f6ff (kRowSelected)
    "label": BOLD + _fg(0, 186, 224),  # #00bae0 (kAccent)
    "ok": BOLD + _fg(60, 224, 122),    # #3ce07a (Prompt/Ok green)
    "warn": BOLD + _fg(255, 173, 55),  # #ffad37 (HearthAV flame amber)
    "fail": BOLD + _fg(255, 59, 92),   # #ff3b5c (crimson)
    "prompt": BOLD + _fg(60, 224, 122),
    # Procedural sunburst banner ink classes (exact make_nspm_art.py model)
    "E": BOLD + _fg(255, 235, 146),    # #ffeb92 sunlit-gold lit top-left edge
    "L": _fg(255, 98, 43),             # #ff622b forged-ember letter body
    "U": BOLD + _fg(255, 46, 154),     # #ff2e9a ChessyCiv kMarker underline
    "R": _fg(0, 186, 224),             # #00bae0 ChessyCiv kAccent near ray
    "r": _fg(10, 106, 140),            # #0a6a8c ChessyCiv RayFar deep ray
    "bar_fill": _fg(255, 173, 55),     # #ffad37 progress fill
    "bar_hi": _fg(255, 235, 146),      # #ffeb92 progress tip
    "bar_empty": _fg(52, 58, 82),      # #343a52 empty bar
    "frame": _fg(72, 82, 114),         # #485272 subtle box frame
}

# Two 8-color Neofetch swatch rows (dark row + bright row, ChessyCiv + HearthAV palette)
SWATCH_DARK = (
    (17, 21, 42),    # deep midnight
    (196, 8, 36),    # ember crimson
    (36, 120, 74),   # hearth sage
    (168, 72, 20),   # hearth copper
    (47, 107, 255),  # chessyciv blue
    (180, 42, 124),  # deep marker
    (10, 106, 140),  # ray-far teal
    (138, 148, 178), # steel muted
)
SWATCH_BRIGHT = (
    (68, 74, 104),   # slate highlight
    (255, 59, 92),   # bright crimson
    (60, 224, 122),  # bright ok green
    (255, 214, 96),  # sunlit flame gold
    (112, 172, 255), # bright rim blue
    (255, 46, 154),  # hot marker pink
    (0, 186, 224),   # electric cyan
    (242, 246, 255), # crisp white
)

SPINNER = ("◐", "◓", "◑", "◒")
ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")

# ── Procedural Sunburst Emblem Generator (modeled on chessyciv-demo make_nspm_art.py) ──
ART_WIDTH = 43
ART_HEIGHT = 18

_LETTERS = {
    "H": [
        "#   #",
        "#   #",
        "#   #",
        "#####",
        "#   #",
        "#   #",
        "#   #",
    ],
    "E": [
        "#####",
        "#    ",
        "#    ",
        "#### ",
        "#    ",
        "#    ",
        "#####",
    ],
    "A": [
        " ### ",
        "#   #",
        "#   #",
        "#####",
        "#   #",
        "#   #",
        "#   #",
    ],
    "R": [
        "#### ",
        "#   #",
        "#   #",
        "#### ",
        "#  # ",
        "#   #",
        "#   #",
    ],
    "T": [
        "#####",
        "  #  ",
        "  #  ",
        "  #  ",
        "  #  ",
        "  #  ",
        "  #  ",
    ],
}

_WORD = "HEARTH"
_LETTER_W = 5
_LETTER_H = 7
_GAP = 1
_WORD_W = len(_WORD) * _LETTER_W + (len(_WORD) - 1) * _GAP  # 35
_WORD_LEFT = (ART_WIDTH - _WORD_W) // 2  # 4
_WORD_TOP = 6

# Tapered underlines below the word: (char, inset_from_each_end, rows_below_word)
_UNDERLINES = [
    ("=", -1, 1),
    ("=", 1, 2),
    ("-", 4, 3),
    ("-", 7, 4),
    (".", 11, 5),
]

# Whole-cell ray directions matching make_nspm_art.py (alternating long/short burst)
_RAYS = [
    ((1, 0), 99), ((-1, 0), 99),
    ((0, -1), 99),
    ((1, -1), 3), ((-1, -1), 3),
    ((2, -1), 99), ((-2, -1), 99),
    ((3, -1), 4), ((-3, -1), 4),
]


def _ray_glyph(dx, dy):
    if dy == 0:
        return "-"
    if dx == 0:
        return "|"
    if (dx > 0 and dy < 0) or (dx < 0 and dy > 0):
        return "/"
    return "\\"


def build_emblem(*, unicode_blocks=True):
    """Return (text_rows, ink_rows) of size ART_WIDTH x ART_HEIGHT."""
    chars = [[" "] * ART_WIDTH for _ in range(ART_HEIGHT)]
    inks = [[" "] * ART_WIDTH for _ in range(ART_HEIGHT)]

    # 1. Word halo box (keep rays cleanly outside the letters)
    halo_l = _WORD_LEFT - 1
    halo_r = _WORD_LEFT + _WORD_W
    halo_t = _WORD_TOP - 1
    halo_b = _WORD_TOP + _LETTER_H

    # 2. Procedural sunburst rays bursting from center of word
    cx = ART_WIDTH // 2
    cy = _WORD_TOP + _LETTER_H // 2
    for (dx, dy), max_steps in _RAYS:
        glyph = _ray_glyph(dx, dy)
        x, y = cx, cy
        steps_out = 0
        while True:
            x += dx
            y += dy
            if not (0 <= x < ART_WIDTH and 0 <= y < ART_HEIGHT):
                break
            if halo_l <= x <= halo_r and halo_t <= y <= halo_b:
                continue
            # Keep bottom center clear for the tapered underlines
            if y > halo_b and (_WORD_LEFT + 1) <= x <= (_WORD_LEFT + _WORD_W - 2):
                continue
            steps_out += 1
            if steps_out > max_steps:
                break
            cls = "R" if steps_out <= 2 else "r"
            # Multi-cell horizontal stroke for shallow slopes (exact make_nspm_art.py look)
            stroke = max(1, abs(dx))
            step_dir = 1 if dx >= 0 else -1
            for k in range(stroke):
                px = x + k * step_dir
                if 0 <= px < ART_WIDTH and chars[y][px] == " ":
                    if y > halo_b and (_WORD_LEFT + 1) <= px <= (_WORD_LEFT + _WORD_W - 2):
                        continue
                    chars[y][px] = glyph
                    inks[y][px] = cls

    # 3. Solid block letters with top-left lit edge (E) vs forged-ember body (L)
    block = "█" if unicode_blocks else "#"
    letter_mask = [[False] * ART_WIDTH for _ in range(ART_HEIGHT)]
    for idx, ch in enumerate(_WORD):
        grid = _LETTERS[ch]
        left = _WORD_LEFT + idx * (_LETTER_W + _GAP)
        for r in range(_LETTER_H):
            for c in range(_LETTER_W):
                if grid[r][c] == "#":
                    letter_mask[_WORD_TOP + r][left + c] = True

    for y in range(ART_HEIGHT):
        for x in range(ART_WIDTH):
            if letter_mask[y][x]:
                above = y > 0 and letter_mask[y - 1][x]
                chars[y][x] = block
                # Overhead sunburst lighting: top-exposed cells glow sunlit gold (E),
                # vertical/lower body cells glow deep forged ember (L).
                inks[y][x] = "E" if not above else "L"

    # 4. Tapered underlines below the word (placed after rays so lower diagonal rays flank them)
    for ch, inset, offset in _UNDERLINES:
        y = _WORD_TOP + _LETTER_H - 1 + offset
        if 0 <= y < ART_HEIGHT:
            x0 = max(0, _WORD_LEFT + inset)
            x1 = min(ART_WIDTH, _WORD_LEFT + _WORD_W - inset)
            for x in range(x0, x1):
                chars[y][x] = ch
                inks[y][x] = "U"

    # Symmetric flanking lower sunburst rays beside the tapered underlines (exact nspm_art.inl finish)
    flanks = [
        (14, 1, "///", "R"), (14, ART_WIDTH - 4, "\\\\\\", "R"),
        (15, 0, "//", "r"),  (15, 4, "//", "R"),
        (15, ART_WIDTH - 6, "\\\\", "R"), (15, ART_WIDTH - 2, "\\\\", "r"),
        (16, 4, "//", "r"),  (16, ART_WIDTH - 6, "\\\\", "r"),
    ]
    for fy, fx, text, cls in flanks:
        for i, ch in enumerate(text):
            px = fx + i
            if 0 <= fy < ART_HEIGHT and 0 <= px < ART_WIDTH and chars[fy][px] == " ":
                chars[fy][px] = ch
                inks[fy][px] = cls

    return ["".join(r) for r in chars], ["".join(r) for r in inks]


def _color_enabled(force_color=False):
    if force_color:
        return True
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _paint(text, style, color):
    if not color or not style:
        return text
    return f"{style}{text}{RESET}"


def _render_art_row(text_row, ink_row, color):
    if not color:
        return text_row
    out = []
    at = 0
    n = len(text_row)
    while at < n:
        ch = text_row[at]
        cls = ink_row[at]
        end = at + 1
        while end < n and ink_row[end] == cls and (text_row[end] == " ") == (ch == " "):
            end += 1
        seg = text_row[at:end]
        if ch == " " or cls not in INK:
            out.append(seg)
        else:
            out.append(f"{INK[cls]}{seg}{RESET}")
        at = end
    return "".join(out)


def _render_swatches(bright, color):
    palette = SWATCH_BRIGHT if bright else SWATCH_DARK
    if not color:
        return " ".join(["###"] * 8)
    return "".join(f"{_bg(r, g, b)}   {RESET}" for r, g, b in palette)


def _truncate(text, limit):
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1] + "…"


def render_banner_lines(meta, *, color=True, width=100, unicode_blocks=True):
    """Render the Neofetch-style sunburst emblem + right-hand spec column."""
    text_rows, ink_rows = build_emblem(unicode_blocks=unicode_blocks)
    user = meta.get("user") or "hearthav"
    host = meta.get("host") or "linux"
    header = f"{user}@{host}"
    specs = meta.get("specs") or []

    # Compact stacked mode only if terminal is very narrow (< 76 columns)
    stacked = width < 76
    right_budget = max(24, width - ART_WIDTH - 3) if not stacked else max(24, width - 2)

    right_lines = []
    right_lines.append(
        _paint(user, INK["label"], color)
        + _paint("@", INK["text"], color)
        + _paint(host, INK["label"], color)
    )
    rule_char = "─" if unicode_blocks else "-"
    right_lines.append(_paint(rule_char * min(len(header) + 6, right_budget), INK["dim"], color))
    for item in specs:
        lbl = str(item.get("label", ""))
        val = str(item.get("value", ""))
        tone = item.get("tone", "text")
        val_budget = max(8, right_budget - len(lbl) - 2)
        val_trim = _truncate(val, val_budget)
        val_ink = INK.get(tone, INK["text"])
        right_lines.append(
            _paint(lbl, INK["label"], color)
            + _paint(": ", INK["dim"], color)
            + _paint(val_trim, val_ink, color)
        )
    right_lines.append("")
    right_lines.append(_render_swatches(False, color))
    right_lines.append(_render_swatches(True, color))

    out = []
    if stacked:
        for t_row, i_row in zip(text_rows, ink_rows):
            out.append(" " + _render_art_row(t_row, i_row, color))
        out.append("")
        for r_line in right_lines:
            out.append("  " + r_line)
        return out

    total_rows = max(len(text_rows), len(right_lines))
    for row in range(total_rows):
        if row < len(text_rows):
            left = _render_art_row(text_rows[row], ink_rows[row], color)
        else:
            left = " " * ART_WIDTH
        right = right_lines[row] if row < len(right_lines) else ""
        out.append(f" {left}  {right}")
    return out


def _fmt_elapsed(seconds):
    sec = max(0, int(seconds))
    return f"{sec // 60:02d}:{sec % 60:02d}"


def _progress_bar(pct, bar_width, color, unicode_blocks=True):
    pct = max(0, min(100, int(round(pct))))
    filled = int(round(bar_width * pct / 100.0))
    empty = max(0, bar_width - filled)
    f_ch = "█" if unicode_blocks else "#"
    e_ch = "░" if unicode_blocks else "-"
    if not color:
        return f"[{f_ch * filled}{e_ch * empty}]"
    if filled > 0:
        body = f_ch * max(0, filled - 1)
        tip = f_ch
        bar = f"{INK['bar_fill']}{body}{INK['bar_hi']}{tip}{INK['bar_empty']}{e_ch * empty}{RESET}"
    else:
        bar = f"{INK['bar_empty']}{e_ch * empty}{RESET}"
    return f"{INK['frame']}[{RESET}{bar}{INK['frame']}]{RESET}"


def _status_badge(status, spin_idx, color, unicode_blocks=True):
    if status == "ok":
        return _paint("[", INK["frame"], color) + _paint("  OK  ", INK["ok"], color) + _paint("]", INK["frame"], color)
    if status == "warn":
        return _paint("[", INK["frame"], color) + _paint(" WARN ", INK["warn"], color) + _paint("]", INK["frame"], color)
    if status == "fail":
        return _paint("[", INK["frame"], color) + _paint(" FAIL ", INK["fail"], color) + _paint("]", INK["frame"], color)
    if status == "skip":
        return _paint("[", INK["frame"], color) + _paint(" SKIP ", INK["dim"], color) + _paint("]", INK["frame"], color)
    if status == "running":
        sp = SPINNER[spin_idx % len(SPINNER)] if unicode_blocks else "|/-\\"[spin_idx % 4]
        return _paint("[", INK["frame"], color) + _paint(f" {sp} .. ", INK["label"], color) + _paint("]", INK["frame"], color)
    dots = " ···· " if unicode_blocks else " .... "
    return _paint("[", INK["frame"], color) + _paint(dots, INK["dim"], color) + _paint("]", INK["frame"], color)


def render_dashboard(state, *, color=True, width=100, spin_idx=0, unicode_blocks=True,
                     banner=True, show_activity=True):
    """Render the complete fixed-layout installer frame."""
    width = max(68, min(width, 120))
    lines = []
    if banner:
        lines.extend(render_banner_lines(state, color=color, width=width, unicode_blocks=unicode_blocks))
        lines.append("")

    # Master progress bar line
    pct = max(0, min(100, int(round(state.get("percent", 0)))))
    started = state.get("started_at")
    elapsed = _fmt_elapsed(time.time() - started) if started else "00:00"
    headline = str(state.get("headline") or "Preparing HearthAV Maximum Protection…")
    bar_w = max(18, min(36, width - 46))
    bar = _progress_bar(pct, bar_w, color, unicode_blocks=unicode_blocks)
    pct_str = _paint(f"{pct:3d}%", INK["bright"], color)
    el_str = _paint(f"Elapsed {elapsed}", INK["dim"], color)
    lines.append(f"  {_paint('Progress', INK['label'], color)}  {bar}  {pct_str}   {el_str}")
    lines.append(f"  {_paint(_truncate(headline, width - 4), INK['bright'], color)}")
    lines.append("")

    # 6-step NSPM/systemd style checklist
    steps = state.get("steps") or []
    for s in steps:
        st = s.get("status", "pending")
        badge = _status_badge(st, spin_idx, color, unicode_blocks=unicode_blocks)
        title = str(s.get("title", ""))
        detail = str(s.get("detail", ""))
        dur = s.get("elapsed")
        dur_txt = f" ({dur})" if dur else ""
        t_ink = INK["bright"] if st == "running" else (INK["text"] if st in ("ok", "warn", "fail") else INK["dim"])
        avail = max(16, width - 14 - len(dur_txt))
        line_txt = title
        if detail and len(title) + len(detail) + 3 <= avail:
            main = _paint(title, t_ink, color) + _paint(" · " + detail, INK["dim"], color)
        elif detail:
            main = _paint(_truncate(f"{title} · {detail}", avail), t_ink, color)
        else:
            main = _paint(_truncate(line_txt, avail), t_ink, color)
        lines.append(f"  {badge} {main}{_paint(dur_txt, INK['dim'], color)}")

    # Compact bounded 4-line Live Activity box (prevents terminal flood)
    if show_activity:
        lines.append("")
        box_w = max(56, width - 4)
        inner_w = box_w - 4
        h_ch = "─" if unicode_blocks else "-"
        tl, tr, bl, br, vl = ("┌", "┐", "└", "┘", "│") if unicode_blocks else ("+", "+", "+", "+", "|")
        top_label = " Live Activity "
        top_fill = max(1, box_w - 2 - len(top_label) - 1)
        lines.append(
            "  "
            + _paint(tl + h_ch, INK["frame"], color)
            + _paint(top_label, INK["label"], color)
            + _paint(h_ch * top_fill + tr, INK["frame"], color)
        )
        activity = list(state.get("activity") or [])[-4:]
        while len(activity) < 4:
            activity.append("")
        for row_text in activity:
            clean = _truncate(str(row_text), inner_w)
            pad = " " * max(0, inner_w - len(clean))
            ink = INK["text"] if clean else INK["dim"]
            lines.append(
                "  "
                + _paint(vl + " ", INK["frame"], color)
                + _paint(clean, ink, color)
                + pad
                + _paint(" " + vl, INK["frame"], color)
            )
        log_path = str(state.get("log_path") or "")
        foot_label = f" Full log: {_truncate(log_path, max(16, box_w - 22))} " if log_path else ""
        foot_fill = max(1, box_w - 2 - len(foot_label) - 1)
        lines.append(
            "  "
            + _paint(bl + h_ch, INK["frame"], color)
            + _paint(foot_label, INK["dim"], color)
            + _paint(h_ch * foot_fill + br, INK["frame"], color)
        )

    # Optional callout card (e.g., BPF LSM reboot notice or completion guidance)
    callout = state.get("callout")
    if callout:
        lines.append("")
        box_w = max(56, width - 4)
        inner_w = box_w - 4
        h_ch = "─" if unicode_blocks else "-"
        tl, tr, bl, br, vl = ("┌", "┐", "└", "┘", "│") if unicode_blocks else ("+", "+", "+", "+", "|")
        c_title = f" {callout.get('title', 'Notice')} "
        c_tone = INK.get(callout.get("tone", "warn"), INK["warn"])
        top_fill = max(1, box_w - 2 - len(c_title) - 1)
        lines.append(
            "  "
            + _paint(tl + h_ch, c_tone, color)
            + _paint(c_title, c_tone, color)
            + _paint(h_ch * top_fill + tr, c_tone, color)
        )
        for row_text in callout.get("lines") or []:
            clean = _truncate(str(row_text), inner_w)
            pad = " " * max(0, inner_w - len(clean))
            lines.append(
                "  "
                + _paint(vl + " ", c_tone, color)
                + _paint(clean, INK["text"], color)
                + pad
                + _paint(" " + vl, c_tone, color)
            )
        lines.append("  " + _paint(bl + (h_ch * (box_w - 2)) + br, c_tone, color))

    return lines


def _sanitize_activity_line(raw):
    """Strip ANSI codes, carriage-return partial loads, and noisy apt/docker spinners."""
    if "\r" in raw:
        parts = [p for p in raw.split("\r") if p.strip()]
        raw = parts[-1] if parts else ""
    text = ANSI_RE.sub("", raw)
    text = "".join(c if c.isprintable() else " " for c in text).strip()
    if not text:
        return None
    # Filter noisy partial-load lines that flood terminals
    low = text.lower()
    if re.fullmatch(r"[\s.\-/#|=⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏\\]+", text):
        return None
    if re.match(r"^(?:\d+%\s+\[(?:working|waiting for headers|connecting|in progress)\]|reading database \.\.\. \d+%)$", low):
        return None
    if low.startswith("(reading database ...") and not low.endswith("currently installed.)"):
        return None
    if re.match(r"^#\d+\s+\d+\.\d+\s*$", text):
        return None
    return text


def _term_size():
    sz = shutil.get_terminal_size(fallback=(102, 36))
    return sz.columns, sz.lines


def _draw_screen(lines, *, in_place=True):
    buf = []
    if in_place:
        buf.append("\x1b[H")
    for line in lines:
        if in_place:
            buf.append(line + "\x1b[K\n")
        else:
            buf.append(line + "\n")
    if in_place:
        buf.append("\x1b[J")
    sys.stdout.write("".join(buf))
    sys.stdout.flush()


def _load_state(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _save_state(path, state):
    p = Path(path)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, p)


def cmd_render(args):
    state = _load_state(args.state)
    cols, _ = _term_size()
    width = args.width or cols
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii
    lines = render_dashboard(
        state,
        color=color,
        width=width,
        spin_idx=args.spin,
        unicode_blocks=unicode_ok,
        banner=not args.no_banner,
        show_activity=not args.no_activity,
    )
    if args.clear and sys.stdout.isatty():
        sys.stdout.write("\x1b[2J\x1b[H")
    _draw_screen(lines, in_place=bool(args.in_place and sys.stdout.isatty()))
    return 0


def cmd_banner(args):
    state = _load_state(args.state)
    cols, _ = _term_size()
    width = args.width or cols
    color = _color_enabled(args.force_color)
    lines = render_banner_lines(state, color=color, width=width, unicode_blocks=not args.ascii)
    if args.clear and sys.stdout.isatty():
        sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def cmd_update(args):
    state = _load_state(args.state)
    if args.percent is not None:
        state["percent"] = args.percent
    if args.headline is not None:
        state["headline"] = args.headline
    if args.step is not None and 0 <= args.step < len(state.get("steps", [])):
        step = state["steps"][args.step]
        if args.status is not None:
            step["status"] = args.status
        if args.detail is not None:
            step["detail"] = args.detail
        if args.elapsed is not None:
            step["elapsed"] = args.elapsed
    if args.activity is not None:
        clean = _sanitize_activity_line(args.activity)
        if clean:
            act = list(state.get("activity") or [])
            act.append(clean)
            state["activity"] = act[-4:]
    if args.callout_json is not None:
        state["callout"] = json.loads(args.callout_json) if args.callout_json else None
    _save_state(args.state, state)
    if args.draw:
        cols, _ = _term_size()
        lines = render_dashboard(
            state,
            color=_color_enabled(args.force_color),
            width=args.width or cols,
            unicode_blocks=not args.ascii,
            show_activity=not args.no_activity,
        )
        _draw_screen(lines, in_place=bool(args.in_place and sys.stdout.isatty()))
    return 0


def cmd_run(args):
    """Run a shell/executable command cleanly inside the fixed-height live TUI."""
    state = _load_state(args.state)
    step_idx = args.step
    steps = state.get("steps") or []
    step_started = time.monotonic()

    if 0 <= step_idx < len(steps):
        steps[step_idx]["status"] = "running"
        if args.detail:
            steps[step_idx]["detail"] = args.detail
    if args.headline:
        state["headline"] = args.headline
    state["percent"] = args.pct_start
    _save_state(args.state, state)

    raw_log = state.get("log_path")
    if raw_log:
        log_path = Path(raw_log)
    else:
        state_home = os.environ.get("XDG_STATE_HOME", "").strip()
        base_state = Path(state_home) if state_home and Path(state_home).is_absolute() else (Path.home() / ".local/state")
        log_path = base_state / "hearthav-desktop" / "install.log"
    log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    interactive = sys.stdout.isatty() and not args.verbose
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        return 2

    if interactive:
        sys.stdout.write("\x1b[?25l")  # hide cursor during live redraw
        sys.stdout.flush()

    tail = collections.deque(state.get("activity") or [], maxlen=4)
    recent_raw = collections.deque(maxlen=25)
    lines_seen = 0
    spin_idx = 0
    last_draw = 0.0
    returncode = 1
    proc = None
    sel = None
    prev_sigterm = None

    def _on_sigterm(_signum, _frame):
        raise SystemExit(143)

    try:
        prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
        log_fd = os.open(
            log_path,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        with os.fdopen(log_fd, "a", encoding="utf-8", errors="replace") as log_file:
            log_file.write(f"\n=== [{time.strftime('%H:%M:%S')}] Step {step_idx + 1}: {' '.join(cmd)} ===\n")
            log_file.flush()

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                start_new_session=True,
            )
            fd = proc.stdout.fileno()
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            sel = selectors.DefaultSelector()
            sel.register(fd, selectors.EVENT_READ)
            buf = bytearray()

            def _ingest_line(raw_line):
                nonlocal lines_seen
                log_file.write(raw_line + "\n")
                log_file.flush()
                if args.verbose:
                    sys.stdout.write(raw_line + "\n")
                    sys.stdout.flush()
                clean = _sanitize_activity_line(raw_line)
                if clean:
                    lines_seen += 1
                    recent_raw.append(clean)
                    if not tail or tail[-1] != clean:
                        tail.append(clean)
                    # Check if output carries an explicit percentage like "[ 68%]"
                    m = re.match(r"^\[\s*(\d{1,3})%\]\s*(.*)$", clean)
                    if m:
                        sub_pct = max(0, min(100, int(m.group(1))))
                        span = max(0, args.pct_end - args.pct_start)
                        state["percent"] = args.pct_start + int(span * sub_pct / 100.0)
                        if m.group(2):
                            state["headline"] = m.group(2)

            eof = False
            while not eof or proc.poll() is None:
                if not eof:
                    events = sel.select(timeout=0.14)
                    for _key, _mask in events:
                        try:
                            chunk = os.read(fd, 4096)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            eof = True
                            try:
                                sel.unregister(fd)
                            except (KeyError, ValueError):
                                pass
                            break
                        for b in chunk:
                            if b == 10:  # \n
                                _ingest_line(buf.decode("utf-8", "replace"))
                                buf.clear()
                            elif b == 13:  # \r (keep latest overwrite only)
                                if buf:
                                    _ingest_line(buf.decode("utf-8", "replace"))
                                    buf.clear()
                            else:
                                buf.append(b)
                                if len(buf) >= 2048:
                                    _ingest_line(buf.decode("utf-8", "replace"))
                                    buf.clear()
                else:
                    try:
                        proc.wait(timeout=0.14)
                    except subprocess.TimeoutExpired:
                        pass
                now = time.monotonic()
                if interactive and now - last_draw >= 0.14:
                    spin_idx += 1
                    # Smooth asymptotic creep between pct_start and pct_end-1 while running
                    if args.pct_end > args.pct_start:
                        span = args.pct_end - args.pct_start
                        creep = int(span * (1.0 - 1.0 / (1.0 + (now - step_started) / 25.0 + lines_seen / 40.0)))
                        state["percent"] = max(state["percent"], min(args.pct_end - 1, args.pct_start + creep))
                    state["activity"] = list(tail)
                    cols, _ = _term_size()
                    frame = render_dashboard(state, color=color, width=cols, spin_idx=spin_idx, unicode_blocks=unicode_ok)
                    _draw_screen(frame, in_place=True)
                    last_draw = now
            if buf:
                _ingest_line(buf.decode("utf-8", "replace"))
            returncode = proc.wait()
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    proc.kill()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if interactive:
            sys.stdout.write("\x1b[?25h")  # restore cursor
            sys.stdout.flush()

    dur = _fmt_elapsed(time.monotonic() - step_started)
    state["activity"] = list(tail)
    if 0 <= step_idx < len(steps):
        steps[step_idx]["elapsed"] = dur
        if returncode == 0:
            steps[step_idx]["status"] = "ok"
            state["percent"] = max(state.get("percent", 0), args.pct_end)
        elif args.allow_warn:
            steps[step_idx]["status"] = "warn"
            state["percent"] = max(state.get("percent", 0), args.pct_end)
        else:
            steps[step_idx]["status"] = "fail"
            state["callout"] = {
                "title": f"Step {step_idx + 1} stopped (exit {returncode})",
                "tone": "fail",
                "lines": [
                    f"Full log saved at: {log_path}",
                    *list(recent_raw)[-6:],
                ],
            }
    _save_state(args.state, state)

    if interactive:
        cols, _ = _term_size()
        frame = render_dashboard(state, color=color, width=cols, spin_idx=spin_idx, unicode_blocks=unicode_ok)
        _draw_screen(frame, in_place=True)
    elif not args.verbose:
        badge = "OK" if returncode == 0 else ("WARN" if args.allow_warn else "FAIL")
        title = steps[step_idx]["title"] if 0 <= step_idx < len(steps) else "Step"
        sys.stdout.write(f"[{badge:^6}] {title} ({dur})\n")
        sys.stdout.flush()

    return returncode


def _enforce_option_deps(options):
    by_id = {opt["id"]: opt for opt in options}
    def on(key):
        return bool(by_id.get(key, {}).get("enabled")) and bool(by_id.get(key, {}).get("available", True))
    if not on("unified"):
        for k in ("bpf_lsm", "gate"):
            if k in by_id:
                by_id[k]["enabled"] = False
    if not on("watch"):
        for k in ("enhanced", "quarantine", "pause", "immune"):
            if k in by_id:
                by_id[k]["enabled"] = False
    if "offline" in by_id and not on("offline") and "rescue" in by_id:
        by_id["rescue"]["enabled"] = False
    for opt in options:
        if opt.get("mandatory") and opt.get("available", True):
            if not ("offline" in by_id and not on("offline") and opt["id"] == "rescue"):
                opt["enabled"] = True


def render_menu(state, *, color=True, width=104, unicode_blocks=True, notice=""):
    """Render the Neofetch sunburst banner + interactive GUI-parity option toggles + action bar."""
    width = max(72, min(width, 120))
    lines = render_banner_lines(state, color=color, width=width, unicode_blocks=unicode_blocks)
    lines.append("")

    box_w = max(64, width - 4)
    inner_w = box_w - 4
    h_ch = "─" if unicode_blocks else "-"
    tl, tr, bl, br, vl = ("┌", "┐", "└", "┘", "│") if unicode_blocks else ("+", "+", "+", "+", "|")
    installed = bool(state.get("installed"))
    hdr_text = (" Update Options (Recommended Protection Pre-Selected) " if installed else
                " Install Options (Recommended Protection Pre-Selected) ")
    top_fill = max(1, box_w - 2 - len(hdr_text) - 1)
    lines.append(
        "  "
        + _paint(tl + h_ch, INK["frame"], color)
        + _paint(hdr_text, INK["label"], color)
        + _paint(h_ch * top_fill + tr, INK["frame"], color)
    )

    options = state.get("options") or []
    # Two-column layout when wide enough (>= 96 cols) so all 12 GUI options fit cleanly on one screen!
    two_col = width >= 94 and len(options) >= 6
    if two_col:
        half = (len(options) + 1) // 2
        col_w = (inner_w - 3) // 2
        for i in range(half):
            left_opt = options[i]
            right_opt = options[i + half] if (i + half) < len(options) else None

            def fmt_cell(num, opt):
                if opt is None:
                    return " " * col_w
                avail = bool(opt.get("available", True))
                en = bool(opt.get("enabled")) and avail
                mark = "x" if en else ("—" if not avail else " ")
                num_s = f"{num:2d}"
                lbl = _truncate(str(opt.get("label", "")), max(8, col_w - 9))
                raw_len = 2 + 1 + 3 + 1 + len(lbl)
                pad = " " * max(0, col_w - raw_len)
                if not avail:
                    return (
                        _paint(num_s + " ", INK["dim"], color)
                        + _paint(f"[{mark}] ", INK["dim"], color)
                        + _paint(lbl, INK["dim"], color)
                        + pad
                    )
                box_ink = INK["ok"] if en else INK["dim"]
                txt_ink = INK["bright"] if en else INK["text"]
                return (
                    _paint(num_s + " ", INK["label"], color)
                    + _paint("[", INK["frame"], color)
                    + _paint(mark, box_ink, color)
                    + _paint("] ", INK["frame"], color)
                    + _paint(lbl, txt_ink, color)
                    + pad
                )

            left_s = fmt_cell(i + 1, left_opt)
            right_s = fmt_cell(i + half + 1, right_opt)
            rem = inner_w - (col_w * 2 + 3)
            lines.append(
                "  "
                + _paint(vl + " ", INK["frame"], color)
                + left_s
                + _paint(" │ ", INK["frame"], color)
                + right_s
                + (" " * max(0, rem))
                + _paint(" " + vl, INK["frame"], color)
            )
    else:
        for idx, opt in enumerate(options, 1):
            avail = bool(opt.get("available", True))
            en = bool(opt.get("enabled")) and avail
            mark = "x" if en else ("-" if not avail else " ")
            lbl = _truncate(str(opt.get("label", "")), max(10, inner_w - 9))
            raw_len = 2 + 1 + 3 + 1 + len(lbl)
            pad = " " * max(0, inner_w - raw_len)
            box_ink = INK["ok"] if en else INK["dim"]
            txt_ink = INK["bright"] if en else (INK["text"] if avail else INK["dim"])
            lines.append(
                "  "
                + _paint(vl + " ", INK["frame"], color)
                + _paint(f"{idx:2d} ", INK["label"] if avail else INK["dim"], color)
                + _paint("[", INK["frame"], color)
                + _paint(mark, box_ink, color)
                + _paint("] ", INK["frame"], color)
                + _paint(lbl, txt_ink, color)
                + pad
                + _paint(" " + vl, INK["frame"], color)
            )

    lines.append("  " + _paint(bl + (h_ch * (box_w - 2)) + br, INK["frame"], color))
    lines.append("")

    # Action bar
    act_install = "Update" if installed else "Install"
    bar = (
        f"  {_paint('[Enter / I]', INK['ok'], color)} {_paint(act_install, INK['bright'], color)}"
        f"   {_paint('[1-' + str(len(options)) + ']', INK['label'], color)} {_paint('Toggle', INK['text'], color)}"
        f"   {_paint('[A]', INK['label'], color)} {_paint('Max All', INK['text'], color)}"
        f"   {_paint('[U]', INK['warn'], color)} {_paint('Uninstall', INK['text'], color)}"
        f"   {_paint('[P]', INK['fail'], color)} {_paint('Full Purge', INK['text'], color)}"
        f"   {_paint('[Q]', INK['dim'], color)} {_paint('Quit', INK['dim'], color)}"
    )
    lines.append(bar)
    if notice:
        lines.append("  " + _paint(_truncate(notice, width - 4), INK["warn"], color))
    return lines


def _read_tty_line(prompt):
    """Read a line reliably from stdin when it is a TTY, else /dev/tty, so prompts never hang."""
    close_in = False
    if sys.stdin.isatty():
        tty_in = sys.stdin
    else:
        try:
            tty_in = open("/dev/tty", "r", encoding="utf-8", errors="replace")
            close_in = True
        except OSError:
            tty_in = sys.stdin
    try:
        sys.stdout.write(prompt)
        sys.stdout.flush()
        line = tty_in.readline()
        if line == "":
            return None
        return line.strip()
    finally:
        if close_in:
            tty_in.close()


def cmd_menu(args):
    state = _load_state(args.state)
    options = state.get("options") or []
    _enforce_option_deps(options)
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii
    cols, _ = _term_size()
    width = args.width or cols

    if args.render_only:
        lines = render_menu(state, color=color, width=width, unicode_blocks=unicode_ok)
        _draw_screen(lines, in_place=False)
        return 0

    notice = ""
    by_id = {opt["id"]: opt for opt in options}
    while True:
        cols, _ = _term_size()
        width = args.width or cols
        lines = render_menu(state, color=color, width=width, unicode_blocks=unicode_ok, notice=notice)
        if sys.stdout.isatty():
            sys.stdout.write("\x1b[2J\x1b[H")
        _draw_screen(lines, in_place=bool(sys.stdout.isatty()))
        notice = ""
        prompt = "\n  " + _paint(f"Choose [Enter=Install, 1-{len(options)}=Toggle, U=Uninstall, P=Purge, Q=Quit]: ", INK["prompt"], color)
        reply = _read_tty_line(prompt)
        if reply is None:
            result = {"action": "quit"}
            break
        low = reply.lower()
        if low in ("", "i", "install", "y", "yes"):
            result = {"action": "install", "options": {o["id"]: bool(o.get("enabled") and o.get("available", True)) for o in options}}
            break
        if low in ("q", "quit", "exit", "n", "no"):
            result = {"action": "quit"}
            break
        if low in ("a", "all", "max"):
            for opt in options:
                if opt.get("available", True):
                    opt["enabled"] = True
            _enforce_option_deps(options)
            notice = "All available maximum-protection options enabled."
            continue
        if low in ("u", "uninstall", "remove"):
            confirm = _read_tty_line(
                "  " + _paint("Uninstall HearthAV (keeps history & quarantine)? [y/N]: ", INK["warn"], color)
            )
            if confirm and confirm.lower() in ("y", "yes"):
                result = {"action": "uninstall"}
                break
            notice = "Uninstall cancelled."
            continue
        if low in ("p", "purge", "full", "full-uninstall"):
            confirm = _read_tty_line(
                "  " + _paint("Type PURGE to delete HearthAV + ALL history, quarantine & records (Enter cancels): ", INK["fail"], color)
            )
            if confirm and confirm.strip().upper() == "PURGE":
                result = {"action": "purge"}
                break
            notice = "Full uninstall (purge) cancelled."
            continue
        # Parse one or more option numbers (e.g. "2" or "10 11" or "10,11")
        tokens = [t for t in re.split(r"[\s,]+", low) if t]
        if tokens and all(t.isdigit() for t in tokens):
            toggled = []
            for t in tokens:
                idx = int(t) - 1
                if 0 <= idx < len(options):
                    opt = options[idx]
                    if not opt.get("available", True):
                        notice = f"Option {idx + 1} ({opt['label']}) is not available on this system."
                        continue
                    if opt.get("mandatory"):
                        opt["enabled"] = True
                        notice = f"Option {idx + 1} ({opt['label']}) is mandatory on supported systems."
                        continue
                    new_val = not bool(opt.get("enabled"))
                    opt["enabled"] = new_val
                    # Auto-enable prerequisite when user turns on a dependent option
                    if new_val:
                        if opt["id"] in ("bpf_lsm", "gate") and "unified" in by_id and by_id["unified"].get("available", True):
                            by_id["unified"]["enabled"] = True
                        if opt["id"] in ("enhanced", "quarantine", "pause", "immune") and "watch" in by_id and by_id["watch"].get("available", True):
                            by_id["watch"]["enabled"] = True
                        if opt["id"] == "rescue" and "offline" in by_id and by_id["offline"].get("available", True):
                            by_id["offline"]["enabled"] = True
                    toggled.append(f"{idx + 1}:{'ON' if new_val else 'OFF'}")
                else:
                    notice = f"Enter a number between 1 and {len(options)}."
            _enforce_option_deps(options)
            if toggled and not notice:
                notice = "Updated: " + ", ".join(toggled)
            continue
        notice = f"Unrecognized choice '{reply}'. Press Enter to install, 1-{len(options)} to toggle, U, P, or Q."

    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    else:
        sys.stdout.write(json.dumps(result) + "\n")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("render", "banner"):
        p = sub.add_parser(name)
        p.add_argument("--state", required=True)
        p.add_argument("--width", type=int, default=0)
        p.add_argument("--spin", type=int, default=0)
        p.add_argument("--clear", action="store_true")
        p.add_argument("--in-place", action="store_true")
        p.add_argument("--no-banner", action="store_true")
        p.add_argument("--no-activity", action="store_true")
        p.add_argument("--force-color", action="store_true")
        p.add_argument("--ascii", action="store_true")

    pm = sub.add_parser("menu")
    pm.add_argument("--state", required=True)
    pm.add_argument("--out", default="")
    pm.add_argument("--width", type=int, default=0)
    pm.add_argument("--render-only", action="store_true")
    pm.add_argument("--force-color", action="store_true")
    pm.add_argument("--ascii", action="store_true")

    pu = sub.add_parser("update")
    pu.add_argument("--state", required=True)
    pu.add_argument("--step", type=int)
    pu.add_argument("--status", choices=("pending", "running", "ok", "warn", "skip", "fail"))
    pu.add_argument("--detail")
    pu.add_argument("--elapsed")
    pu.add_argument("--percent", type=int)
    pu.add_argument("--headline")
    pu.add_argument("--activity")
    pu.add_argument("--callout-json")
    pu.add_argument("--draw", action="store_true")
    pu.add_argument("--in-place", action="store_true")
    pu.add_argument("--no-activity", action="store_true")
    pu.add_argument("--width", type=int, default=0)
    pu.add_argument("--force-color", action="store_true")
    pu.add_argument("--ascii", action="store_true")

    pr = sub.add_parser("run")
    pr.add_argument("--state", required=True)
    pr.add_argument("--step", type=int, required=True)
    pr.add_argument("--pct-start", type=int, default=0)
    pr.add_argument("--pct-end", type=int, default=100)
    pr.add_argument("--headline", default="")
    pr.add_argument("--detail", default="")
    pr.add_argument("--allow-warn", action="store_true")
    pr.add_argument("--verbose", action="store_true")
    pr.add_argument("--force-color", action="store_true")
    pr.add_argument("--ascii", action="store_true")
    pr.add_argument("command", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    if args.cmd == "render":
        return cmd_render(args)
    if args.cmd == "banner":
        return cmd_banner(args)
    if args.cmd == "menu":
        return cmd_menu(args)
    if args.cmd == "update":
        return cmd_update(args)
    if args.cmd == "run":
        return cmd_run(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
