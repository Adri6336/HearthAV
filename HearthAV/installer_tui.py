#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""HearthAV terminal installer UI — Neofetch sunburst emblem & clean live dashboard.

Inspired by ChessyCiv's NSPartitionMan terminal (`make_nspm_art.py` + `terminal.cpp`):
- Procedural sunburst rays radiating from solid block `HEARTH` lettering with lit top-left
  edges and tapered underlines.
- Neofetch-style side-by-side specification list ending with two 8-color swatch rows.
- Responsive live installation dashboard (`[  OK  ]` / `[ ⠋ 42%]` / `[ ···· ]`) with a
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
import select
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata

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
    return _interactive()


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


def _clean(value, unicode_blocks=True):
    """Only the renderer may emit terminal controls, including in notices and host names."""
    text = ANSI_RE.sub("", str(value))
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    if not unicode_blocks:
        text = text.translate(str.maketrans({"·": "-", "—": "-", "…": "...", "’": "'"}))
        text = text.encode("ascii", "replace").decode()
    return text


def _cells(text):
    """Approximate terminal columns for printable text, before adding colour."""
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.combining(ch) else
               2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _prefix(text, limit):
    used = 0
    for pos, ch in enumerate(text):
        used += _cells(ch)
        if used > limit:
            return text[:pos]
    return text


def _truncate(text, limit, *, tail=False):
    if limit <= 0:
        return ""
    if _cells(text) <= limit:
        return text
    if limit <= 3:
        return _prefix(text, limit)
    if tail:
        return "..." + _prefix(text[::-1], limit - 3)[::-1]
    return _prefix(text, limit - 3) + "..."


def _wrap(text, width):
    """Word wrap notices without losing long package names, URLs or log paths."""
    lines = []
    while text:
        part = _prefix(text, width)
        if not part:  # A wide glyph cannot fit in a single-column terminal.
            lines.append("?")
            text = text[1:]
            continue
        if len(part) < len(text) and text[len(part)] != " " and " " in part:
            part = part.rsplit(" ", 1)[0] or part
        lines.append(part)
        text = text[len(part):].lstrip()
    return lines or [""]


def render_banner_lines(meta, *, color=True, width=100, height=None, unicode_blocks=True):
    """Show the sunburst only when there is room alongside the system details."""
    width = max(1, min(width, 120))
    with_art = width >= 76 and (height is None or height >= ART_HEIGHT)
    budget = width - ART_WIDTH - 3 if with_art else width
    host = _clean(meta.get("host") or "linux", unicode_blocks)
    user = _clean(meta.get("user") or "hearthav", unicode_blocks)
    header = _truncate(f"{user}@{host}", budget)
    rule = "─" if unicode_blocks else "-"
    right = [_paint(header, INK["label"], color),
             _paint(rule * min(_cells(header) + 6, budget), INK["dim"], color)]
    for item in meta.get("specs") or []:
        label = _truncate(_clean(item.get("label", ""), unicode_blocks) + ": ", budget)
        value = _truncate(_clean(item.get("value", ""), unicode_blocks), budget - _cells(label))
        right.append(_paint(label, INK["label"], color)
                     + _paint(value, INK.get(item.get("tone"), INK["text"]), color))
    if not with_art:
        return right[:height]
    if budget >= (24 if color else 31):
        right.extend(["", _render_swatches(False, color), _render_swatches(True, color)])
    text_rows, ink_rows = build_emblem(unicode_blocks=unicode_blocks)
    left = [_render_art_row(t, i, color) for t, i in zip(text_rows, ink_rows)]
    size = max(len(right), len(left))
    left.extend([" " * ART_WIDTH] * (size - len(left)))
    right.extend([""] * (size - len(right)))
    return [f" {art}  {detail}" for art, detail in zip(left, right)][:height]


def _with_banner(state, lines, height, width, color, unicode_blocks):
    if height is not None and (width < 76 or height < len(lines) + ART_HEIGHT + 1):
        # Typical laptop windows have room for release and OS, even without the art.
        if height >= len(lines) + 3:
            info = [_clean(s.get("value", ""), unicode_blocks) for s in state.get("specs", [])
                    if s.get("label") in ("Release", "OS")]
            if info:
                return [_paint(_truncate(s, width), INK["label"], color) for s in info[:2]] + [""] + lines
        return lines
    banner = render_banner_lines(state, color=color, width=width, unicode_blocks=unicode_blocks)
    if height is not None and len(banner) + 1 + len(lines) > height:
        return lines
    return banner + [""] + lines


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


def _step_line(step, width, color, spin_idx, unicode_blocks):
    status = step.get("status", "pending")
    title = _clean(step.get("title", ""), unicode_blocks)
    detail = _clean(step.get("detail", ""), unicode_blocks)
    elapsed = _clean(step.get("elapsed") or "", unicode_blocks)
    tone = {"running": "bright", "fail": "fail", "warn": "warn", "pending": "dim"}.get(status, "text")
    if width < 28:
        tag = {"pending": "-", "running": ">"}.get(status, status.upper())
        return _paint(_truncate(f"{tag} {title}", width), INK[tone], color)
    badge = _status_badge(status, spin_idx, color, unicode_blocks)
    room = width - 11
    suffix = f" ({elapsed})" if elapsed and _cells(title + elapsed) + 3 <= room else ""
    main = _truncate(title, room - _cells(suffix))
    extra = room - _cells(main + suffix)
    if detail and extra >= 10:
        suffix = (" · " if unicode_blocks else " - ") + _truncate(detail, extra - 3) + suffix
    return f"  {badge} " + _paint(main, INK[tone], color) + _paint(suffix, INK["dim"], color)


def _activity_lines(state, room, width, color, unicode_blocks):
    """Shrink the tail before the status, and retain the log file name on narrow screens."""
    if room <= 0:
        return []
    log = _clean(state.get("log_path") or "", unicode_blocks)
    tail = state.get("activity") or []
    footer = []
    if log and (room >= 2 or not tail):
        label = "Full log: " if width >= 45 else "Log: " if width >= 16 else ""
        footer.append(_paint(label + _truncate(log, width - len(label), tail=True), INK["dim"], color))
        room -= 1
    count = min(len(tail), room, 4)
    if not count:
        return footer
    lines = []
    if width >= 32 and room > count:
        rule = "─" if unicode_blocks else "-"
        lines.append(_paint("Live Activity " + rule * (width - 14), INK["label"], color))
    lines.extend(_paint(_truncate(_clean(s, unicode_blocks), width), INK["text"], color)
                 for s in tail[-count:])
    return lines + footer


def render_dashboard(state, *, color=True, width=100, height=None, spin_idx=0, unicode_blocks=True,
                     banner=True, show_activity=True):
    """Fit live updates to the viewport. Final notices may scroll but are never clipped."""
    width = max(1, min(width, 120))
    room = max(1, height) if height is not None else sys.maxsize
    pct = max(0, min(100, int(round(state.get("percent", 0)))))
    headline = _clean(state.get("headline") or "Preparing HearthAV…", unicode_blocks)
    callout = state.get("callout")
    notice = []
    if callout:
        tone = INK.get(callout.get("tone"), INK["warn"])
        for row in _wrap(_clean(callout.get("title", "Notice"), unicode_blocks), width):
            notice.append(_paint(row, tone, color))
        for item in callout.get("lines") or []:
            for row in _wrap(_clean(item, unicode_blocks), width):
                notice.append(_paint(row, INK["text"], color))
    if state.get("setup_warning") and (callout or room > 1):
        warning = "WARNING: " + _clean(state["setup_warning"], unicode_blocks)
        rows = _wrap(warning, width) if callout else [_truncate(warning, width)]
        notice.extend(_paint(row, INK["warn"], color) for row in rows)
    room -= len(notice)
    if width < 30 or room <= 2:
        lines = [_paint(_truncate(f"{pct}% {headline}", width), INK["bright"], color)]
    else:
        started = state.get("started_at")
        elapsed = _fmt_elapsed(time.time() - started) if started else "00:00"
        label = "  Progress  " if width >= 55 else ""
        timer = f"   Elapsed {elapsed}" if width >= 55 else f"  {elapsed}"
        bar = _progress_bar(pct, min(40, width - len(label + timer) - 8), color, unicode_blocks)
        lines = [_paint(label, INK["label"], color) + bar + _paint(f"  {pct:3d}%", INK["bright"], color)
                 + _paint(timer, INK["dim"], color),
                 _paint(_truncate(headline, width), INK["bright"], color)]

    # Choose the most important rows first; keep their original checklist order.
    room -= len(lines)
    steps = state.get("steps") or []
    activity = show_activity and not callout
    reserve = min(2, max(0, room - 1)) if activity and (state.get("activity") or state.get("log_path")) else 0
    slots = max(0, room - reserve)
    priority = {"fail": 0, "running": 1, "warn": 2, "ok": 3, "skip": 4, "pending": 5}

    def rank(i):
        status = steps[i].get("status", "pending")
        return priority.get(status, 6), i if status == "pending" else -i

    order = sorted(range(len(steps)), key=rank)
    for i in sorted(order[:slots]):
        lines.append(_step_line(steps[i], width, color, spin_idx, unicode_blocks))
        room -= 1
    if activity:
        lines.extend(_activity_lines(state, room, width, color, unicode_blocks))
    if notice:
        if height is None or len(lines) + len(notice) < height:
            lines.append("")
        lines.extend(notice)
        if callout and height and len(notice) > height:
            # Keep the outcome visible below a long, scrollable diagnostic.
            title = _clean(callout.get("title", "Notice"), unicode_blocks)
            lines.append(_paint(_truncate(title, width), tone, color))
            if height > 1 and callout.get("tone") == "fail" and callout.get("lines"):
                cause = _clean(callout["lines"][0], unicode_blocks)
                lines.append(_paint(_truncate(cause, width), INK["warn"], color))
    return _with_banner(state, lines, height, width, color, unicode_blocks) if banner else lines


def _sanitize_activity_line(raw):
    """Strip ANSI codes, carriage-return partial loads, and noisy apt/docker spinners."""
    if "\r" in raw:
        parts = [p for p in raw.split("\r") if p.strip()]
        raw = parts[-1] if parts else ""
    text = _clean(raw).strip()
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


def _interactive():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"


def _term_size():
    """Read the live output TTY before consulting possibly stale LINES/COLUMNS."""
    if _interactive():
        try:
            cols, rows = os.get_terminal_size(sys.stdout.fileno())
        except OSError:
            cols, rows = shutil.get_terminal_size(fallback=(102, 36))
        # Leave the right margin and one row free for the cursor or input prompt.
        return max(1, (cols or 102) - 1), max(1, (rows or 36) - 1)
    return shutil.get_terminal_size(fallback=(102, 36)).columns, None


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
    cols, rows = _term_size()
    width = args.width or cols
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii
    lines = render_dashboard(
        state,
        color=color,
        width=width,
        height=rows,
        spin_idx=args.spin,
        unicode_blocks=unicode_ok,
        banner=not args.no_banner,
        show_activity=not args.no_activity,
    )
    if args.clear and _interactive():
        sys.stdout.write("\x1b[2J\x1b[H")
    _draw_screen(lines, in_place=bool(args.in_place and _interactive()))
    return 0


def cmd_banner(args):
    state = _load_state(args.state)
    cols, rows = _term_size()
    width = args.width or cols
    color = _color_enabled(args.force_color)
    lines = render_banner_lines(state, color=color, width=width, height=rows, unicode_blocks=not args.ascii)
    if args.clear and _interactive():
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
    if args.draw and (args.verbose or not _interactive()) and not state.get("callout"):
        message = args.activity or args.headline or args.detail
        if message:
            print(_clean(message, not args.ascii), flush=True)
    elif args.draw:
        cols, rows = _term_size()
        lines = render_dashboard(
            state,
            color=_color_enabled(args.force_color),
            width=args.width or cols,
            height=rows,
            unicode_blocks=not args.ascii,
            show_activity=not args.no_activity,
        )
        _draw_screen(lines, in_place=bool(args.in_place and _interactive() and not args.verbose))
    return 0


def _open_log(path):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                or meta.st_nlink != 1 or meta.st_mode & 0o077):
            raise PermissionError("Installer log must be a private, user-owned regular file")
        return os.fdopen(fd, "a", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise


def cmd_run(args):
    """Run a shell/executable command cleanly inside the responsive dashboard."""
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
    try:
        log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = _open_log(log_path)
    except OSError as exc:
        print(_clean(f"Cannot open private installer log {log_path}: {exc}", not args.ascii), file=sys.stderr)
        return 1
    interactive = _interactive() and not args.verbose
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        log.close()
        return 2

    if interactive:
        sys.stdout.write("\x1b[?25l")  # hide cursor during live redraw
        sys.stdout.flush()

    tail = collections.deque(state.get("activity") or [], maxlen=4)
    recent_raw = collections.deque(maxlen=4)
    first_error = ""
    last_error = ""
    setup_warning = ""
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
        with log as log_file:
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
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
                nonlocal lines_seen, first_error, last_error, setup_warning
                log_file.write(raw_line + "\n")
                log_file.flush()
                if args.verbose:
                    sys.stdout.write(raw_line + "\n")
                    sys.stdout.flush()
                clean = _sanitize_activity_line(raw_line)
                if clean:
                    lines_seen += 1
                    # The actionable APT/compiler error often precedes dozens of hash
                    # details or build messages. Preserve it separately from the tail.
                    if re.match(r"^(?:E: |error\b|fatal\b|Setup stopped\b|dpkg: error)", clean, re.I):
                        first_error = first_error or clean
                        last_error = clean
                    if recent_raw and recent_raw[-1] == "WARNING":
                        # setup_desktop.completion prints one line of protection caveats.
                        setup_warning = clean
                    recent_raw.append(clean)
                    if not tail or tail[-1] != clean:
                        tail.append(clean)
                    # Check if output carries an explicit percentage like "[ 68%]"
                    m = re.match(r"^\[\s*(\d{1,3})%\]\s*(.*)$", clean)
                    if m:
                        sub_pct = max(0, min(100, int(m.group(1))))
                        span = max(0, args.pct_end - args.pct_start)
                        state["percent"] = max(state["percent"], args.pct_start + int(span * sub_pct / 100.0))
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
                    cols, rows = _term_size()
                    frame = render_dashboard(state, color=color, width=cols, height=rows, spin_idx=spin_idx, unicode_blocks=unicode_ok)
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
            if setup_warning:
                state["setup_warning"] = setup_warning
            steps[step_idx]["status"] = "warn" if setup_warning else "ok"
            state["percent"] = max(state.get("percent", 0), args.pct_end)
        elif args.allow_warn:
            steps[step_idx]["status"] = "warn"
            state["percent"] = max(state.get("percent", 0), args.pct_end)
        else:
            steps[step_idx]["status"] = "fail"
            details = [first_error, last_error, recent_raw[-1]] if first_error else recent_raw
            state["callout"] = {
                "title": f"Step {step_idx + 1} stopped (exit {returncode})",
                "tone": "fail",
                "lines": [*dict.fromkeys(details), f"Full log: {log_path}"],
            }
    _save_state(args.state, state)

    if interactive:
        cols, rows = _term_size()
        frame = render_dashboard(state, color=color, width=cols, height=rows, spin_idx=spin_idx, unicode_blocks=unicode_ok)
        _draw_screen(frame, in_place=True)
    elif not args.verbose:
        badge = "WARN" if setup_warning else "OK"
        if returncode:
            badge = "WARN" if args.allow_warn else "FAIL"
        title = steps[step_idx]["title"] if 0 <= step_idx < len(steps) else "Step"
        sys.stdout.write(f"[{badge:^6}] {_clean(title, unicode_ok)} ({dur})\n")
        if badge == "FAIL" and state.get("callout"):
            for line in state["callout"]["lines"]:
                sys.stdout.write(_clean(line, unicode_ok) + "\n")
        if setup_warning:
            sys.stdout.write("WARNING: " + _clean(setup_warning, unicode_ok) + "\n")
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


def _option_rows(options, width, color, unicode_blocks):
    """Keep each label together for paging and use two columns where both fit."""
    labels = [_clean(o.get("label", ""), unicode_blocks) for o in options]
    column = max((_cells(label) for label in labels), default=0) + 7
    two = len(options) >= 6 and 2 * column + 3 <= width
    groups = []
    for index, (opt, label) in enumerate(zip(options, labels), start=1):
        available = opt.get("available", True)
        enabled = opt.get("enabled") and available
        mark = "x" if enabled else " " if available else "-"
        prefix = f"{index:2d} [{mark}] "
        tag = _paint(prefix, INK["ok" if enabled else "dim"], color)
        tone = INK["bright" if enabled else "text" if available else "dim"]
        rows = [_paint(line, tone, color) for line in _wrap(label, width - 7)]
        group = [tag + rows[0]] + [" " * 7 + line for line in rows[1:]]
        if two:
            group[0] += " " * (column - 7 - _cells(label))
        groups.append(group)
    if not two:
        return groups
    half = (len(groups) + 1) // 2
    sep = _paint(" │ " if unicode_blocks else " | ", INK["frame"], color)
    for left, right in zip(groups, groups[half:]):
        left[0] += sep + right[0]
    return groups[:half]


def _too_small(width, height):
    return width < 16 or (height is not None and height < 3)


def render_menu(state, *, color=True, width=104, height=None, unicode_blocks=True, notice="", page=0):
    """Reserve the command hints before sizing the options list, then add artwork if it fits."""
    width = max(1, min(width, 120))
    height = max(1, height) if height is not None else sys.maxsize
    options = state.get("options") or []
    action = "Update" if state.get("installed") else "Install"
    if _too_small(width, height):
        return [_paint(_truncate("Q quit | Resize", width), INK["warn"], color)]

    # Pack whole commands; if the window is very short, put secondary keys on the last page.
    commands = [f"Enter={action}", f"1-{len(options)} Toggle", "A Max All", "U Uninstall", "P Purge", "Q Quit"]
    hints = []
    for cmd in commands:
        if hints and len(hints[-1]) + 2 + len(cmd) <= width:
            hints[-1] += "  " + cmd
        else:
            hints.append(cmd)
    groups = _option_rows(options, width, color, unicode_blocks)
    if len(hints) > height - 4:
        groups.extend([[hint] for hint in hints])
        hints = [f"Enter={action}  Q Quit" if width >= 21 else f"Enter={action} Q"]
    room = height - len(hints) - 1
    notes = []
    if notice:
        text = _clean(notice, unicode_blocks)
        notes = _wrap(text, width)
        if len(notes) >= room:
            notes = [_truncate(text, width)] if room >= 2 else []
        room -= len(notes)
    pages = [[]]
    for rows in groups:
        if pages[-1] and len(pages[-1]) + len(rows) > room:
            pages.append([])
        for row in rows:
            if len(pages[-1]) == room:
                pages.append([])
            pages[-1].append(row)
    index = page % len(pages)
    heading = f"HearthAV  /  {action} Options"
    if len(pages) > 1:
        pager = f"{index + 1}/{len(pages)} < > Pages"
        heading = heading + "   " + pager if len(heading + pager) + 3 <= width else pager
    if notice and not notes:
        heading = _clean(notice, unicode_blocks)
    lines = [_paint(_truncate(heading, width), INK["warn" if notice and not notes else "label"], color)] + pages[index]
    lines.extend(_paint(row, INK["warn"], color) for row in notes)
    if len(lines) + len(hints) < height:
        lines.append("")
    lines.extend(_paint(hint, INK["prompt"], color) for hint in hints)
    return _with_banner(state, lines, height, width, color, unicode_blocks)


def _read_tty_line(prompt, redraw):
    """Wait in canonical mode so the terminal retains typed input over a resize."""
    tty_in = sys.stdin
    if not tty_in.isatty():
        try:
            tty_in = open("/dev/tty", "r", encoding="utf-8", errors="replace")
        except OSError:
            pass
    try:
        last_size = None
        while True:
            size = _term_size()
            if size != last_size:
                redraw(*size)
                sys.stdout.write(prompt)
                sys.stdout.flush()
                last_size = size
            if not _interactive() or not tty_in.isatty() or select.select([tty_in], [], [], 0.2)[0]:
                break
        line = tty_in.readline()
        return line.strip() if line else None
    finally:
        if tty_in is not sys.stdin:
            tty_in.close()


def cmd_menu(args):
    state = _load_state(args.state)
    options = state.get("options") or []
    _enforce_option_deps(options)
    color = _color_enabled(args.force_color)
    unicode_ok = not args.ascii
    page = 0
    notice = ""
    too_small = False

    def draw(cols, rows):
        nonlocal too_small
        width = args.width or cols
        height = None if args.render_only else rows
        too_small = _too_small(width, height)
        lines = render_menu(state, color=color, width=width, height=height, unicode_blocks=unicode_ok,
                            notice=notice, page=page)
        _draw_screen(lines, in_place=_interactive() and not args.render_only)

    if args.render_only:
        draw(*_term_size())
        return 0

    def confirm(message, tone):
        def draw_confirmation(cols, rows):
            width = args.width or cols
            lines = [_paint(line, INK[tone], color) for line in _wrap(message, width)]
            _draw_screen(lines, in_place=_interactive())

        return _read_tty_line(_paint("> ", INK[tone], color), draw_confirmation)

    by_id = {opt["id"]: opt for opt in options}
    while True:
        reply = _read_tty_line(_paint("> ", INK["prompt"], color), draw)
        notice = ""
        if reply is None:
            result = {"action": "quit"}
            break
        low = reply.lower()
        if low in ("q", "quit", "exit", "n", "no"):
            result = {"action": "quit"}
            break
        if too_small:
            continue
        if low in (">", "next", "<", "prev"):
            page += 1 if low in (">", "next") else -1
            continue
        if low in ("", "i", "install", "y", "yes"):
            result = {"action": "install", "options": {o["id"]: bool(o.get("enabled") and o.get("available", True)) for o in options}}
            break
        if low in ("a", "all", "max"):
            for opt in options:
                if opt.get("available", True):
                    opt["enabled"] = True
            _enforce_option_deps(options)
            notice = "All available maximum-protection options enabled."
            continue
        if low in ("u", "uninstall", "remove"):
            answer = confirm("Uninstall HearthAV (keeps history & quarantine)? [y/N]", "warn")
            if answer and answer.lower() in ("y", "yes"):
                result = {"action": "uninstall"}
                break
            notice = "Uninstall cancelled."
            continue
        if low in ("p", "purge", "full", "full-uninstall"):
            answer = confirm("Delete HearthAV and ALL history, quarantine & records? "
                             "Type PURGE to confirm. Enter cancels.", "fail")
            if answer and answer.upper() == "PURGE":
                result = {"action": "purge"}
                break
            notice = "Full uninstall (purge) cancelled."
            continue
        # Parse one or more option numbers (e.g. "2" or "10 11" or "10,11")
        tokens = [t for t in re.split(r"[\s,]+", low) if t]
        if tokens and all(t.isdecimal() and len(t) <= 4 for t in tokens):
            toggled = []
            for t in tokens:
                idx = int(t) - 1
                if 0 <= idx < len(options):
                    opt = options[idx]
                    if not opt.get("available", True):
                        notice = f"{idx + 1} unavailable: {opt['label']}"
                        continue
                    if opt.get("mandatory"):
                        opt["enabled"] = True
                        notice = f"{idx + 1} required: {opt['label']}"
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
    pu.add_argument("--verbose", action="store_true")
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
