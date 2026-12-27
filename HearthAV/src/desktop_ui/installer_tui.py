#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""HearthAV source installer. A terminal counterpart to the GTK setup wizard."""
import argparse
import collections
from contextlib import redirect_stdout, suppress
import fcntl
import json
import os
from pathlib import Path
import re
import select
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unicodedata

_TUI_DIR = str(Path(__file__).resolve().parent)
if _TUI_DIR not in sys.path:
    sys.path.insert(0, _TUI_DIR)
import installer_tui_compositor as _comp  # noqa: E402
import installer_tui_term as _term  # noqa: E402
import installer_tui_wm as _wm  # noqa: E402

MAX_SESSION_MSG = 65536
_SIGWINCH_COALESCE_S = 0.016

# Match alloy.STYLE without importing GTK before the dependencies are installed.
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
SPINNER = ("◐", "◓", "◑", "◒")
ANSI_RE = _term._CTRL_SEQ_RE


def _fg(rgb, tier="truecolor"):
    return _term.fg_seq(rgb, tier)


def _bg(rgb, tier="truecolor"):
    return _term.bg_seq(rgb, tier)


def _make_theme(tier="truecolor"):
    """Build palette styles adapted to TrueColor, 256-color, 16-color, mono, or none."""
    if tier == "mono":
        ink = {
            "text": "", "dim": "\x1b[2m", "frame": "",
            "bright": BOLD, "label": BOLD, "ok": BOLD, "warn": BOLD, "fail": BOLD, "prompt": BOLD,
        }
        return {
            "ink": ink, "paper": "", "slate": "\x1b[7m", "chrome": "\x1b[7m",
            "copper": BOLD, "log": "", "metal": "", "header_bg": ("", "", ""),
            "rail": "\x1b[2m", "highlight": BOLD, "note_bg": "", "dots": "\x1b[2m",
            "bar_on": "\x1b[7m", "bar_off": "", "edge_bg": "",
        }
    ink = {
        "text": _fg(0x2f2b37, tier), "dim": _fg(0x665962, tier), "frame": _fg(0x544a54, tier),
        "bright": BOLD + _fg(0x302738, tier), "label": BOLD + _fg(0xa84814, tier),
        "ok": BOLD + _fg(0x245839, tier), "warn": BOLD + _fg(0x86420d, tier),
        "fail": BOLD + _fg(0x9e281a, tier), "prompt": BOLD + _fg(0xff9858, tier),
    }
    return {
        "ink": ink,
        "paper": _bg(0xfffaf4, tier) + ink["text"],
        "slate": _bg(0x383541, tier) + _fg(0xffffff, tier),
        "chrome": _bg(0xdfdad6, tier) + ink["text"],
        "copper": _fg(0xa84814, tier),
        "log": _bg(0x18151f, tier) + _fg(0xf4e8dc, tier),
        "metal": _bg(0xf5dcc7, tier) + _fg(0xe3c3ab, tier),
        "header_bg": (
            _bg(0xfffdfb, tier) + ink["text"],
            _bg(0xf5f2ef, tier) + ink["text"],
            _bg(0xdfdad6, tier) + ink["text"],
        ),
        "rail": _bg(0x383541, tier) + _fg(0x99929f, tier),
        "highlight": _bg(0xf8ecdf, tier) + _fg(0xa84814, tier) + BOLD,
        "note_bg": _bg(0xf5eadd, tier),
        "dots": _fg(0xbeb5be, tier),
        "bar_on": _bg(0xa84814, tier),
        "bar_off": _bg(0xe6dfd9, tier),
        "edge_bg": _bg(0xf5dcc7, tier) + ink["frame"],
    }


_DEFAULT_THEME = _make_theme("truecolor")
INK = _DEFAULT_THEME["ink"]
PAPER = _DEFAULT_THEME["paper"]
SLATE = _DEFAULT_THEME["slate"]
CHROME = _DEFAULT_THEME["chrome"]
COPPER = _DEFAULT_THEME["copper"]
LOG = _DEFAULT_THEME["log"]
FOIL = 0xf5dcc7
MAX_WIDTH = 120

# Two pixels per cell. The medallion and small header shield use the same
# steel rim, coal centre, flame and orbital glints as system/hearthav.svg.
_PIXELS = {
    " ": FOIL, ".": 0x302938, "o": 0x514455, "+": 0xf4b891, "S": 0xc2bcca,
    "W": 0xfffbfa, "C": 0x311d32, "L": 0xff5421, "E": 0xffb338, "Y": 0xffec95,
}
_SHIELD = (
    "       .........       ",
    "     ..ooooooooo..     ",
    "   ..oooooWWWooooo..   ",
    "  ..o+oWWWWWWWWWooo..  ",
    "  .ooWWWWCCCCCWWWW++.  ",
    " .oooWSCCCCECCCCSWoo+. ",
    " .oooWSCCCCEECCCSWoo+. ",
    ".ooooWSCCCCEEECSSW++oo.",
    ".ooooSSCCCEEEECSSW+ooo.",
    ".ooooSSCECEEEECCSSoooo.",
    ".ooooSSCEEEEELCESSoooo.",
    ".ooo+SSCLLLYLLLESSoooo.",
    ".oo++oSCLLLYYLLCSooooo.",
    " .+oooSSCLYYYLCSSoooo. ",
    " .+ooooSSCCWCCSSooooo. ",
    "  .++oooWWCCCWWooooo.  ",
    "  ..o++++oWWWoooooo..  ",
    "   ..ooooooooooooo..   ",
    "     .............     ",
    "       .........       ",
)
_MARK = ("  SSS  ", "SSCCCSS", "SCCECCS", "SCEELCS", " SLYLS ", "  SSS  ")
ART_WIDTH, ART_HEIGHT = len(_SHIELD[0]), len(_SHIELD) // 2


def build_emblem(*, unicode_blocks=True, pixels=_SHIELD):
    """Return a fixed-aspect shield and the top/bottom ink of each cell."""
    rows, inks = [], []
    for top, bottom in zip(pixels[::2], pixels[1::2]):
        row, ink = [], []
        for a, b in zip(top, bottom):
            # Keep the outline and the flame distinct without background colour.
            mask = (2 if a in "SWLEY" else 0) + (1 if b in "SWLEY" else 0)
            row.append((" ▄▀█" if unicode_blocks else " .^#")[mask])
            ink.append(a if a == b else a + b)
        rows.append("".join(row))
        inks.append(ink)
    return rows, inks


def _color_enabled(force_color=False):
    caps = _term.detect_terminal_caps(is_tty=_interactive(), force_color=force_color)
    return caps.color_tier != "none"


def _resolve_caps(*, force_color=False, force_ascii=False):
    return _term.detect_terminal_caps(is_tty=_interactive(), force_color=force_color, force_ascii=force_ascii)


def _paint(text, style, color):
    if not color or not style:
        return text
    return f"{style}{text}{RESET}"


def _clean(value, unicode_blocks=True):
    """Only the renderer may emit terminal controls, including in notices and host names."""
    return _term.sanitize_terminal_text(value, unicode_ok=unicode_blocks, max_len=4096)


def _cells(text):
    """Approximate terminal columns for printable text, before adding colour."""
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.category(ch) in ("Mn", "Me") else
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
        # Keep complete base+combining clusters from the end so "..." never inherits an orphan Mn/Me mark.
        rem = limit - 3
        clusters = []
        for ch in text:
            if clusters and unicodedata.category(ch) in ("Mn", "Me"):
                clusters[-1] += ch
            else:
                clusters.append(ch)
        kept = []
        used = 0
        for cl in reversed(clusters):
            w = _cells(cl)
            if used + w > rem:
                break
            kept.append(cl)
            used += w
        suffix = "".join(reversed(kept))
        while suffix and unicodedata.category(suffix[0]) in ("Mn", "Me"):
            suffix = suffix[1:]
        return "..." + suffix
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


def _length(line):
    return _cells(ANSI_RE.sub("", line))


def _band(line, width, style, color):
    """Pad by display cells, restoring the background after each nested span."""
    padded = line + " " * (width - _length(line))
    return _paint(padded.replace(RESET, RESET + style), style, color)


def _art(pixels, color, unicode_blocks, background, tier="truecolor"):
    rows, inks = build_emblem(unicode_blocks=unicode_blocks, pixels=pixels)
    theme = _make_theme(tier)
    if not color or not unicode_blocks or tier in ("mono", "none"):
        return [_paint(row, theme["ink"]["bright"], color) for row in rows]
    palette = {**_PIXELS, " ": background}
    art = []
    for ink in inks:
        line = []
        last = None
        for cell in ink:
            if cell != last:
                line.append(_fg(palette[cell[0]], tier) + _bg(palette[cell[-1]], tier))
                last = cell
            line.append("▀" if len(cell) == 2 else " ")
        art.append("".join(line) + RESET)
    return art


class _Window:
    """Reserve the chrome once so every page wraps to the same paper edges."""

    def __init__(self, state, width, height, color, unicode_blocks, banner=True, color_tier=None):
        self.state = state
        self.width = max(1, min(width, MAX_WIDTH))
        self.height = max(1, height) if height is not None else sys.maxsize
        self.framed = banner and self.width >= 54 and self.height >= 14
        resolved_tier = color_tier if color_tier is not None else ("truecolor" if color else "none")
        self.tier = resolved_tier if (color and self.framed) else "none"
        self.color = color and self.framed and self.tier != "none"
        self.theme = _make_theme(self.tier if self.color else "none")
        self.unicode = unicode_blocks
        self.side = self.framed and self.width >= 79 and self.height >= 18
        # Four masthead rows, a caption and a bottom border. The side artwork
        # never stretches; collapse it before taking space from the controls.
        self.left = ART_WIDTH + 2 if self.side else 1
        self.inner = self.width - self.left - 5 if self.framed else self.width
        self.room = self.height - 6 if self.framed else self.height

    def clean(self, text):
        return _clean(text, self.unicode)

    def text(self, text, tone="text"):
        ink = self.theme["ink"]
        return _paint(_truncate(self.clean(text), self.inner), ink.get(tone, ink["text"]), self.color)

    def _header(self):
        w = self.width
        t = self.theme
        ink = t["ink"]
        version = self.clean(self.state.get("version", ""))
        machine = self.clean(f"{self.state.get('user') or 'hearthav'}@{self.state.get('host') or 'linux'}")
        brand = _paint("HEARTHAV", ink["bright"], self.color)
        edition = "Ar Lorg Dóchais" if self.unicode else "Ar Lorg Dochais"
        divider = "│" if self.unicode else "|"
        product = _paint("  Setup", ink["bright"], self.color)
        mark = _art(_MARK, self.color, self.unicode, 0xf5f2ef, self.tier)
        rows = []
        for i, (label, value) in enumerate(((brand, version), ("", ""), (edition, machine))):
            label += " " * (17 - _length(label)) + divider
            if i == 1:
                label += product
            space = w - _length(label) - 12
            value = _truncate(value, space - 2)
            gap = " " * (space - _cells(value))
            line = " " + mark[i] + "  " + label + gap + _paint(value, ink["dim"], self.color)
            rows.append(_band(line, w, t["header_bg"][i], self.color))
        dots = "·" if self.unicode else "."
        rail = "  " + dots * 10
        count = min(6, (w - 12) // 9)
        rail += ("/////".rjust((w - 14) // count)) * count
        rows.append(_band(rail, w, t["rail"], self.color))
        return rows

    def render(self, section, body, footer=()):
        """Join the masthead, centred shield, paper and command strip."""
        if not self.framed:
            return body + list(footer)
        lines = self._header()
        t = self.theme
        ink = t["ink"]
        w = self.inner
        free = max(0, self.room - len(footer) - len(body))
        # Use spare rows to frame the paper, never to push controls off screen.
        gutter = free >= 2
        if gutter:
            free -= 2
        padding = min(2, free)
        body = [""] * (padding // 2) + body + [""] * (padding - padding // 2)
        if self.side:
            body += [""] * min(max(0, ART_HEIGHT - len(body) - 2), free - padding)
        frame = _paint("│" if self.unicode else "|", ink["frame"], self.color)
        caption = _paint(" / ", ink["prompt"], self.color) + section
        dots = _paint(("·" if self.unicode else ".") * 7 + " ", t["dots"], self.color)
        panel = [_band(caption + " " * (w - 4 - _length(caption)) + dots, w + 4, t["slate"], self.color)]
        for row in body:
            row = frame + " " + row + " " * (w + 1 - _length(row)) + frame
            panel.append(_band(row, w + 4, t["paper"], self.color))
        edge = ("└" + "─" * (w + 2) + "┘") if self.unicode else "+" + "-" * (w + 2) + "+"
        panel.append(_paint(edge, t["edge_bg"], self.color))

        logo = _art(_SHIELD, self.color, self.unicode, FOIL, self.tier) if self.side else []
        offset = (len(panel) - len(logo)) // 2
        metal = t["metal"]
        if gutter:
            lines.append(_band("", self.width, metal, self.color))
        for i, row in enumerate(panel):
            if 0 <= i - offset < len(logo):
                margin = " " + logo[i - offset]
            else:
                margin = ""
                if self.side and self.color:
                    margin = (" " * (9 - i % 10) + "/" + " " * 9 + "/")
            lines.append(_band(margin, self.left, metal, self.color) + row + _paint(" ", metal, self.color))
        if gutter:
            lines.append(_band("", self.width, metal, self.color))
        for row in footer:
            lines.append(_band(row, self.width, t["chrome"], self.color))
        return lines


def render_banner_lines(meta, *, color=True, width=100, height=None, unicode_blocks=True, color_tier=None):
    """Render the standalone system summary with the same shell as setup."""
    window = _Window(meta, width, height, color, unicode_blocks, color_tier=color_tier)
    specs = meta.get("specs") or []
    body = []
    if not window.framed:
        body.append(window.text(f"{meta.get('user') or 'hearthav'}@{meta.get('host') or 'linux'}"))
    for item in specs:
        label = window.clean(item.get("label", ""))
        value = window.clean(item.get("value", ""))
        body.append(window.text(label + " " * max(1, 11 - _cells(label)) + value, item.get("tone")))
    return window.render("SYSTEM", body[:window.room])


def _fmt_elapsed(seconds):
    sec = max(0, int(seconds))
    return f"{sec // 60:02d}:{sec % 60:02d}"


def _progress_bar(pct, width, color, unicode_blocks, theme=None):
    t = _DEFAULT_THEME if theme is None else theme
    track = width if color and unicode_blocks else width - 2
    filled = round(track * pct / 100)
    empty = track - filled
    if color and unicode_blocks and t["bar_on"] and t["bar_off"]:
        return _paint(" " * filled, t["bar_on"], True) + _paint(" " * empty, t["bar_off"], True)
    on, off = ("█", "░") if unicode_blocks else ("#", "-")
    return "[" + _paint(on * filled, t["copper"], color) + off * empty + "]"


def _step_line(step, width, color, spin_idx, unicode_blocks, theme=None):
    ink_map = (_DEFAULT_THEME if theme is None else theme)["ink"]
    status = step.get("status", "pending")
    title = _clean(step.get("title", ""), unicode_blocks)
    detail = _clean(step.get("detail", ""), unicode_blocks)
    elapsed = _clean(step.get("elapsed") or "", unicode_blocks)
    tone = {"running": "bright", "fail": "fail", "warn": "warn", "pending": "dim"}.get(status, "text")
    if width < 28:
        tag = {"pending": "-", "running": ">"}.get(status, status.upper())
        return _paint(_truncate(f"{tag} {title}", width), ink_map[tone], color)
    spin = SPINNER[spin_idx % 4] if unicode_blocks else "|/-\\"[spin_idx % 4]
    label, ink = {
        "ok": ("OK", "ok"), "warn": ("WARN", "warn"), "fail": ("FAIL", "fail"),
        "running": (spin, "label"), "skip": ("SKIP", "dim")
    }.get(status, ("...", "dim"))
    badge = _paint(f"[{label:^6}] ", ink_map[ink], color)
    room = width - 9
    suffix = "  " + elapsed if elapsed and _cells(title + elapsed) + 2 <= room else ""
    room -= _cells(suffix)
    main = _truncate(title, room)
    extra = room - _cells(main)
    note = ""
    if detail and _cells(detail) + 2 <= extra:
        note = "  " + detail
    if suffix:
        note += " " * (extra - _cells(note)) + suffix
    return badge + _paint(main, ink_map[tone], color) + _paint(note, ink_map["dim"], color)


def _activity_lines(state, room, width, color, unicode_blocks, theme=None):
    """Shrink the tail before the status; retain the file name on narrow screens."""
    if room <= 0:
        return []
    t = _DEFAULT_THEME if theme is None else theme
    ink_map = t["ink"]
    log = _clean(state.get("log_path") or "", unicode_blocks)
    tail = state.get("activity") or []
    footer = []
    if log and (room >= 2 or not tail):
        label = "Full log: " if width >= 45 else "Log: " if width >= 16 else ""
        footer.append(_paint(label + _truncate(log, width - len(label), tail=True), ink_map["dim"], color))
        room -= 1
    count = min(len(tail), room, 4)
    if not count and not color:
        return footer
    lines = []
    if width >= 32 and room > count:
        lines.append(_paint("LIVE INSTALLER OUTPUT", ink_map["dim"] + BOLD, color))
    inset = " " if width >= 32 else ""
    for item in tail[len(tail) - count:]:
        row = inset + _truncate(_clean(item, unicode_blocks), width - 2 * len(inset))
        lines.append(_band(row, width, t["log"], color))
    # Keep the log and buttons stationary while the first messages arrive.
    if color:
        lines.extend([_band("", width, t["log"], color)] * min(4 - count, room - len(lines)))
    return lines + footer


def _result(window, state):
    """Let long final notices scroll in plain text, including the complete log path."""
    callout = state["callout"]
    tone = callout.get("tone", "warn")
    preview = state.get("mode") == "preview"
    if preview:
        section = "PREVIEW"
    elif tone == "fail":
        section = "ERROR"
    elif tone == "warn" or state.get("setup_warning"):
        section = "CHECK STATUS"
    else:
        section = "COMPLETE"
    title = window.clean(callout.get("title", "Notice"))
    messages = [(title, tone)]
    if preview:
        for item in state.get("specs", []):
            messages.append((window.clean(f"{item['label']:<9} {item['value']}"), item.get("tone")))
    messages.extend((window.clean(line), "text") for line in callout.get("lines") or [])
    if state.get("setup_warning"):
        messages.append(("WARNING: " + window.clean(state["setup_warning"]), "warn"))
    footer = []
    if (window.framed and messages[-1][0].startswith("Full log: ")
            and _cells(messages[-1][0]) <= window.width - 2):
        footer = [" " + messages[-1][0]]
    content = messages[:-1] if footer else messages
    rows = [window.text(row, ink) for message, ink in content for row in _wrap(message, window.inner)]
    if window.framed and len(rows) + len(footer) <= window.room:
        if len(rows) + len(footer) < window.room:
            rows.insert(len(_wrap(title, window.inner)), "")
        return window.render(section, rows, footer)
    rows = [row for message, _ in messages for row in _wrap(message, window.width)]
    if len(rows) > window.height:
        rows.append(_truncate(title, window.width))
        if window.height > 1 and tone == "fail" and callout.get("lines"):
            rows.append(_truncate(window.clean(callout["lines"][0]), window.width))
    return rows


def render_dashboard(state, *, color=True, width=100, height=None, spin_idx=0, unicode_blocks=True,
                     banner=True, show_activity=True, color_tier=None):
    """Fit the active step, progress and live output to the current viewport."""
    window = _Window(state, width, height, color, unicode_blocks, banner, color_tier=color_tier)
    if state.get("callout"):
        return _result(window, state)

    width, room, color = window.inner, window.room, window.color
    theme = window.theme
    ink = theme["ink"]
    pct = max(0, min(100, int(round(state.get("percent", 0)))))
    headline = window.clean(state.get("headline") or "Preparing HearthAV…")
    lines = []
    footer = []
    if window.framed:
        title = {"uninstall": "Removing HearthAV", "purge": "Removing HearthAV and all records",
                 "install-rescue": "Setting up HearthAV Rescue"}.get(state.get("mode"), "Setting up HearthAV")
        lines.append(window.text(title, "bright"))
        if show_activity:
            footer = ["[ Ctrl+C Cancel ] ".rjust(window.width)]
    if width < 30 or room <= 2:
        lines.append(window.text(f"{pct}% {headline}", "bright"))
    else:
        started = state.get("started_at")
        elapsed = _fmt_elapsed(time.time() - started) if started else "00:00"
        timer = f"    Elapsed {elapsed}" if width >= 55 else f"  {elapsed}"
        bar = _progress_bar(pct, width - 6 - len(timer), color, unicode_blocks, theme=theme)
        lines.append(window.text(headline))
        lines.append(bar + _paint(f"  {pct:3d}%", ink["bright"], color) + _paint(timer, ink["dim"], color))

    room -= len(lines) + len(footer)
    if state.get("setup_warning") and room > 0:
        lines.append(window.text("WARNING: " + state["setup_warning"], "warn"))
        room -= 1
    # Choose the most important rows first; keep their original checklist order.
    steps = state.get("steps") or []
    reserve = min(2, max(0, room - 1)) if show_activity and (state.get("activity") or state.get("log_path")) else 0
    slots = max(0, room - reserve)
    priority = {"fail": 0, "running": 1, "warn": 2, "ok": 3, "skip": 4, "pending": 5}

    def rank(i):
        status = steps[i].get("status", "pending")
        return priority.get(status, 6), i if status == "pending" else -i

    order = sorted(range(len(steps)), key=rank)
    for i in sorted(order[:slots]):
        lines.append(_step_line(steps[i], width, color, spin_idx, unicode_blocks, theme=theme))
        room -= 1
    if show_activity:
        if room > 6 and (window.framed or state.get("activity")):
            lines.append("")
            room -= 1
        lines.extend(_activity_lines(state, room, width, color, unicode_blocks, theme=theme))
    return window.render("PROGRESS", lines, footer)


def _sanitize_activity_line(raw):
    """Strip ANSI codes, carriage-return partial loads, and noisy apt/docker spinners."""
    if "\r" in raw:
        parts = [_clean(p).strip() for p in raw.split("\r") if _clean(p).strip()]
        # Never allow a trailing progress overwrite to mask an actionable error earlier on the line.
        err_parts = [p for p in parts if re.match(r"^(?:sudo: |E: |error\b|fatal\b|Setup stopped\b|dpkg: error)", p, re.I)]
        text = err_parts[-1] if err_parts else (parts[-1] if parts else "")
    else:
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
    return bool(sys.stdout.isatty() and (os.environ.get("TERM") or "").strip().lower() not in ("", "dumb"))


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


def _viewport_width(requested, cols):
    if requested and (not _interactive() or requested < cols):
        return max(1, requested)
    return cols


def _draw_screen(lines, *, in_place=True):
    if in_place:
        # Keep the right margin clear and restart each row at column one even
        # on terminals without automatic CR on LF. Erase remnants after shrink.
        cols, _ = _term_size()
        indent = " " * max(0, (cols - MAX_WIDTH) // 2)
        frame = "".join(indent + line + "\x1b[K\r\n" for line in lines)
        sys.stdout.write("\x1b[H" + frame + "\x1b[J")
    else:
        sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def _load_state(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _save_state(path, state):
    """Crash-consistent atomic state commit: mkstemp + fsync(file) + replace + fsync(dir)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(state, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        os.replace(tmp_path, p)
        dir_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0)
        with suppress(OSError):
            dfd = os.open(p.parent, dir_flags)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _probe_caps_once(args, state_path=None):
    """Detect and optionally DA1-probe TTY caps with private 0600 tui-caps.json caching."""
    caps = _resolve_caps(force_color=getattr(args, "force_color", False), force_ascii=getattr(args, "ascii", False))
    if caps.interactive and caps.color_tier not in ("none", "mono") and not getattr(args, "ascii", False):
        p = Path(state_path).parent if state_path else None
        cache = (p / "tui-caps.json") if (p and p.is_dir() and not p.is_symlink()) else None
        caps = _term.probe_terminal_caps(caps, cache_path=cache)
    return caps


def _use_luna_xp(args, caps):
    return (getattr(args, "theme", "xp") == "xp" and caps.color_tier != "none"
            and not getattr(args, "ascii", False) and _interactive())


def _read_power_policy():
    """Return `(on_ac, draw_interval_s)` safely without hard dependency on setup_platform."""
    with suppress(Exception):
        sd = str(Path(__file__).resolve().parents[1] / "setup")
        if os.path.isdir(sd) and sd not in sys.path:
            sys.path.append(sd)
        import setup_platform
        pwr = setup_platform.read_power_supply_state()
        if not pwr.get("on_ac", True):
            return False, (0.85 if pwr.get("capacity_pct", 100) >= 25 else 1.5)
    return True, 0.25


def _full_term_size():
    if _interactive():
        with suppress(OSError):
            c, r = os.get_terminal_size(sys.stdout.fileno())
            return max(1, c or 102), max(1, r or 36)
    sz = shutil.get_terminal_size(fallback=(102, 36))
    return max(1, sz.columns), max(1, sz.lines)


def _paint_and_write_luna(view, caps, *, front=None, rect=None, modal=None, focused=True,
                          on_ac=True, spin_idx=0, fd_out=None):
    cols, rows = _full_term_size()
    grid = _comp.CellGrid(cols, rows)
    hits = _comp.paint_luna_frame(grid, view, caps=caps, focused=focused, on_ac=on_ac,
                                  spin_idx=spin_idx, rect=rect, modal=modal)
    payload = _comp.diff_frames(front, grid, tier=caps.render_tier or caps.color_tier,
                                sync_output=bool(getattr(caps, "sync_output", False)))
    _comp.write_frame(sys.stdout.fileno() if fd_out is None else fd_out, payload)
    return grid, hits


def _coalesce_winch(winch):
    """Drain SIGWINCH burst for 16 ms so rapid resizes reflow in a single crisp frame."""
    winch.drain()
    deadline = time.monotonic() + _SIGWINCH_COALESCE_S
    while winch.fd >= 0 and (rem := deadline - time.monotonic()) > 0:
        try:
            r, _, _ = select.select([winch.fd], [], [], rem)
        except InterruptedError:
            winch.drain()
            continue
        if not r:
            break
        winch.drain()


def cmd_render(args):
    state, (cols, rows) = _load_state(args.state), _term_size()
    caps = _probe_caps_once(args, args.state)
    if args.clear and _interactive():
        sys.stdout.write("\x1b[2J\x1b[H")
    if _use_luna_xp(args, caps) and args.in_place and not args.no_banner:
        on_ac, _ = _read_power_policy()
        sys.stdout.flush()
        _paint_and_write_luna({**state, "mode": state.get("mode", "install"),
                               "activity": [] if args.no_activity else (state.get("activity") or [])},
                              caps, on_ac=on_ac, spin_idx=args.spin)
        return 0
    lines = render_dashboard(state, color=caps.color_tier != "none", color_tier=caps.color_tier,
                             width=_viewport_width(args.width, cols), height=rows, spin_idx=args.spin,
                             unicode_blocks=caps.unicode_ok, banner=not args.no_banner,
                             show_activity=not args.no_activity)
    _draw_screen(lines, in_place=bool(args.in_place and _interactive()))
    return 0


def cmd_banner(args):
    state, (cols, rows) = _load_state(args.state), _term_size()
    caps = _probe_caps_once(args, args.state)
    lines = render_banner_lines(state, color=caps.color_tier != "none", color_tier=caps.color_tier,
                                width=_viewport_width(args.width, cols), height=rows, unicode_blocks=caps.unicode_ok)
    if args.clear and _interactive():
        sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def _trigger_install_chime():
    """Play the installer-only Orbit chime in a detached helper once the 100% screen is drawn."""
    if os.geteuid() == 0:
        return
    here = Path(__file__).resolve().parent
    root = here.parents[1] if here.parent.name == "src" and (here.parents[1] / "hearthav").is_file() else here
    code = ("import pathlib, sys; r = pathlib.Path(sys.argv[1]); sys.path.insert(0, str(r)); "
            "(sys.path.insert(0, str(r / 'src' / 'desktop_ui')) if (r / 'src' / 'desktop_ui').is_dir() else None); "
            "import voices; voices.play('install-ready')")
    with suppress(OSError):
        subprocess.Popen(
            [sys.executable, "-IB", "-c", code, str(root)],
            cwd="/",
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def _apply_state_update(state, args):
    if getattr(args, "percent", None) is not None:
        state["percent"] = args.percent
    if getattr(args, "headline", None) is not None:
        state["headline"] = args.headline
    step_i = getattr(args, "step", None)
    if step_i is not None and 0 <= step_i < len(state.get("steps", [])):
        step = state["steps"][step_i]
        for k in ("status", "detail", "elapsed"):
            v = getattr(args, k, None)
            if v is not None:
                step[k] = v
    act_line = getattr(args, "activity", None)
    if act_line is not None:
        clean = _sanitize_activity_line(act_line)
        if clean:
            state["activity"] = (list(state.get("activity") or []) + [clean])[-4:]
    cjson = getattr(args, "callout_json", None)
    if cjson is not None:
        state["callout"] = json.loads(cjson) if cjson else None
    return state


def cmd_update(args):
    state = _apply_state_update(_load_state(args.state), args)
    _save_state(args.state, state)
    if args.draw and (args.verbose or not _interactive()) and not state.get("callout"):
        message = args.activity or args.headline or args.detail
        if message:
            print(_clean(message, not args.ascii), flush=True)
    elif args.draw:
        caps = _probe_caps_once(args, args.state)
        if _use_luna_xp(args, caps) and args.in_place and not args.verbose and not state.get("callout"):
            on_ac, _ = _read_power_policy()
            view = {**state, "mode": state.get("mode", "install"), "activity": [] if args.no_activity else (state.get("activity") or [])}
            _paint_and_write_luna(view, caps, on_ac=on_ac)
        else:
            cols, rows = _term_size()
            lines = render_dashboard(
                state,
                color=caps.color_tier != "none",
                color_tier=caps.color_tier,
                width=_viewport_width(args.width, cols),
                height=rows,
                unicode_blocks=caps.unicode_ok,
                show_activity=not args.no_activity,
            )
            _draw_screen(lines, in_place=bool(args.in_place and _interactive() and not args.verbose))
    if args.draw and getattr(args, "play_chime", False):
        _trigger_install_chime()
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


def _reap_child_proc(proc, stopping):
    """Terminate and drain a running child process group safely during teardown."""
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        proc.terminate()
    try:
        proc.communicate(timeout=180 if stopping is None else 2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            proc.kill()
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5.0)


def _draw_run_frame(state, caps, use_luna, *, front, on_ac, spin_idx):
    if use_luna:
        view = {**state, "mode": state.get("mode", "install")}
        grid, _hits = _paint_and_write_luna(view, caps, front=front, on_ac=on_ac, spin_idx=spin_idx)
        return grid
    cols, rows = _term_size()
    frame = render_dashboard(state, color=caps.color_tier != "none", color_tier=caps.color_tier,
                             width=cols, height=rows, spin_idx=spin_idx, unicode_blocks=caps.unicode_ok)
    _draw_screen(frame, in_place=True)
    return None


def _finish_run_output(state, steps, step_idx, returncode, dur, args, log_path,
                       first_error, last_error, recent_raw, setup_warning,
                       interactive, caps, use_luna, front, on_ac, spin_idx):
    if 0 <= step_idx < len(steps):
        steps[step_idx]["elapsed"] = dur
        if returncode == 0:
            if setup_warning:
                state["setup_warning"] = setup_warning
            steps[step_idx]["status"] = "warn" if setup_warning else "ok"
            state["percent"] = max(state.get("percent", 0), args.pct_end)
        elif getattr(args, "allow_warn", False):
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
        if use_luna and state.get("callout"):
            _draw_run_frame(state, caps, False, front=None, on_ac=on_ac, spin_idx=spin_idx)
        else:
            _draw_run_frame(state, caps, use_luna, front=front, on_ac=on_ac, spin_idx=spin_idx)
    elif not args.verbose:
        badge = ("WARN" if setup_warning else "OK") if returncode == 0 else ("WARN" if getattr(args, "allow_warn", False) else "FAIL")
        title = steps[step_idx]["title"] if 0 <= step_idx < len(steps) else "Step"
        sys.stdout.write(f"[{badge:^6}] {_clean(title, caps.unicode_ok)} ({dur})\n")
        if badge == "FAIL" and state.get("callout"):
            for line in state["callout"]["lines"]:
                sys.stdout.write(_clean(line, caps.unicode_ok) + "\n")
        if setup_warning:
            sys.stdout.write("WARNING: " + _clean(setup_warning, caps.unicode_ok) + "\n")
        sys.stdout.flush()


def cmd_run(args):
    """Run a shell/executable command cleanly inside the responsive dashboard with 0-lag SIGWINCH reflow."""
    state = _load_state(args.state)
    step_idx, steps, step_started = args.step, state.get("steps") or [], time.monotonic()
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
    caps = _probe_caps_once(args, args.state)
    use_luna = interactive and _use_luna_xp(args, caps)
    unicode_ok = caps.unicode_ok
    on_ac, draw_interval = _read_power_policy()
    cmd = list(args.command[1:] if args.command and args.command[0] == "--" else args.command)
    if not cmd:
        log.close()
        return 2
    if interactive:
        sys.stdout.write("\x1b[?25l")
        sys.stdout.flush()

    tail, recent_raw = collections.deque(state.get("activity") or [], maxlen=4), collections.deque(maxlen=4)
    first_error = last_error = setup_warning = ""
    lines_seen = spin_idx = cancelled = 0
    last_draw, last_osc_pct, returncode, front = 0.0, -1, 1, None
    proc = sel = stopping = None
    previous_signals = {}

    def _cancel(signum, _frame):
        nonlocal cancelled
        cancelled = cancelled or 128 + signum

    def _emit_osc_progress(pct_val, st=1):
        nonlocal last_osc_pct
        if interactive and getattr(caps, "osc94_progress", False):
            clamped = max(0, min(100, int(pct_val)))
            if st != 1 or clamped != last_osc_pct:
                sys.stdout.write(_term.osc_progress_seq(st, clamped))
                sys.stdout.flush()
                last_osc_pct = clamped

    try:
        with log as log_file, _term.SigwinchWakeup() as winch:
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                previous_signals[sig] = signal.signal(sig, _cancel)
            log_file.write(f"\n=== [{time.strftime('%H:%M:%S')}] Step {step_idx + 1}: {' '.join(cmd)} ===\n")
            log_file.flush()
            group = {"process_group": 0} if sys.version_info >= (3, 11) else {"preexec_fn": os.setpgrp}
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, bufsize=0, **group)
            fd = proc.stdout.fileno()
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
            sel = selectors.DefaultSelector()
            sel.register(fd, selectors.EVENT_READ, "child")
            if winch.fd >= 0:
                sel.register(winch.fd, selectors.EVENT_READ, "winch")
            buf = bytearray()

            def _ingest_line(raw_line):
                nonlocal lines_seen, first_error, last_error, setup_warning
                safe_line = _clean(raw_line, unicode_ok)
                log_file.write(safe_line + "\n")
                log_file.flush()
                if args.verbose:
                    sys.stdout.write(safe_line + "\n")
                    sys.stdout.flush()
                err_re = r"^(?:sudo: |E: |error\b|fatal\b|Setup stopped\b|dpkg: error)"
                for seg in raw_line.split("\r"):
                    sc = _clean(seg, unicode_ok).strip()
                    if sc and re.match(err_re, sc, re.I):
                        first_error, last_error = first_error or sc, sc
                clean = _sanitize_activity_line(raw_line)
                if not clean:
                    return
                lines_seen += 1
                if re.match(err_re, clean, re.I):
                    first_error, last_error = first_error or clean, clean
                if recent_raw and recent_raw[-1] == "WARNING":
                    setup_warning = clean
                recent_raw.append(clean)
                if not tail or tail[-1] != clean:
                    tail.append(clean)
                m = re.match(r"^\[\s*(\d{1,3})%\]\s*(.*)$", clean)
                if m:
                    sub_pct = max(0, min(100, int(m.group(1))))
                    state["percent"] = max(state["percent"], args.pct_start + int(max(0, args.pct_end - args.pct_start) * sub_pct / 100.0))
                    if m.group(2):
                        state["headline"] = m.group(2)

            eof = False
            while not eof or proc.poll() is None:
                if cancelled and stopping is None:
                    state["headline"] = "Cancelling setup and restoring changes…"
                    stopping = time.monotonic()
                    with suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGTERM)
                elif stopping is not None and time.monotonic() - stopping > 180:
                    _ingest_line("Automatic rollback timed out. Check the installation log.")
                    break
                resized = False
                if not eof or winch.fd >= 0:
                    sel_wait = min(draw_interval, 0.2) if eof else draw_interval
                    try:
                        events = sel.select(timeout=sel_wait)
                    except InterruptedError:
                        winch.drain()
                        events = []
                    for key, _mask in events:
                        if key.data == "winch":
                            _coalesce_winch(winch)
                            resized = True
                            continue
                        try:
                            chunk = os.read(fd, 4096)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            eof = True
                            with suppress(KeyError, ValueError):
                                sel.unregister(fd)
                            continue
                        for b in chunk:
                            if b in (10, 13):
                                if b == 10 or buf:
                                    _ingest_line(buf.decode("utf-8", "replace"))
                                    buf.clear()
                            else:
                                buf.append(b)
                                if len(buf) >= 2048:
                                    _ingest_line(buf.decode("utf-8", "replace"))
                                    buf.clear()
                    if eof and not resized:
                        with suppress(subprocess.TimeoutExpired):
                            proc.wait(timeout=0.05)
                else:
                    with suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=draw_interval)
                now = time.monotonic()
                if interactive and (resized or now - last_draw >= draw_interval):
                    if not resized:
                        spin_idx += 1
                    if args.pct_end > args.pct_start:
                        span = args.pct_end - args.pct_start
                        creep = int(span * (1.0 - 1.0 / (1.0 + (now - step_started) / 25.0 + lines_seen / 40.0)))
                        state["percent"] = max(state["percent"], min(args.pct_end - 1, args.pct_start + creep))
                    state["activity"] = list(tail)
                    front = _draw_run_frame(state, caps, use_luna, front=None if resized else front, on_ac=on_ac, spin_idx=spin_idx)
                    _emit_osc_progress(state["percent"], 1)
                    last_draw = now
            if buf:
                _ingest_line(buf.decode("utf-8", "replace"))
            returncode = cancelled or proc.wait()
    finally:
        _reap_child_proc(proc, stopping)
        if sel is not None:
            with suppress(Exception):
                sel.close()
        if proc is not None and proc.stdout is not None:
            with suppress(OSError):
                proc.stdout.close()
        for sig, handler in previous_signals.items():
            signal.signal(sig, handler)
        if interactive:
            if getattr(caps, "osc94_progress", False):
                sys.stdout.write(_term.osc_progress_seq(0, 0))
            sys.stdout.write("\x1b[?25h")
            sys.stdout.flush()

    state["activity"] = list(tail)
    _finish_run_output(state, steps, step_idx, returncode, _fmt_elapsed(time.monotonic() - step_started),
                       args, log_path, first_error, last_error, recent_raw, setup_warning,
                       interactive, caps, use_luna, front, on_ac, spin_idx)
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


def _option_rows(options, window):
    """Keep a wrapped setting together on a page, with its own checkbox."""
    groups = []
    t = window.theme
    ink = t["ink"]
    for index, opt in enumerate(options, 1):
        available = opt.get("available", True)
        enabled = opt.get("enabled") and available
        mark = "x" if enabled else " " if available else "-"
        label = window.clean(opt.get("label", ""))
        if not available:
            label += " (unavailable)"
        elif opt.get("mandatory"):
            label += " (required)"
        tag = _paint(f"{index:2d} ", ink["dim"], window.color)
        box = _paint(f"[{mark}]", t["slate"] + BOLD if enabled else ink["dim"], window.color)
        tone = "text" if available else "dim"
        chunks = _wrap(label, window.inner - 7)
        rows = [tag + box + " " + window.text(chunks[0], tone)]
        rows.extend(" " * 7 + window.text(chunk, tone) for chunk in chunks[1:])
        if opt["id"] == "unified" and window.framed and enabled:
            rows = [_band(row, window.inner, t["highlight"], window.color) for row in rows]
        groups.append(rows)
    return groups


def _too_small(width, height):
    return width < 16 or (height is not None and height < 3)


def _menu_actions(window, action, count):
    primary = f"Enter={action}"
    commands = [f"1-{count} Toggle", "A Max All", "U Uninstall", "P Purge", "Q Quit"]
    if window.framed:
        # Put the primary action on the right of the silver button strip.
        gap = "  " if window.width >= 78 else " "
        keys = gap.join(commands)
        button = f" {primary} "
        wide = f"  {primary} HearthAV  "
        if window.width >= len(keys + wide) + 3:
            button = wide
        fill = window.width - len(keys + button) - 2
        btn_style = window.theme["slate"] + BOLD
        if fill > 0:
            return [" " + keys + " " * fill + _paint(button, btn_style, window.color) + " "]
        return [" " + keys, " " * (window.width - len(button) - 1) + _paint(button, btn_style, window.color)]
    hints = []
    for cmd in [primary, *commands]:
        if hints and len(hints[-1]) + 2 + len(cmd) <= window.width:
            hints[-1] += "  " + cmd
        else:
            hints.append(cmd)
    return hints


def _pages(groups, room):
    pages = [[]]
    for rows in groups:
        if pages[-1] and len(pages[-1]) + len(rows) > room:
            pages.append([])
        for row in rows:
            if len(pages[-1]) == room:
                pages.append([])
            pages[-1].append(row)
    return pages


def render_menu(state, *, color=True, width=104, height=None, unicode_blocks=True, notice="", page=0, color_tier=None):
    """Budget for the command strip and every setting before adding optional help."""
    window = _Window(state, width, height, color, unicode_blocks, color_tier=color_tier)
    if _too_small(window.width, window.height):
        return [window.text("Q quit | Resize", "warn")]
    options = state.get("options") or []
    action = "Update" if state.get("installed") else "Install"
    hints = _menu_actions(window, action, len(options))
    groups = _option_rows(options, window)
    if len(hints) > window.room - 4:
        groups.extend([[hint] for hint in hints])
        hints = [f"Enter={action}  Q Quit" if window.width >= 21 else f"Enter={action} Q"]
    room = window.room - len(hints) - 1
    extra = room - sum(map(len, groups))
    heading = "Choose your protection" if window.framed else f"HearthAV  /  {action} Options"
    notes = []
    # Feedback must not change page boundaries or make the next page vanish.
    in_heading = notice and extra <= 0
    if notice and not in_heading:
        text = window.clean(notice)
        notes = _wrap(text, window.inner)
        if len(notes) > extra:
            notes = [_truncate(text, window.inner)]
        extra -= len(notes)

    intro = []
    if window.framed and extra > 0:
        system = next((s["value"] for s in state.get("specs", []) if s["label"] == "OS"), "")
        if system:
            note = "Close HearthAV before updating." if state.get("installed") else "Find HearthAV in Applications."
            info = window.clean(f"{system}  ·  {note}")
            intro.append(window.text(info if _cells(info) <= window.inner else system, "dim"))
            extra -= 1
        if not notice and extra:
            hint = "Linux may ask for your password."
            full = "Setup updates ClamAV and FreshClam. " + hint
            notes.append(full if len(full) <= window.inner else hint)
            extra -= 1
        # Add explanations in place without creating extra pages or splitting
        # a checkbox from its description in shorter windows.
        for opt, group in zip(options, groups):
            if not opt.get("help") or not opt.get("available", True):
                continue
            help_rows = _wrap(window.clean(opt["help"]), window.inner - 7)
            if len(help_rows) <= extra:
                group.extend(" " * 7 + window.text(line, "dim") for line in help_rows)
                extra -= len(help_rows)
        if extra:
            intro.append("")
    pages = _pages(groups, room - len(intro) - len(notes))
    index = page % len(pages)
    if len(pages) > 1:
        pager = f"{index + 1}/{len(pages)} < > Pages"
        heading = heading + "   " + pager if len(heading + pager) + 3 <= window.inner else pager
    if in_heading:
        heading = notice
    lines = [window.text(heading, "bright"), *intro, *pages[index]]
    for row in notes:
        lines.append(_band(window.text(row, "warn"), window.inner, window.theme["note_bg"], window.color))
    if not window.framed and len(lines) + len(hints) < window.height:
        lines.append("")
    return window.render("OPTIONS", lines, hints)


def _read_tty_line(prompt, redraw):
    """Keep prompts visible if the caller redirects installer output to a log."""
    if not sys.stdout.isatty() and sys.stderr.isatty():
        with redirect_stdout(sys.stderr):
            return _prompt_line(prompt, redraw)
    return _prompt_line(prompt, redraw)


def _prompt_line(prompt, redraw):
    """Keep a bounded, visible command line across resizes with 0 Hz idle polling via SIGWINCH."""
    tty_in = sys.stdin
    if not tty_in.isatty():
        try:
            tty_in = open("/dev/tty", "r", encoding="utf-8", errors="replace")
        except OSError:
            pass
    saved = None
    try:
        if not tty_in.isatty():
            return None
        if not _interactive():
            redraw(*_term_size())
            sys.stdout.write(prompt)
            sys.stdout.flush()
            line = tty_in.readline()
            return line.strip() if line else None

        # The kernel's canonical input buffer cannot be repainted after a
        # resize. Only take over editing for these short ASCII menu commands.
        fd = tty_in.fileno()
        saved = termios.tcgetattr(fd)
        mode = termios.tcgetattr(fd)
        mode[3] &= ~(termios.ICANON | termios.ECHO)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, mode)
        last_size = None
        typed = ""
        dirty = True
        is_fg_tty = False
        try:
            is_fg_tty = os.tcgetpgrp(fd) == os.getpgrp()
        except OSError:
            is_fg_tty = False
        with _term.SigwinchWakeup() as winch:
            watch_fds = [fd, winch.fd] if winch.fd >= 0 else [fd]
            # True 0 Hz idle wakeup whenever SIGWINCH is deliverable to our foreground
            # process group; bounded fallback only for non-controlling detached PTYs.
            wait_timeout = None if (winch.fd >= 0 and is_fg_tty) else 0.15
            while True:
                size = _term_size()
                if size != last_size:
                    redraw(*size)
                    last_size = size
                    dirty = True
                if dirty:
                    cols = size[0]
                    indent = " " * max(0, (cols - MAX_WIDTH) // 2)
                    line = prompt + _truncate(typed, cols - len(indent) - 2, tail=True) if cols > 2 else ">"
                    sys.stdout.write("\r\x1b[K" + indent + line)
                    sys.stdout.flush()
                    dirty = False
                try:
                    ready, _, _ = select.select(watch_fds, [], [], wait_timeout)
                except InterruptedError:
                    winch.drain()
                    continue
                if winch.fd >= 0 and winch.fd in ready:
                    winch.drain()
                if fd not in ready:
                    continue
                key = os.read(fd, 1)
                if not key or key == b"\x04":
                    return None
                if key in (b"\r", b"\n"):
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                    return typed.strip()
                if key in (b"\x7f", b"\b"):
                    typed = typed[:-1]
                elif key == b"\x15":
                    typed = ""
                elif len(typed) < 128:
                    typed += chr(key[0]) if 32 <= key[0] < 127 else "?"
                else:
                    # An overlong pasted command must not submit a valid prefix.
                    typed = typed[:127] + "?"
                dirty = True
    finally:
        if saved is not None:
            termios.tcsetattr(tty_in.fileno(), termios.TCSANOW, saved)
        if tty_in is not sys.stdin:
            tty_in.close()


def _toggle_option_by_id(options, oid):
    """Toggle option by id, auto-enabling prerequisites and enforcing deps. Returns notice string."""
    by_id = {opt["id"]: opt for opt in options}
    opt = by_id.get(oid)
    if opt is None:
        return ""
    if not opt.get("available", True):
        return f"Unavailable: {opt['label']}"
    if opt.get("mandatory"):
        opt["enabled"] = True
        return f"Required: {opt['label']}"
    new_val = not bool(opt.get("enabled"))
    opt["enabled"] = new_val
    if new_val:
        if oid in ("bpf_lsm", "gate") and "unified" in by_id and by_id["unified"].get("available", True):
            by_id["unified"]["enabled"] = True
        if oid in ("enhanced", "quarantine", "pause", "immune") and "watch" in by_id and by_id["watch"].get("available", True):
            by_id["watch"]["enabled"] = True
        if oid == "rescue" and "offline" in by_id and by_id["offline"].get("available", True):
            by_id["offline"]["enabled"] = True
    _enforce_option_deps(options)
    return f"{opt['label']}: {'ON' if new_val else 'OFF'}"


def _build_confirm_modal(action, challenge, typed=""):
    purge = action == "purge"
    if action == "open":
        return {"title": "Open HearthAV", "tone": "info", "lines": ["Installation finished. Open HearthAV now?"],
                "buttons": ("Open", "Later")}
    if purge:
        expected = f"PURGE {challenge}" if challenge else "PURGE"
        return {"title": "Confirm Full Uninstall (Purge)", "tone": "purge",
                "lines": ["Delete HearthAV and ALL history, quarantine & records?"],
                "challenge_prompt": f"Type {expected} to confirm (Enter cancels):",
                "typed": typed, "buttons": ("Purge", "Cancel")}
    if challenge:
        expected = f"UNINSTALL {challenge}"
        return {"title": "Confirm Uninstall", "tone": "uninstall",
                "lines": ["Uninstall HearthAV (keeps history & quarantine)?"],
                "challenge_prompt": f"Type {expected} to confirm (Enter cancels):",
                "typed": typed, "buttons": ("Uninstall", "Cancel")}
    return {"title": "Confirm Uninstall", "tone": "uninstall",
            "lines": ["Uninstall HearthAV (keeps history & quarantine)?"],
            "buttons": ("Uninstall", "Cancel")}


def _luna_confirm_modal(state, action, caps, *, challenge="", fd_in=None, fd_out=None,
                        wm=None, dec=None, on_ac=True, base_view=None, winch=None):
    """Render stacked modal Luna XP confirmation dialog enforcing typed P1+ challenge."""
    ch = str(challenge or "").strip().upper()
    expected = (f"PURGE {ch}" if ch else "PURGE") if action == "purge" else (f"UNINSTALL {ch}" if ch else "")
    rfd = sys.stdin.fileno() if fd_in is None else fd_in
    wfd = sys.stdout.fileno() if fd_out is None else fd_out
    wm = wm or _wm.WindowManager()
    dec = dec or _wm.InputDecoder()
    typed, front, dirty = "", None, True
    view = base_view or {**state, "mode": "menu"}
    with _term.SigwinchWakeup() if winch is None else suppress() as own_winch:
        active_w = winch if winch is not None else own_winch
        watch = [rfd, active_w.fd] if (active_w is not None and active_w.fd >= 0) else [rfd]
        while True:
            cols, rows = _full_term_size()
            rect, _bp = wm.resolve_rect("menu", cols, rows)
            if dirty:
                modal = _build_confirm_modal(action, ch, typed)
                front, hits = _paint_and_write_luna(view, caps, front=front, rect=(rect.x, rect.y, rect.w, rect.h),
                                                    modal=modal, focused=wm.focused, on_ac=on_ac, fd_out=wfd)
                wm.hit_regions = hits
                dirty = False
            try:
                ready, _, _ = select.select(watch, [], [], 0.25 if expected else None)
            except InterruptedError:
                if active_w is not None:
                    active_w.drain()
                continue
            if active_w is not None and active_w.fd >= 0 and active_w.fd in ready:
                _coalesce_winch(active_w)
                front, dirty = None, True
            if rfd not in ready:
                for ev in dec.flush():
                    if ev.kind == "key" and ev.value == "Esc":
                        return False
                continue
            chunk = os.read(rfd, 128)
            if not chunk:
                return False
            for ev in dec.feed(chunk):
                if ev.kind == "focus":
                    wm.focused, dirty = (ev.value == "in"), True
                elif ev.kind == "mouse":
                    act = wm.handle_mouse(ev, cols=cols, rows=rows)
                    if act and act[0] == "modal_cancel":
                        return False
                    if act and act[0] == "modal_ok":
                        if not expected or typed.strip().upper() == expected:
                            return True
                        dirty = True
                elif ev.kind == "key":
                    v = ev.value
                    if v in ("Esc", "Ctrl+C", "Ctrl+D"):
                        return False
                    if v == "Enter":
                        if expected:
                            return typed.strip().upper() == expected
                        return action == "open"
                    if v == "Backspace":
                        typed, dirty = typed[:-1], True
                    elif v == "Ctrl+U":
                        typed, dirty = "", True
                    elif v == "Space" and expected and len(typed) < 64:
                        typed, dirty = typed + " ", True
                    elif len(v) == 1 and 32 <= ord(v) < 127:
                        if not expected and v.lower() == "y":
                            return True
                        if not expected and v.lower() == "n":
                            return False
                        if expected and len(typed) < 64:
                            typed, dirty = typed + v, True


def _menu_key_action(v, ring, options):
    """Map one decoded key to `(action, ...)` or None (updating `ring` in place)."""
    if v in ("Tab", "Down"):
        ring.next()
        return ("redraw",)
    if v in ("Shift+Tab", "Up"):
        ring.prev()
        return ("redraw",)
    if v in ("Home", "End"):
        getattr(ring, v.lower())()
        return ("redraw",)
    if v == "Space" and ring.current and not ring.current.startswith("btn_"):
        return ("toggle", ring.current)
    if v == "Enter":
        return {"btn_max_all": ("max_all",), "btn_uninstall": ("uninstall",), "btn_purge": ("purge",)}.get(ring.current, ("install",))
    low = v.lower()
    if low in ("a", "u", "p"):
        return ({"a": "max_all", "u": "uninstall", "p": "purge"}[low],)
    if low == "q" or v in ("Esc", "Ctrl+C", "Ctrl+D"):
        return ("close",)
    if len(v) == 1 and "1" <= v <= "9" and int(v) <= len(options):
        return ("toggle", options[int(v) - 1]["id"])
    return None


def _luna_menu_loop(state, options, caps, args):
    """Interactive Luna XP floating dialog menu inside LIFO TerminalLifecycle."""
    on_ac, _ = _read_power_policy()
    fd_in = sys.stdin.fileno() if sys.stdin.isatty() else os.open("/dev/tty", os.O_RDONLY)
    fd_out, sizer = sys.stdout.fileno(), _wm.OuterWindowSizer(
        enabled=bool(getattr(args, "auto_size_terminal", False)), caps=caps, fd_out=sys.stdout.fileno())
    wm, dec = _wm.WindowManager(), _wm.InputDecoder()
    ring = _wm.FocusRing([o["id"] for o in options] + ["btn_install", "btn_max_all", "btn_uninstall", "btn_purge"])
    challenge = str(getattr(args, "challenge", "") or "").strip().upper()
    notice, front, dirty = "", None, True
    try:
        with _comp.TerminalLifecycle(fd_in=fd_in, fd_out=fd_out, title="HearthAV Setup",
                                     on_ac=on_ac, outer_sizer=sizer), _term.SigwinchWakeup() as winch:
            if sizer.enabled:
                sizer.apply(116, 34)
            is_fg = False
            with suppress(OSError):
                is_fg = os.tcgetpgrp(fd_in) == os.getpgrp()
            watch, wait_t = ([fd_in, winch.fd] if winch.fd >= 0 else [fd_in]), (None if (winch.fd >= 0 and is_fg) else 0.15)
            while True:
                cols, rows = _full_term_size()
                rect, _bp = wm.resolve_rect("menu", cols, rows)
                view = {"mode": "menu", "version": state.get("version", ""), "percent": 0, "options": options,
                        "headline": notice or ("Update HearthAV protection" if state.get("installed") else "Choose your protection"),
                        "steps": state.get("steps") or [], "specs": state.get("specs") or [],
                        "activity": [notice] if notice else (state.get("activity") or []),
                        "focused_id": ring.current or "", "scroll_offset": wm.scroll_offset}
                if dirty:
                    front, wm.hit_regions = _paint_and_write_luna(view, caps, front=front, rect=(rect.x, rect.y, rect.w, rect.h),
                                                                  focused=wm.focused, on_ac=on_ac, fd_out=fd_out)
                    dirty = False
                try:
                    ready, _, _ = select.select(watch, [], [], wait_t)
                except InterruptedError:
                    winch.drain(); continue
                if winch.fd >= 0 and winch.fd in ready:
                    _coalesce_winch(winch); front, dirty = None, True
                if fd_in not in ready:
                    continue
                chunk = os.read(fd_in, 256)
                if not chunk:
                    return {"action": "quit"}
                for ev in dec.feed(chunk):
                    if ev.kind == "focus":
                        wm.focused, dirty = (ev.value == "in"), True; continue
                    act = (wm.handle_mouse(ev, cols=cols, rows=rows) if ev.kind == "mouse"
                           else _menu_key_action(ev.value, ring, options) if ev.kind == "key" else None)
                    if not act:
                        continue
                    kind = act[0]
                    if kind == "redraw":
                        dirty = True
                    elif kind in ("move", "resize", "maximize", "scroll"):
                        front, dirty = (None if kind != "scroll" else front), True
                    elif kind == "close":
                        return {"action": "quit"}
                    elif kind == "toggle":
                        notice, dirty = _toggle_option_by_id(options, act[1]), True
                    elif kind == "max_all":
                        for opt in options:
                            if opt.get("available", True):
                                opt["enabled"] = True
                        _enforce_option_deps(options)
                        notice, dirty = "All available maximum-protection options enabled.", True
                    elif kind == "install":
                        return {"action": "install", "options": {o["id"]: bool(o.get("enabled") and o.get("available", True)) for o in options}}
                    elif kind in ("uninstall", "purge"):
                        # Always enforce typed P1+ challenge on mouse click or keypress.
                        if _luna_confirm_modal(state, kind, caps, challenge=challenge, fd_in=fd_in, fd_out=fd_out,
                                               wm=wm, dec=dec, on_ac=on_ac, base_view=view, winch=winch):
                            return {"action": kind}
                        notice, front, dirty = f"{'Uninstall' if kind == 'uninstall' else 'Full uninstall (purge)'} cancelled.", None, True
    finally:
        if fd_in != sys.stdin.fileno():
            with suppress(OSError):
                os.close(fd_in)


def _confirm(state, action, args):
    """Use the same prompts for menu choices and direct command-line actions."""
    caps = _probe_caps_once(args, getattr(args, "state", None))
    color = caps.color_tier != "none"
    color_tier = caps.color_tier
    unicode_ok = caps.unicode_ok
    theme = _make_theme(color_tier)
    challenge = str(getattr(args, "challenge", "") or "").strip().upper()
    if _use_luna_xp(args, caps) and not getattr(args, "verbose", False):
        if action == "open" and getattr(args, "play_chime", False):
            _trigger_install_chime()
        on_ac, _ = _read_power_policy()
        fd_in = sys.stdin.fileno() if sys.stdin.isatty() else os.open("/dev/tty", os.O_RDONLY)
        try:
            with _comp.TerminalLifecycle(fd_in=fd_in, fd_out=sys.stdout.fileno(), title="HearthAV Confirm", on_ac=on_ac):
                return _luna_confirm_modal(state, action, caps, challenge=challenge, fd_in=fd_in,
                                           fd_out=sys.stdout.fileno(), on_ac=on_ac)
        finally:
            if fd_in != sys.stdin.fileno():
                with suppress(OSError):
                    os.close(fd_in)
    allowed = False
    chime_played = False

    def draw(cols, rows):
        nonlocal allowed, chime_played
        width = _viewport_width(args.width, cols)
        window = _Window(state, width, rows, color, unicode_ok, color_tier=color_tier)
        allowed = not _too_small(width, rows)
        if not allowed:
            lines = [window.text("Resize to confirm. Enter cancels.")]
        elif action == "open":
            lines = render_dashboard(state, width=width, height=rows - 1 if rows else None,
                                     color=color, color_tier=color_tier, unicode_blocks=unicode_ok)
            lines.append(window.text("Open app? [Y/n]") if width < 25 else
                         _band(" Open HearthAV now? [Y/n]", window.width, window.theme["chrome"], window.color))
        else:
            purge = action == "purge"
            if purge:
                phrase = f"PURGE {challenge}" if challenge else "PURGE"
                message = (f"Delete HearthAV and ALL history, quarantine & records?\n"
                           f"Type {phrase} to confirm. Enter cancels.")
            elif challenge:
                message = (f"Uninstall HearthAV (keeps history & quarantine)?\n"
                           f"Type UNINSTALL {challenge} to confirm. Enter cancels.")
            else:
                message = "Uninstall HearthAV (keeps history & quarantine)? [y/N]"
            lines = [window.clean(line) for part in message.splitlines() for line in _wrap(part, window.inner)]
            if window.framed:
                body = [window.text("Remove HearthAV?", "bright"), ""]
                body.extend(window.text(line, "fail" if purge else "warn") for line in lines)
                lines = window.render("CONFIRM REMOVAL", body)
            elif rows and len(lines) > rows:
                allowed = False
                lines = [window.text("Resize to confirm"), "Enter cancels."]
        _draw_screen(lines, in_place=_interactive() and not args.verbose)
        if action == "open" and getattr(args, "play_chime", False) and not chime_played:
            chime_played = True
            _trigger_install_chime()

    answer = _read_tty_line(_paint("> ", theme["ink"]["prompt"], color), draw)
    if not allowed or answer is None:
        return False
    if action == "purge":
        expected = f"PURGE {challenge}" if challenge else "PURGE"
        return answer.strip().upper() == expected
    if challenge:
        return answer.strip().upper() == f"UNINSTALL {challenge}"
    return answer.lower() in ("y", "yes") or (action == "open" and not answer)


def cmd_menu(args):
    state = _load_state(args.state)
    options = state.get("options") or []
    _enforce_option_deps(options)
    caps = _probe_caps_once(args, args.state)
    if not args.render_only and _use_luna_xp(args, caps):
        result = _luna_menu_loop(state, options, caps, args)
        if args.out:
            Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        else:
            sys.stdout.write(json.dumps(result) + "\n")
        return 0
    color = caps.color_tier != "none"
    color_tier = caps.color_tier
    unicode_ok = caps.unicode_ok
    theme = _make_theme(color_tier)
    page = 0
    notice = ""
    too_small = False

    def draw(cols, rows):
        nonlocal too_small
        width = _viewport_width(args.width, cols)
        height = None if args.render_only else rows
        too_small = _too_small(width, height)
        lines = render_menu(state, color=color, color_tier=color_tier, width=width, height=height, unicode_blocks=unicode_ok,
                            notice=notice, page=page)
        _draw_screen(lines, in_place=_interactive() and not args.render_only)

    if args.render_only:
        draw(*_term_size())
        return 0

    while True:
        reply = _read_tty_line(_paint("> ", theme["ink"]["prompt"], color), draw)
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
        if low in ("u", "uninstall", "remove", "p", "purge", "full", "full-uninstall"):
            action = "uninstall" if low in ("u", "uninstall", "remove") else "purge"
            if _confirm(state, action, args):
                result = {"action": action}
                break
            notice = "Uninstall cancelled." if action == "uninstall" else "Full uninstall (purge) cancelled."
            continue
        tokens = [t for t in re.split(r"[\s,]+", low) if t]
        if tokens and all(t.isdecimal() and len(t) <= 4 for t in tokens):
            toggled = []
            for t in tokens:
                idx = int(t) - 1
                if 0 <= idx < len(options):
                    msg = _toggle_option_by_id(options, options[idx]["id"])
                    if msg.startswith(("Unavailable:", "Required:")):
                        notice = f"{idx + 1} {msg.lower()}"
                    else:
                        toggled.append(f"{idx + 1}:{'ON' if options[idx].get('enabled') else 'OFF'}")
                else:
                    notice = f"Enter a number between 1 and {len(options)}."
            if toggled and not notice:
                notice = "Updated: " + ", ".join(toggled)
            continue
        notice = f"Unrecognized choice '{reply}'. Press Enter to install, 1-{len(options)} to toggle, U, P, or Q."

    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    else:
        sys.stdout.write(json.dumps(result) + "\n")
    return 0


def _verify_peer_cred(conn):
    """Verify Unix socket peer UID matches our own non-root UID before parsing bytes."""
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, peer_uid, _gid = struct.unpack("3i", cred)
        return peer_uid == os.getuid() and peer_uid != 0
    except (OSError, struct.error, AttributeError):
        return False


def _validate_session_sock_path(sock_path):
    """Reject symlinked parent directories, symlink targets, and foreign non-socket files."""
    p = Path(sock_path)
    parent = p.parent
    st_dir = os.lstat(parent)
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.getuid():
        raise PermissionError(f"Unsafe session socket directory: {parent}")
    if os.path.lexists(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError(f"Refusing unsafe existing socket path: {p}")
        p.unlink()
    return p


def _handle_session_request(req, ctx):
    """Dispatch one validated JSON command against persistent session state."""
    cmd = str(req.get("cmd") or "").strip().lower()
    caps, lc = ctx["caps"], ctx.get("lifecycle")
    if cmd == "caps":
        return {"ok": True, "result": {
            "color_tier": caps.color_tier, "render_tier": caps.render_tier or _term.resolve_render_tier(caps),
            "unicode_ok": caps.unicode_ok, "interactive": caps.interactive,
            "emulator": caps.emulator, "emulator_version": caps.emulator_version,
            "sync_output": caps.sync_output, "osc94_progress": caps.osc94_progress,
            "sgr_mouse": caps.sgr_mouse, "can_resize_window": caps.can_resize_window,
        }}, False
    if cmd == "update":
        state = _apply_state_update(_load_state(ctx["state_path"]), argparse.Namespace(**{
            k: req.get(k) for k in ("percent", "headline", "step", "status", "detail", "elapsed", "activity", "callout_json")
        }))
        _save_state(ctx["state_path"], state)
        ctx["state"] = state
        if lc is not None and not ctx["suspended"]:
            ctx["front"], _ = _paint_and_write_luna({**state, "mode": state.get("mode", "install")}, caps,
                                                    front=ctx["front"], on_ac=ctx["on_ac"])
        return {"ok": True, "result": {"percent": state.get("percent", 0)}}, False
    if cmd == "suspend_tty":
        if lc is not None and not ctx["suspended"]:
            lc.suspend(str(req.get("banner") or "Approve administrator access if prompted."))
            ctx["suspended"] = True
        return {"ok": True, "result": {"suspended": True}}, False
    if cmd == "resume_tty":
        if lc is not None and ctx["suspended"]:
            lc.resume()
            ctx["suspended"] = False
            ctx["front"] = None
            state = ctx.get("state") or _load_state(ctx["state_path"])
            ctx["front"], _ = _paint_and_write_luna({**state, "mode": state.get("mode", "install")}, caps,
                                                    front=None, on_ac=ctx["on_ac"])
        return {"ok": True, "result": {"resumed": True}}, False
    if cmd == "menu":
        state = _load_state(ctx["state_path"])
        return {"ok": True, "result": {"action": "install", "options": {
            o["id"]: bool(o.get("enabled") and o.get("available", True)) for o in state.get("options") or []
        }}}, False
    if cmd == "run_step":
        return {"ok": True, "result": {"accepted": True, "step": req.get("step")}}, False
    if cmd == "confirm":
        return {"ok": False, "error": "interactive confirm required on tty"}, False
    if cmd == "finish":
        if lc is not None:
            receipt = req.get("receipt") or []
            lc.__exit__(None, None, None)
            ctx["lifecycle"] = None
            if receipt:
                lc.print_receipt([str(x) for x in receipt[:8]])
        return {"ok": True, "result": {"finished": True}}, True
    if cmd == "shutdown":
        return {"ok": True, "result": {"shutdown": True}}, True
    return {"ok": False, "error": f"unknown command: {cmd[:32]}"}, False


def cmd_session(args):
    """Run persistent unprivileged SO_PEERCRED Unix socket UI session server."""
    if os.geteuid() == 0:
        raise PermissionError("installer_tui session refuses to run as root")
    sock_path = _validate_session_sock_path(args.sock)
    caps = _probe_caps_once(args, args.state)
    on_ac, _ = _read_power_policy()
    state = _load_state(args.state) if Path(args.state).is_file() else {}
    stop_flag = [False]
    prev_sigs = {}

    def _stop(_sig, _frm):
        stop_flag[0] = True

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lc = None
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with suppress(OSError, ValueError):
                prev_sigs[sig] = signal.signal(sig, _stop)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(4)
        srv.settimeout(0.25)
        if _use_luna_xp(args, caps) and getattr(args, "alt_screen", False):
            lc = _comp.TerminalLifecycle(fd_in=sys.stdin.fileno(), fd_out=sys.stdout.fileno(),
                                         title="HearthAV Setup", on_ac=on_ac)
            lc.__enter__()
        ctx = {"caps": caps, "state_path": args.state, "state": state, "lifecycle": lc,
               "suspended": False, "front": None, "on_ac": on_ac}
        while not stop_flag[0]:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                if not _verify_peer_cred(conn):
                    continue
                conn.settimeout(2.0)
                buf = bytearray()
                too_large = False
                while len(buf) <= MAX_SESSION_MSG:
                    try:
                        chunk = conn.recv(min(4096, MAX_SESSION_MSG + 1 - len(buf)))
                    except OSError:
                        break
                    if not chunk:
                        break
                    nl = chunk.find(b"\n")
                    if nl >= 0:
                        buf.extend(chunk[:nl])
                        break
                    buf.extend(chunk)
                if len(buf) > MAX_SESSION_MSG:
                    too_large = True
                if too_large:
                    with suppress(OSError):
                        conn.sendall(b'{"ok":false,"error":"message too large"}\n')
                    continue
                try:
                    req = json.loads(buf.decode("utf-8"))
                    if not isinstance(req, dict):
                        raise ValueError("not object")
                except (UnicodeDecodeError, ValueError):
                    with suppress(OSError):
                        conn.sendall(b'{"ok":false,"error":"invalid request"}\n')
                    continue
                reply, should_stop = _handle_session_request(req, ctx)
                lc = ctx.get("lifecycle")
                with suppress(OSError):
                    conn.sendall((json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8"))
                if should_stop:
                    stop_flag[0] = True
    finally:
        if lc is not None:
            with suppress(Exception):
                lc.__exit__(None, None, None)
        with suppress(OSError):
            srv.close()
        with suppress(OSError):
            if os.path.lexists(sock_path) and stat.S_ISSOCK(os.lstat(sock_path).st_mode):
                sock_path.unlink()
        for sig, prev in prev_sigs.items():
            signal.signal(sig, prev)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--force-color", action="store_true")
    common.add_argument("--ascii", action="store_true")
    common.add_argument("--theme", choices=("xp", "classic"), default="xp")
    common.add_argument("--auto-size-terminal", action="store_true")

    for name in ("render", "banner"):
        p = sub.add_parser(name, parents=[common])
        p.add_argument("--state", required=True)
        p.add_argument("--width", type=int, default=0)
        p.add_argument("--spin", type=int, default=0)
        for fl in ("--clear", "--in-place", "--no-banner", "--no-activity"):
            p.add_argument(fl, action="store_true")

    pm = sub.add_parser("menu", parents=[common])
    pm.add_argument("--state", required=True); pm.add_argument("--out", default="")
    pm.add_argument("--width", type=int, default=0); pm.add_argument("--render-only", action="store_true")
    pm.add_argument("--challenge", default=""); pm.set_defaults(verbose=False)

    prompt = sub.add_parser("confirm", parents=[common])
    prompt.add_argument("--state", required=True); prompt.add_argument("action", choices=("open", "uninstall", "purge"))
    prompt.add_argument("--verbose", action="store_true"); prompt.add_argument("--play-chime", action="store_true")
    prompt.add_argument("--challenge", default=""); prompt.set_defaults(width=0)

    pu = sub.add_parser("update", parents=[common])
    pu.add_argument("--state", required=True); pu.add_argument("--step", type=int)
    pu.add_argument("--status", choices=("pending", "running", "ok", "warn", "skip", "fail"))
    for fl in ("--detail", "--elapsed", "--headline", "--activity", "--callout-json"):
        pu.add_argument(fl)
    pu.add_argument("--percent", type=int); pu.add_argument("--width", type=int, default=0)
    for fl in ("--draw", "--play-chime", "--verbose", "--in-place", "--no-activity"):
        pu.add_argument(fl, action="store_true")

    pr = sub.add_parser("run", parents=[common])
    pr.add_argument("--state", required=True); pr.add_argument("--step", type=int, required=True)
    pr.add_argument("--pct-start", type=int, default=0); pr.add_argument("--pct-end", type=int, default=100)
    pr.add_argument("--headline", default=""); pr.add_argument("--detail", default="")
    pr.add_argument("--allow-warn", action="store_true"); pr.add_argument("--verbose", action="store_true")
    pr.add_argument("command", nargs=argparse.REMAINDER)

    ps = sub.add_parser("session", parents=[common])
    ps.add_argument("--sock", required=True); ps.add_argument("--state", required=True)
    ps.add_argument("--alt-screen", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "confirm":
        return 0 if _confirm(_load_state(args.state), args.action, args) else 1
    fn = {"render": cmd_render, "banner": cmd_banner, "menu": cmd_menu,
          "update": cmd_update, "run": cmd_run, "session": cmd_session}.get(args.cmd)
    return fn(args) if fn else 2


if __name__ == "__main__":
    def stop(_signum, _frame):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, stop)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130) from None
    except (OSError, ValueError) as exc:
        with suppress(OSError):
            print(_clean(f"Installer stopped: {exc}", True), file=sys.stderr)
        raise SystemExit(1) from None
