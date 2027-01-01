# SPDX-License-Identifier: GPL-2.0-only
"""Terminal capability negotiation, perceptual palette degradation, ECMA-48/Bidi sanitization & zero-poll SIGWINCH."""
from __future__ import annotations

from dataclasses import dataclass, replace
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import sys
import tempfile
import termios
import time
import unicodedata

# Strip ALL 7-bit ECMA-48 escape sequences (CSI, OSC, DCS, APC, PM, SOS, Fp/Fe/Fs/nF 2-byte ESC)
# AND ALL 8-bit C1 control sequences (0x9B CSI, 0x9D OSC, 0x90 DCS, 0x98 SOS, 0x9E PM, 0x9F APC).
_CTRL_SEQ_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"                             # 7-bit CSI
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"        # 7-bit OSC (incl. OSC 52)
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)?"             # 7-bit DCS/SOS/PM/APC
    r"|\x1b[ -/]*[0-~]"                                    # 7-bit 2-byte/nF/Fp ESC (incl. \x1b7, \x1b8, \x1b=, \x1bc)
    r"|\x9b[0-?]*[ -/]*[@-~]"                              # 8-bit C1 CSI
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"  # 8-bit C1 DCS/SOS/OSC/PM/APC
    r")"
)

# Trojan Source (Boucher & Anderson, USENIX Security 2023) Bidi controls + invisible format/filler/tag chars.
_FORBIDDEN_CODEPOINTS = frozenset({
    0x034F,  # Combining Grapheme Joiner
    0x061C,  # Arabic Letter Mark
    0x115F, 0x1160,  # Hangul Choseong/Jungseong Fillers
    0x180E,  # Mongolian Vowel Separator
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,  # Zero-width & LRM/RLM
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # Bidi embeddings & overrides (LRO/RLO)
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x2066, 0x2067, 0x2068, 0x2069,          # Bidi isolates (LRI/RLI/FSI/PDI)
    0x3164,  # Hangul Filler (invisible width-spoofing space)
    0xFEFF,  # BOM / ZWNBSP
    0xFFA0,  # Halfwidth Hangul Filler
})
_MAX_COMBINING_PER_BASE = 2

# Standard 16-color ANSI palette approximated in sRGB for perceptually weighted quantization.
_ANSI16_RGB = (
    (0x00, 0x00, 0x00), (0xaa, 0x00, 0x00), (0x00, 0xaa, 0x00), (0xaa, 0x55, 0x00),
    (0x00, 0x00, 0xaa), (0xaa, 0x00, 0xaa), (0x00, 0xaa, 0xaa), (0xaa, 0xaa, 0xaa),
    (0x55, 0x55, 0x55), (0xff, 0x55, 0x55), (0x55, 0xff, 0x55), (0xff, 0xff, 0x55),
    (0x55, 0x55, 0xff), (0xff, 0x55, 0xff), (0x55, 0xff, 0xff), (0xff, 0xff, 0xff),
)
_CUBE_LEVELS = (0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff)
_TRUECOLOR_TERMS = ("direct", "truecolor", "kitty", "wezterm", "alacritty", "foot", "ghostty", "contour", "rio")
_MONO_EXACT = frozenset({"ansi-m", "xterm-mono", "unknown", "network", "dialup", "dumb", ""})
_MONO_PREFIXES = ("vt52", "vt100", "vt102", "vt220", "vt320", "vt420", "sun", "adm", "wyse", "hp", "tvi")
_COLOR_PREFIXES = (
    "xterm", "screen", "tmux", "rxvt", "urxvt", "ansi", "konsole", "gnome", "vte",
    "st-", "putty", "linux", "eterm", "fbterm", "cygwin", "msys", "mlterm", "aterm",
)
_COLOR_EXACT = frozenset({"st", "linux", "ansi"})


_MAX_PROBE_BYTES = 4096
_CACHE_MAX_BYTES = 8192
_CACHE_SCHEMA_VERSION = 1
_SKIP_PROBE_EXACT = frozenset({"", "dumb", "linux", "unknown", "network", "dialup"})
_SKIP_PROBE_PREFIXES = ("vt52", "vt100", "vt102", "vt220")
_SEXTANT_EMULATORS = frozenset({"ghostty", "kitty", "wezterm", "foot", "alacritty"})
_RESIZE_EMULATORS = frozenset({"konsole", "alacritty", "wezterm", "kitty", "ghostty"})
_EMULATOR_PATTERNS = (
    ("tmux", "tmux"), ("screen", "screen"),
    ("ghostty", "ghostty"), ("kitty", "kitty"), ("wezterm", "wezterm"), ("foot", "foot"),
    ("alacritty", "alacritty"), ("konsole", "konsole"), ("ptyxis", "vte"), ("gnome", "vte"),
    ("vte", "vte"), ("cosmic", "cosmic"), ("xterm", "xterm"),
)


def _parse_top_level_sequences(raw: bytes) -> tuple[bytes, list[bytes], list[bytes]]:
    """Single-pass ECMA-48 splitter returning `(csi_and_ground, dcs_bodies, apc_bodies)`.

    Prevents nested string spoofing (e.g. DA1/XTVERSION/Kitty APC embedded inside OSC/DCS/APC).
    """
    ground = bytearray()
    dcs_list: list[bytes] = []
    apc_list: list[bytes] = []
    cur = bytearray()
    i, n = 0, len(raw)
    mode = 0  # 0=ground, 1=OSC, 2=DCS, 3=APC, 4=SOS/PM
    while i < n:
        b = raw[i]
        if mode == 0:
            if b == 0x1B and i + 1 < n:
                nxt = raw[i + 1]
                if nxt == 0x5D:  # ] OSC
                    mode, i = 1, i + 2
                    continue
                if nxt in (0x50, 0x5F, 0x58, 0x5E):  # P DCS, _ APC, X SOS, ^ PM
                    mode = 2 if nxt == 0x50 else (3 if nxt == 0x5F else 4)
                    cur.clear()
                    i += 2
                    continue
            elif b == 0x9D:
                mode, i = 1, i + 1
                continue
            elif b in (0x90, 0x9F, 0x98, 0x9E):
                mode = 2 if b == 0x90 else (3 if b == 0x9F else 4)
                cur.clear()
                i += 1
                continue
            ground.append(b)
            i += 1
        else:
            done = 0
            if b == 0x9C or (mode == 1 and b == 0x07):
                done = 1
            elif b == 0x1B and i + 1 < n and raw[i + 1] == 0x5C:
                done = 2
            if done:
                if mode == 2:
                    dcs_list.append(bytes(cur[:132]))
                elif mode == 3:
                    apc_list.append(bytes(cur[:64]))
                cur.clear()
                mode = 0
                i += done
            else:
                if mode in (2, 3) and len(cur) < 132:
                    cur.append(b)
                i += 1
    return bytes(ground), dcs_list, apc_list


def _strip_non_csi_strings_bytes(raw: bytes) -> bytes:
    """Linear-time ECMA-48 stripper removing DCS/OSC/SOS/PM/APC payloads (even with embedded ESC)."""
    return _parse_top_level_sequences(raw)[0]


def _strip_non_csi_strings(text: str) -> str:
    """Strip DCS/OSC/SOS/PM/APC string payloads from latin-1 decoded probe text."""
    return _strip_non_csi_strings_bytes(text.encode("latin-1", errors="ignore")).decode("latin-1", errors="ignore")
_CAP_BOOL_FIELDS = (
    "sync_output", "in_tmux", "in_screen", "sgr_mouse", "focus_events",
    "osc94_progress", "sextants_ok", "kitty_graphics", "sixel_graphics", "can_resize_window",
)

_DECRQM_RE = re.compile(r"\x1b\[\?(\d+);([0-4])\$y")
_XTVERSION_RE = re.compile(r"\x1bP>\|([^\x1b\x07\x9c]{0,128})(?:\x1b\\|\x9c|\x07)")
_XTVERSION_SAFE_RE = re.compile(r"^[A-Za-z0-9_.+ ()/:-]+$")
_VERSION_RE = re.compile(r"(\d+(?:\.\d+){0,2}[a-z]?)")
_CELL_PX_RE = re.compile(r"\x1b\[(?:6|16);(\d+);(\d+)t")
_MAX_CELLS_RE = re.compile(r"\x1b\[(?:9|19);(\d+);(\d+)t")
_KITTY_OK_RE = re.compile(r"\x1b_Gi=\d+;OK(?:\x1b\\|\x9c)")
_DA1_RE = re.compile(r"\x1b\[\?([0-9;]*)c")
_DA1_BYTES_RE = re.compile(rb"\x1b\[\?[0-9;]*c")


@dataclass(frozen=True)
class TerminalCaps:
    """Negotiated terminal rendering capabilities for calm cross-terminal fidelity."""

    color_tier: str   # "truecolor" | "256color" | "16color" | "mono" | "none"
    unicode_ok: bool
    interactive: bool
    term: str
    colorterm: str
    sync_output: bool = False
    emulator: str = ""
    emulator_version: str = ""
    in_tmux: bool = False
    in_screen: bool = False
    sgr_mouse: bool = False
    focus_events: bool = False
    osc94_progress: bool = False
    sextants_ok: bool = False
    kitty_graphics: bool = False
    sixel_graphics: bool = False
    cell_w_px: int = 8
    cell_h_px: int = 16
    max_rows: int = 0
    max_cols: int = 0
    can_resize_window: bool = False
    render_tier: str = ""


def resolve_render_tier(caps: TerminalCaps) -> str:
    """Classify negotiated capabilities into canonical LunaTUI tier T0..T4."""
    if not caps.interactive or caps.color_tier in ("none", "mono"):
        return "T0"
    if caps.term in ("", "dumb", "unknown", "network", "dialup") or _is_mono_term(caps.term):
        return "T0"
    if caps.term == "linux" or caps.color_tier == "16color":
        return "T1"
    if caps.color_tier == "256color":
        return "T2"
    if caps.color_tier == "truecolor":
        if caps.kitty_graphics or caps.sixel_graphics:
            return "T4"
        return "T3"
    return "T0"


def _redmean_dist_sq(r1: int, g1: int, b1: int, r2: int, g2: int, b2: int) -> int:
    """Fast integer Redmean perceptual RGB distance squared (no floating-point deps)."""
    rmean = (r1 + r2) >> 1
    dr = r1 - r2
    dg = g1 - g2
    db = b1 - b2
    return (((512 + rmean) * dr * dr) >> 8) + 4 * dg * dg + (((767 - rmean) * db * db) >> 8)


def rgb_to_xterm256(rgb: int) -> int:
    """Quantize 24-bit sRGB to nearest xterm 256-color palette index (16..255)."""
    r = (rgb >> 16) & 0xFF
    g = (rgb >> 8) & 0xFF
    b = rgb & 0xFF

    def _nearest_cube(v: int) -> int:
        best_i = 0
        best_d = 1000
        for i, lvl in enumerate(_CUBE_LEVELS):
            d = abs(v - lvl)
            if d < best_d:
                best_d = d
                best_i = i
        return best_i

    ri, gi, bi = _nearest_cube(r), _nearest_cube(g), _nearest_cube(b)
    cube_idx = 16 + 36 * ri + 6 * gi + bi
    cube_dist = _redmean_dist_sq(r, g, b, _CUBE_LEVELS[ri], _CUBE_LEVELS[gi], _CUBE_LEVELS[bi])

    # Compare against 24-step grayscale ramp (232..255 -> 8 + 10*k).
    gray = int((r * 299 + g * 587 + b * 114) // 1000)
    gk = max(0, min(23, round((gray - 8) / 10.0)))
    gv = 8 + 10 * gk
    gray_idx = 232 + gk
    gray_dist = _redmean_dist_sq(r, g, b, gv, gv, gv)
    return gray_idx if gray_dist < cube_dist else cube_idx


def rgb_to_ansi16(rgb: int) -> int:
    """Quantize 24-bit sRGB to nearest 16-color ANSI palette index (0..15)."""
    r = (rgb >> 16) & 0xFF
    g = (rgb >> 8) & 0xFF
    b = rgb & 0xFF
    best_idx = 7
    best_dist = 1 << 30
    for idx, (ar, ag, ab) in enumerate(_ANSI16_RGB):
        d = _redmean_dist_sq(r, g, b, ar, ag, ab)
        if d < best_dist:
            best_dist = d
            best_idx = idx
    return best_idx


def fg_seq(rgb: int, tier: str = "truecolor") -> str:
    """Emit foreground ANSI SGR sequence strictly valid for `tier`."""
    if tier in ("none", "mono"):
        return ""
    if tier == "truecolor":
        return f"\x1b[38;2;{(rgb >> 16) & 0xFF};{(rgb >> 8) & 0xFF};{rgb & 0xFF}m"
    if tier == "256color":
        return f"\x1b[38;5;{rgb_to_xterm256(rgb)}m"
    if tier == "16color":
        idx = rgb_to_ansi16(rgb)
        code = (30 + idx) if idx < 8 else (90 + (idx - 8))
        return f"\x1b[{code}m"
    return ""


def bg_seq(rgb: int, tier: str = "truecolor") -> str:
    """Emit background ANSI SGR sequence strictly valid for `tier`."""
    if tier in ("none", "mono"):
        return ""
    if tier == "truecolor":
        return f"\x1b[48;2;{(rgb >> 16) & 0xFF};{(rgb >> 8) & 0xFF};{rgb & 0xFF}m"
    if tier == "256color":
        return f"\x1b[48;5;{rgb_to_xterm256(rgb)}m"
    if tier == "16color":
        idx = rgb_to_ansi16(rgb)
        code = (40 + idx) if idx < 8 else (100 + (idx - 8))
        return f"\x1b[{code}m"
    return ""


def _locale_supports_utf8(env: dict[str, str]) -> bool:
    """Check LC_ALL -> LC_CTYPE -> LANG; C / POSIX / non-UTF-8 degrade cleanly to ASCII."""
    for key in ("LC_ALL", "LC_CTYPE", "LANG"):
        val = env.get(key)
        if val is not None and val.strip():
            low = val.strip().lower()
            if low in ("c", "posix"):
                return False
            return "utf-8" in low or "utf8" in low
    return True


def _is_mono_term(term: str) -> bool:
    if term in _MONO_EXACT or "mono" in term:
        return True
    return any(term.startswith(p) for p in _MONO_PREFIXES)


def _is_known_color_term(term: str) -> bool:
    if term in _COLOR_EXACT or any(tok in term for tok in _TRUECOLOR_TERMS) or "256" in term or "color" in term:
        return True
    return any(term.startswith(p) for p in _COLOR_PREFIXES)


def detect_terminal_caps(
    env: dict[str, str] | None = None,
    *,
    is_tty: bool | None = None,
    force_color: bool = False,
    force_ascii: bool = False,
) -> TerminalCaps:
    """Detect color tier and Unicode support safely across all Linux & legacy terminals."""
    src = os.environ if env is None else env
    clean_env = {str(k): str(v) for k, v in src.items() if isinstance(k, str) and v is not None}
    tty = sys.stdout.isatty() if is_tty is None else bool(is_tty)
    raw_term = clean_env.get("TERM", "").strip().lower()
    term = re.sub(r"[^a-z0-9_.+-]", "", raw_term)[:64]
    raw_ct = clean_env.get("COLORTERM", "").strip().lower()
    colorterm = re.sub(r"[^a-z0-9_.+-]", "", raw_ct)[:32]

    interactive = tty and term not in ("", "dumb")
    mono_or_unknown = _is_mono_term(term) or (not _is_known_color_term(term) and colorterm not in ("truecolor", "24bit"))
    # UTF-8 box-drawing disabled on TERM=linux (VGA console), dumb, mono/legacy/unknown VTs, C/POSIX locale, or --ascii.
    unicode_ok = (
        not force_ascii
        and term not in ("dumb", "linux")
        and not mono_or_unknown
        and _locale_supports_utf8(clean_env)
    )

    no_color = bool(clean_env.get("NO_COLOR", ""))
    if force_color:
        color_tier = "truecolor"
    elif no_color or not interactive:
        color_tier = "none"
    elif _is_mono_term(term):
        color_tier = "mono"
    elif colorterm in ("truecolor", "24bit") or any(tok in term for tok in _TRUECOLOR_TERMS):
        color_tier = "truecolor"
    elif "256color" in term or "256" in term:
        color_tier = "256color"
    elif _is_known_color_term(term):
        color_tier = "16color"
    else:
        # Unknown legacy TERM safely degrades to monochrome instead of emitting ANSI colors.
        color_tier = "mono"

    caps = TerminalCaps(
        color_tier=color_tier,
        unicode_ok=unicode_ok,
        interactive=interactive,
        term=term,
        colorterm=colorterm,
        in_tmux=bool(clean_env.get("TMUX")) or term.startswith("tmux"),
        in_screen=bool(clean_env.get("STY")) or term.startswith("screen"),
    )
    return replace(caps, render_tier=resolve_render_tier(caps))


def read_cell_pixels(fd: int) -> tuple[int, int, int, int]:
    """Query `(cols, rows, w_px, h_px)` from TIOCGWINSZ; returns zeroes on error."""
    if not isinstance(fd, int) or fd < 0:
        return (0, 0, 0, 0)
    try:
        raw = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, w_px, h_px = struct.unpack("HHHH", raw)
        return (cols, rows, w_px, h_px)
    except (OSError, ValueError, struct.error):
        return (0, 0, 0, 0)


def build_probe_sequence(*, include_kitty: bool = True) -> bytes:
    """Build single pipelined capability query batch terminated by DA1."""
    seq = b"\x1b[?2026$p\x1b[>0q\x1b[16t\x1b[18t\x1b[19t\x1b[?1006$p\x1b[?1004$p"
    if include_kitty:
        seq += b"\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\"
    return seq + b"\x1b[c"


def _parse_ver_tuple(ver: str) -> tuple[int, ...]:
    """Parse leading numeric version components (e.g. '3.7a' -> (3, 7))."""
    parts: list[int] = []
    for tok in ver.split("."):
        digits = "".join(ch for ch in tok if "0" <= ch <= "9")
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _match_emulator(clean_xt: str) -> tuple[str, str]:
    """Identify emulator slug and sanitized version from a validated XTVERSION body."""
    low = clean_xt.lower()
    emu = next((slug for needle, slug in _EMULATOR_PATTERNS if needle in low), "")
    m_ver = _VERSION_RE.search(low)
    return (emu, m_ver.group(1)[:32] if m_ver else "")


def _supports_osc94(emulator: str, ver_tuple: tuple[int, ...]) -> bool:
    """Return True only for allowlisted terminals/versions with OSC 9;4 progress."""
    if emulator in ("wezterm", "konsole"):
        return True
    if emulator == "ghostty":
        return ver_tuple >= (1, 2)
    if emulator == "kitty":
        return ver_tuple >= (0, 39)
    if emulator == "vte" and ver_tuple:
        return ver_tuple[0] >= 7900 or (ver_tuple[0] == 0 and len(ver_tuple) >= 2 and ver_tuple[1] >= 79)
    return False


def _should_skip_probe(base: TerminalCaps, env: dict[str, str]) -> bool:
    """Return True when terminal probing must be skipped for safety or non-TTY."""
    return (
        not base.interactive or base.color_tier in ("none", "mono") or bool(env.get("NO_COLOR", ""))
        or base.term in _SKIP_PROBE_EXACT or _is_mono_term(base.term) or base.term.startswith(_SKIP_PROBE_PREFIXES)
    )


def parse_probe_response(raw: bytes, base: TerminalCaps) -> TerminalCaps:
    """Pure bounded parser for pipelined terminal capability query replies."""
    in_tmux = base.in_tmux or base.term.startswith("tmux")
    in_screen = base.in_screen or base.term.startswith("screen")
    if base.color_tier in ("none", "mono") or base.term in _SKIP_PROBE_EXACT or _is_mono_term(base.term):
        upd = replace(base, in_tmux=in_tmux, in_screen=in_screen, can_resize_window=False)
        return replace(upd, render_tier=resolve_render_tier(upd))

    ground_b, dcs_bodies, apc_bodies = _parse_top_level_sequences(raw[:_MAX_PROBE_BYTES])
    emulator, emulator_version = base.emulator, base.emulator_version
    for dcs in dcs_bodies:
        if dcs.startswith(b">|"):
            cand = dcs[2:130].decode("latin-1", errors="ignore").strip()
            if cand and _XTVERSION_SAFE_RE.fullmatch(cand):
                emu, ver = _match_emulator(cand)
                emulator = emu or emulator
                emulator_version = ver or emulator_version
                break

    kitty_graphics = base.kitty_graphics or any(
        bool(re.fullmatch(rb"Gi=\d+;OK", apc)) for apc in apc_bodies
    )
    csi_text = ground_b.decode("latin-1", errors="ignore")
    sync_output, sgr_mouse, focus_events = base.sync_output, base.sgr_mouse, base.focus_events
    for m in _DECRQM_RE.finditer(csi_text):
        mode, status = int(m.group(1)), int(m.group(2))
        if status in (1, 2):
            sync_output = sync_output or mode == 2026
            sgr_mouse = sgr_mouse or mode == 1006
            focus_events = focus_events or mode == 1004

    in_tmux = in_tmux or emulator == "tmux"
    in_screen = in_screen or emulator == "screen"
    ver_tuple = _parse_ver_tuple(emulator_version)
    if in_tmux and ver_tuple >= (3, 7):
        sync_output = True

    cell_h_px, cell_w_px = base.cell_h_px, base.cell_w_px
    m_px = _CELL_PX_RE.search(csi_text)
    if m_px and 4 <= int(m_px.group(1)) <= 256 and 2 <= int(m_px.group(2)) <= 128:
        cell_h_px, cell_w_px = int(m_px.group(1)), int(m_px.group(2))

    max_rows, max_cols = base.max_rows, base.max_cols
    m_max = _MAX_CELLS_RE.search(csi_text)
    if m_max and 1 <= int(m_max.group(1)) <= 2000 and 1 <= int(m_max.group(2)) <= 2000:
        max_rows, max_cols = int(m_max.group(1)), int(m_max.group(2))

    m_da = _DA1_RE.search(csi_text)
    sixel_graphics = base.sixel_graphics or (
        bool(m_da) and base.term not in ("dumb", "linux") and "4" in m_da.group(1).split(";")
    )
    sextants_ok = emulator in _SEXTANT_EMULATORS and base.unicode_ok
    osc94_progress = _supports_osc94(emulator, ver_tuple)
    can_resize_window = (
        base.interactive and not in_tmux and not in_screen
        and base.term not in ("dumb", "linux") and emulator in _RESIZE_EMULATORS
    )
    updated = replace(
        base, sync_output=sync_output, emulator=emulator, emulator_version=emulator_version,
        in_tmux=in_tmux, in_screen=in_screen, sgr_mouse=sgr_mouse, focus_events=focus_events,
        osc94_progress=osc94_progress, sextants_ok=sextants_ok, kitty_graphics=kitty_graphics,
        sixel_graphics=sixel_graphics, cell_w_px=cell_w_px, cell_h_px=cell_h_px,
        max_rows=max_rows, max_cols=max_cols, can_resize_window=can_resize_window,
    )
    return replace(updated, render_tier=resolve_render_tier(updated))


def _caps_cache_key(base: TerminalCaps) -> dict[str, object]:
    return {
        "schema": _CACHE_SCHEMA_VERSION, "term": base.term,
        "colorterm": base.colorterm, "color_tier": base.color_tier, "unicode_ok": base.unicode_ok,
    }


def _close_quietly(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _load_caps_cache(cache_path: Path, base: TerminalCaps) -> TerminalCaps | None:
    """Safely load private 0600 regular-file tui-caps.json cache (no symlinks/hardlinks/symlinked parent)."""
    dir_fd = -1
    fd = -1
    try:
        dir_fd = os.open(cache_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        st_dir = os.fstat(dir_fd)
        if (not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.getuid()
                or (st_dir.st_mode & 0o022) != 0):
            return None
        fd = os.open(cache_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
                or (st.st_mode & 0o077) != 0 or st.st_size > _CACHE_MAX_BYTES):
            return None
        raw = os.read(fd, _CACHE_MAX_BYTES + 1)
        payload = json.loads(raw.decode("utf-8")) if len(raw) <= _CACHE_MAX_BYTES else None
        if not isinstance(payload, dict) or payload.get("key") != _caps_cache_key(base):
            return None
        vals = payload.get("caps")
        if not isinstance(vals, dict):
            return None
        emu, ver = str(vals.get("emulator", ""))[:32], str(vals.get("emulator_version", ""))[:32]
        if (emu and not _XTVERSION_SAFE_RE.fullmatch(emu)) or (ver and not _XTVERSION_SAFE_RE.fullmatch(ver)):
            return None
        kwargs: dict[str, object] = {k: bool(vals.get(k, False)) for k in _CAP_BOOL_FIELDS}
        in_tmux_eff = bool(kwargs["in_tmux"]) or base.in_tmux or base.term.startswith("tmux") or emu == "tmux"
        in_screen_eff = bool(kwargs["in_screen"]) or base.in_screen or base.term.startswith("screen") or emu == "screen"
        kwargs["in_tmux"] = in_tmux_eff
        kwargs["in_screen"] = in_screen_eff
        kwargs["can_resize_window"] = (
            bool(kwargs["can_resize_window"])
            and base.interactive
            and not in_tmux_eff
            and not in_screen_eff
            and base.term not in ("dumb", "linux", "")
            and not base.term.startswith(("tmux", "screen", "vt"))
            and emu in _RESIZE_EMULATORS
        )
        kwargs.update(
            emulator=emu, emulator_version=ver,
            cell_w_px=max(2, min(128, int(vals.get("cell_w_px", base.cell_w_px)))),
            cell_h_px=max(4, min(256, int(vals.get("cell_h_px", base.cell_h_px)))),
            max_rows=max(0, min(2000, int(vals.get("max_rows", 0)))),
            max_cols=max(0, min(2000, int(vals.get("max_cols", 0)))),
        )
        loaded = replace(base, **kwargs)  # type: ignore[arg-type]
        return replace(loaded, render_tier=resolve_render_tier(loaded))
    except (OSError, ValueError, TypeError):
        return None
    finally:
        _close_quietly(fd)
        _close_quietly(dir_fd)


def _save_caps_cache(cache_path: Path, base: TerminalCaps, caps: TerminalCaps) -> None:
    """Atomically persist 0600 O_NOFOLLOW capability cache without leaving temp orphans."""
    parent, tmp_path, fd = cache_path.parent, "", -1
    try:
        if not parent.is_dir() or parent.is_symlink():
            return
        body = {k: getattr(caps, k) for k in _CAP_BOOL_FIELDS}
        body.update(
            emulator=caps.emulator, emulator_version=caps.emulator_version,
            cell_w_px=caps.cell_w_px, cell_h_px=caps.cell_h_px,
            max_rows=caps.max_rows, max_cols=caps.max_cols,
        )
        data = json.dumps({"key": _caps_cache_key(base), "caps": body}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        fd, tmp_path = tempfile.mkstemp(prefix=".tui-caps.", suffix=".tmp", dir=str(parent))
        os.fchmod(fd, 0o600)
        view, written = memoryview(data), 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, cache_path)
        tmp_path = ""
    except OSError:
        pass
    finally:
        _close_quietly(fd)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def probe_terminal_caps(
    base: TerminalCaps,
    *,
    fd_in: int | None = None,
    fd_out: int | None = None,
    cache_path: str | Path | None = None,
    timeout_ms: int = 40,
    allow_kitty: bool = True,
) -> TerminalCaps:
    """Actively probe TTY capabilities within bounded deadline and 4,096 B buffer."""
    in_ssh = any(os.environ.get(k) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))
    in_tmux = base.in_tmux or bool(os.environ.get("TMUX")) or base.term.startswith("tmux")
    in_screen = base.in_screen or bool(os.environ.get("STY")) or base.term.startswith("screen")
    seed = replace(base, in_tmux=in_tmux, in_screen=in_screen)
    if _should_skip_probe(seed, os.environ):
        return replace(seed, can_resize_window=False, render_tier=resolve_render_tier(seed))

    cpath = Path(cache_path) if cache_path is not None else None
    if cpath is not None:
        cached = _load_caps_cache(cpath, seed)
        if cached is not None:
            if in_ssh or in_tmux or in_screen:
                cached = replace(cached, in_tmux=in_tmux, in_screen=in_screen, can_resize_window=False)
            return replace(cached, render_tier=resolve_render_tier(cached))

    rfd = sys.stdin.fileno() if fd_in is None else fd_in
    wfd = sys.stdout.fileno() if fd_out is None else fd_out
    try:
        if not (os.isatty(rfd) and os.isatty(wfd)):
            return replace(seed, can_resize_window=False, render_tier=resolve_render_tier(seed))
    except OSError:
        return replace(seed, can_resize_window=False, render_tier=resolve_render_tier(seed))

    buf, orig_attr = bytearray(), None
    try:
        orig_attr = termios.tcgetattr(rfd)
        raw_attr = termios.tcgetattr(rfd)
        raw_attr[0] &= ~(termios.ICRNL | termios.IXON | termios.BRKINT | termios.INPCK | termios.ISTRIP)
        raw_attr[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN | termios.ISIG)
        raw_attr[6][termios.VMIN], raw_attr[6][termios.VTIME] = 0, 0
        termios.tcsetattr(rfd, termios.TCSANOW, raw_attr)
        probe = build_probe_sequence(include_kitty=allow_kitty)
        view, sent = memoryview(probe), 0
        while sent < len(view):
            sent += os.write(wfd, view[sent:])
        deadline = time.monotonic() + max(1, int(timeout_ms)) / 1000.0
        while len(buf) < _MAX_PROBE_BYTES:
            rem = deadline - time.monotonic()
            if rem <= 0 or not select.select([rfd], [], [], rem)[0]:
                break
            chunk = os.read(rfd, _MAX_PROBE_BYTES - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
            if _DA1_BYTES_RE.search(_strip_non_csi_strings_bytes(bytes(buf))):
                break
    except (OSError, termios.error):
        return replace(seed, can_resize_window=False, render_tier=resolve_render_tier(seed))
    finally:
        if orig_attr is not None:
            try:
                termios.tcsetattr(rfd, termios.TCSANOW, orig_attr)
            except (OSError, termios.error):
                pass

    parsed = parse_probe_response(bytes(buf), seed)
    cols, rows, w_px, h_px = read_cell_pixels(wfd)
    if (cols > 0 and rows > 0 and w_px > 0 and h_px > 0
            and parsed.cell_w_px == base.cell_w_px and parsed.cell_h_px == base.cell_h_px):
        cw, ch = w_px // cols, h_px // rows
        if 2 <= cw <= 128 and 4 <= ch <= 256:
            parsed = replace(parsed, cell_w_px=cw, cell_h_px=ch)
    if in_ssh:
        parsed = replace(parsed, can_resize_window=False)
    parsed = replace(parsed, render_tier=resolve_render_tier(parsed))
    if cpath is not None and buf:
        _save_caps_cache(cpath, seed, parsed)
    return parsed


def osc_title_seq(title: str) -> str:
    """Return a sanitized OSC 2 window title sequence."""
    clean = sanitize_terminal_text(title, unicode_ok=True, max_len=128)
    return f"\x1b]2;{clean}\x07"


def osc_progress_seq(state: int, pct: int = 0) -> str:
    """Return a clamped OSC 9;4 taskbar progress sequence (`state` 0..4, `pct` 0..100)."""
    st = max(0, min(4, int(state)))
    pr = max(0, min(100, int(pct)))
    return f"\x1b]9;4;{st};{pr}\x07"


def sanitize_terminal_text(value: object, *, unicode_ok: bool = True, max_len: int = 4096) -> str:
    """Strip 7-bit/8-bit ECMA-48 controls, C0/C1, Bidi, fillers, Unicode tags & Zalgo combining bombs."""
    raw = str(value)
    if len(raw) > max_len * 2:
        raw = raw[: max_len * 2]
    stripped = _CTRL_SEQ_RE.sub("", raw)
    out: list[str] = []
    combining_run = 0
    for ch in stripped:
        cp = ord(ch)
        if cp < 0x20 or (0x7F <= cp <= 0x9F):
            out.append(" ")
            combining_run = 0
            continue
        if cp in _FORBIDDEN_CODEPOINTS or (0xE0000 <= cp <= 0xE007F) or (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            continue
        if cat in ("Mn", "Me"):
            if not out or combining_run >= _MAX_COMBINING_PER_BASE:
                continue
            combining_run += 1
            out.append(ch)
        else:
            combining_run = 0
            out.append(ch if ch.isprintable() else " ")
        if len(out) >= max_len:
            break
    text = "".join(out)
    if not unicode_ok:
        text = text.translate(str.maketrans({"·": "-", "—": "-", "…": "...", "’": "'", "‘": "'", "“": '"', "”": '"'}))
        text = text.encode("ascii", "replace").decode("ascii")
    return text


class SigwinchWakeup:
    """Zero-polling SIGWINCH resize wakeup pipe for event-driven select() loops (0 idle wakes/hr)."""

    def __init__(self) -> None:
        self._rfd: int = -1
        self._wfd: int = -1
        self._prev_wakeup: int = -1
        self._prev_handler: object = None
        self._handler_installed: bool = False
        self._wakeup_installed: bool = False
        self._active: bool = False

    @property
    def fd(self) -> int:
        return self._rfd

    def __enter__(self) -> "SigwinchWakeup":
        if self._active or not hasattr(signal, "SIGWINCH"):
            return self
        try:
            rfd, wfd = os.pipe()
            os.set_blocking(rfd, False)
            os.set_blocking(wfd, False)
            os.set_inheritable(rfd, False)
            os.set_inheritable(wfd, False)
            self._rfd, self._wfd = rfd, wfd
            self._prev_handler = signal.signal(signal.SIGWINCH, lambda *_: None)
            self._handler_installed = True
            self._prev_wakeup = signal.set_wakeup_fd(wfd, warn_on_full_buffer=False)
            self._wakeup_installed = True
            self._active = True
        except (OSError, ValueError):
            self._cleanup()
        return self

    def drain(self) -> bool:
        """Drain pending wakeup signal bytes; return True if any resize wakeup arrived."""
        if self._rfd < 0:
            return False
        got = False
        while True:
            try:
                chunk = os.read(self._rfd, 256)
                if not chunk:
                    break
                got = True
            except BlockingIOError:
                break
            except OSError:
                break
        return got

    def _cleanup(self) -> None:
        if self._wakeup_installed:
            try:
                signal.set_wakeup_fd(self._prev_wakeup)
            except (OSError, ValueError):
                pass
            self._wakeup_installed = False
        if self._handler_installed and self._prev_handler is not None:
            try:
                signal.signal(signal.SIGWINCH, self._prev_handler)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass
            self._handler_installed = False
            self._prev_handler = None
        self._active = False
        for fd in (self._rfd, self._wfd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._rfd = self._wfd = -1

    def __exit__(self, *_exc: object) -> None:
        self._cleanup()


_SPECIFIC_ERR_RE = re.compile(
    r"^(?:"
    r"sudo:\s|"
    r"E:\s|"
    r"dpkg:\s+error\b|"
    r"Setup stopped\b|"
    r"CMake Error\b|"
    r"error\[E\d+\]:\s|"
    r"thread\s+'[^']*'.*\bpanicked at\b|"
    r"[^\s:]+:\d+(?::\d+)?:\s*(?:fatal\s+)?error:"
    r")",
    re.IGNORECASE,
)
_SUMMARY_ERR_RE = re.compile(
    r"^(?:error:\s|fatal(?:\s+error)?:\s|failed to\b)",
    re.IGNORECASE,
)
_WRAPPER_ERR_RE = re.compile(
    r"^(?:subprocess\.CalledProcessError:|Traceback \(most recent call last\):|Caused by:|warning:\s+build failed)",
    re.IGNORECASE,
)


def classify_error_line(text: object) -> str:
    """Classify one sanitized build/installer line as `specific`, `summary`, `wrapper`, or ``."""
    clean = str(text or "").strip()
    if not clean:
        return ""
    if _WRAPPER_ERR_RE.match(clean):
        return "wrapper"
    if _SPECIFIC_ERR_RE.match(clean):
        return "specific"
    if _SUMMARY_ERR_RE.match(clean):
        return "summary"
    return ""


def build_failure_callout_lines(
    specific_error: str,
    first_error: str,
    last_error: str,
    recent_raw: Sequence[str],
    log_path: object,
) -> list[str]:
    """Order failure callout lines with root-cause diagnostics before wrapper noise."""
    ordered: list[str] = []
    for cand in (specific_error, first_error, last_error):
        val = str(cand or "").strip()
        if val and val not in ordered:
            ordered.append(val)
    if not ordered:
        for cand in recent_raw:
            val = str(cand or "").strip()
            if val and val not in ordered:
                ordered.append(val)
    elif recent_raw:
        tail = str(recent_raw[-1] or "").strip()
        if tail and tail not in ordered and classify_error_line(tail) != "wrapper":
            ordered.append(tail)
    ordered.append(f"Full log: {log_path}")
    return ordered

