# SPDX-License-Identifier: GPL-2.0-only
"""Terminal capability negotiation, perceptual palette degradation, ECMA-48/Bidi sanitization & zero-poll SIGWINCH."""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import signal
import sys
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


@dataclass(frozen=True)
class TerminalCaps:
    """Negotiated terminal rendering capabilities for calm cross-terminal fidelity."""

    color_tier: str   # "truecolor" | "256color" | "16color" | "mono" | "none"
    unicode_ok: bool
    interactive: bool
    term: str
    colorterm: str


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

    return TerminalCaps(
        color_tier=color_tier,
        unicode_ok=unicode_ok,
        interactive=interactive,
        term=term,
        colorterm=colorterm,
    )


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
        if cp in _FORBIDDEN_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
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
