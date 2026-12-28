# SPDX-License-Identifier: GPL-2.0-only
"""Layer-2 responsive window manager, hit-testing, FocusRing, SGR 1006 input decoder & XTWINOPS sizer."""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import time
from typing import Any, Callable, Sequence

from installer_tui_term import _RESIZE_EMULATORS, read_cell_pixels

_MAX_ESC_BUF = 64
_MAX_STR_BUF = 4096
_DEFAULT_SAFE_MAX_COLS = 240
_DEFAULT_SAFE_MAX_ROWS = 80
_SGR_MOUSE_RE = re.compile(rb"^\[<(\d+);(\d+);(\d+)([Mm])$")
_CSI_TILDE_MAP = {
    b"1": "Home", b"2": "Insert", b"3": "Delete", b"4": "End",
    b"5": "PgUp", b"6": "PgDn", b"7": "Home", b"8": "End", b"21": "F10",
}
_CSI_FINAL_MAP = {
    b"A": "Up", b"B": "Down", b"C": "Right", b"D": "Left",
    b"H": "Home", b"F": "End", b"Z": "Shift+Tab",
}
_PAGE_PREFS: dict[str, tuple[int, int]] = {
    "menu": (104, 30),
    "progress": (104, 30),
    "dashboard": (104, 30),
    "preview": (98, 28),
    "complete": (92, 24),
    "error": (92, 24),
    "modal": (64, 14),
    "confirm": (68, 16),
}
_MIN_WIN_W = 24
_MIN_WIN_H = 8


@dataclass(frozen=True)
class DialogRect:
    """Clamped viewport rectangle in 0-indexed terminal cells."""
    x: int
    y: int
    w: int
    h: int


@dataclass(frozen=True)
class HitRegion:
    """Clickable 0-indexed inclusive rectangle mapped to a semantic action."""
    x0: int
    y0: int
    x1: int
    y1: int
    kind: str
    target: str = ""


@dataclass(frozen=True)
class InputEvent:
    """Decoded keyboard, SGR 1006 mouse, or focus event."""
    kind: str
    value: str = ""
    button: int = 0
    x: int = 0
    y: int = 0
    pressed: bool = False
    motion: bool = False


def classify_breakpoint(cols: int, rows: int) -> str:
    """Classify terminal dimensions into one of five LunaTUI responsive breakpoints."""
    c, r = max(0, int(cols)), max(0, int(rows))
    if c >= 112 and r >= 34:
        return "xl_desktop"
    if c >= 84 and r >= 26:
        return "standard_floating"
    if c >= 60 and r >= 18:
        return "compact_edge"
    if c >= 40 and r >= 12:
        return "minimal_narrow"
    return "micro_plain"


def _clamp_rect(x: int, y: int, w: int, h: int, cols: int, rows: int) -> DialogRect:
    """Clamp rectangle strictly inside `(0..cols, 0..rows)` with `w >= 1, h >= 1`."""
    vc, vr = max(1, int(cols)), max(1, int(rows))
    cw = max(1, min(vc, int(w)))
    ch = max(1, min(vr, int(h)))
    cx = max(0, min(vc - cw, int(x)))
    cy = max(0, min(vr - ch, int(y)))
    return DialogRect(cx, cy, cw, ch)


def fit_page(
    page_kind: str,
    term_cols: int,
    term_rows: int,
    cell_aspect: float = 2.0,
    *,
    user_rect: DialogRect | None = None,
    maximized: bool = False,
) -> tuple[DialogRect, str]:
    """Compute aspect-corrected clamped dialog rect and breakpoint, reserving taskbar row."""
    cols, rows = max(1, int(term_cols)), max(1, int(term_rows))
    bp = classify_breakpoint(cols, rows)
    avail_h = max(1, rows - 1) if rows >= 2 else rows

    if maximized or bp in ("compact_edge", "minimal_narrow", "micro_plain"):
        return _clamp_rect(0, 0, cols, avail_h, cols, avail_h), bp

    if user_rect is not None:
        min_w, min_h = min(cols, _MIN_WIN_W), min(avail_h, _MIN_WIN_H)
        uw = max(min_w, min(cols, int(user_rect.w)))
        uh = max(min_h, min(avail_h, int(user_rect.h)))
        return _clamp_rect(user_rect.x, user_rect.y, uw, uh, cols, avail_h), bp

    pref_w, pref_h = _PAGE_PREFS.get(str(page_kind).lower(), (100, 28))
    aspect = max(1.0, min(3.5, float(cell_aspect or 2.0)))
    # Adjust height slightly on tall/squat fonts while staying balanced on 2:1 cell grids.
    scaled_h = max(10, int(round(pref_h * (2.0 / aspect))))
    margin_x = 8 if bp == "xl_desktop" else 4
    margin_y = 4 if bp == "xl_desktop" else 2
    dw = max(min(cols, _MIN_WIN_W), min(pref_w, cols - margin_x))
    dh = max(min(avail_h, _MIN_WIN_H), min(scaled_h, avail_h - margin_y))
    dx = max(0, (cols - dw) // 2)
    dy = max(0, (avail_h - dh) // 2)
    return _clamp_rect(dx, dy, dw, dh, cols, avail_h), bp


class WindowManager:
    """Tracks dialog geometry, drag-move/resize, maximize/restore, scroll, focus & hit regions."""

    _ACTION_ALIASES = {
        "option": "toggle", "toggle": "toggle",
        "btn_min": "minimize", "minimize": "minimize",
        "btn_max": "maximize", "maximize": "maximize",
        "btn_close": "close", "close": "close",
        "btn_install": "install", "install": "install",
        "btn_max_all": "max_all", "max_all": "max_all",
        "btn_uninstall": "uninstall", "uninstall": "uninstall",
        "btn_purge": "purge", "purge": "purge",
        "modal_ok": "modal_ok", "modal_cancel": "modal_cancel",
        "modal_link": "modal_link",
        "titlebar": "titlebar",
        "resize_grip": "resize", "resize": "resize",
    }

    def __init__(self) -> None:
        self.user_rect: DialogRect | None = None
        self.maximized: bool = False
        self.restore_rect: DialogRect | None = None
        self.drag_mode: str | None = None  # "move" | "resize" | None
        self._drag_origin: tuple[int, int] = (0, 0)
        self._drag_start_rect: DialogRect | None = None
        self.scroll_offset: int = 0
        self.focused: bool = True
        self.hit_regions: list[Any] = []
        self.last_rect: DialogRect | None = None
        self._last_viewport: tuple[int, int] = (80, 24)

    def resolve_rect(self, page_kind: str, cols: int, rows: int, cell_aspect: float = 2.0) -> tuple[DialogRect, str]:
        """Resolve dialog rect preserving `user_rect` (clamped) across outer resizes."""
        self._last_viewport = (max(1, int(cols)), max(1, int(rows)))
        rect, bp = fit_page(page_kind, cols, rows, cell_aspect, user_rect=self.user_rect, maximized=self.maximized)
        self.last_rect = rect
        return rect, bp

    def toggle_maximize(self, page_kind: str, cols: int, rows: int, cell_aspect: float = 2.0) -> DialogRect:
        """Toggle `[□]` maximized state, preserving pre-maximize `restore_rect`."""
        if not self.maximized:
            cur, _ = self.resolve_rect(page_kind, cols, rows, cell_aspect)
            self.restore_rect = cur
            self.maximized = True
        else:
            self.maximized = False
            if self.restore_rect is not None:
                self.user_rect = self.restore_rect
        rect, _ = self.resolve_rect(page_kind, cols, rows, cell_aspect)
        return rect

    def hit_at(self, x: int, y: int) -> Any | None:
        """Return topmost matching HitRegion (reverse paint order) at 0-indexed `(x, y)`."""
        for reg in reversed(self.hit_regions):
            if reg.x0 <= x <= reg.x1 and reg.y0 <= y <= reg.y1:
                return reg
        return None

    def _finish_drag(self) -> None:
        self.drag_mode = None
        self._drag_start_rect = None

    def _apply_drag(self, x: int, y: int, cols: int, rows: int) -> tuple[Any, ...] | None:
        if self._drag_start_rect is None:
            return None
        ox, oy = self._drag_origin
        dx, dy = x - ox, y - oy
        sr = self._drag_start_rect
        avail_h = max(1, rows - 1) if rows >= 2 else rows
        if self.drag_mode == "move":
            new_r = _clamp_rect(sr.x + dx, sr.y + dy, sr.w, sr.h, cols, avail_h)
            self.user_rect = new_r
            self.last_rect = new_r
            return ("move", new_r.x, new_r.y)
        if self.drag_mode == "resize":
            min_w, min_h = min(cols, _MIN_WIN_W), min(avail_h, _MIN_WIN_H)
            nw = max(min_w, min(cols - sr.x, sr.w + dx))
            nh = max(min_h, min(avail_h - sr.y, sr.h + dy))
            new_r = _clamp_rect(sr.x, sr.y, nw, nh, cols, avail_h)
            self.user_rect = new_r
            self.last_rect = new_r
            return ("resize", new_r.w, new_r.h)
        return None

    def handle_mouse(self, ev: InputEvent, *, cols: int = 0, rows: int = 0) -> tuple[Any, ...] | None:
        """Translate decoded mouse event into a structured UI action tuple (or None)."""
        if ev.kind != "mouse":
            return None
        vc = cols if cols > 0 else self._last_viewport[0]
        vr = rows if rows > 0 else self._last_viewport[1]

        # Wheel scroll (SGR buttons 64=up, 65=down)
        if ev.button == 64:
            self.scroll_offset += 3
            return ("scroll", 3)
        if ev.button == 65:
            self.scroll_offset = max(0, self.scroll_offset - 3)
            return ("scroll", -3)

        # Active drag continuation / completion
        if self.drag_mode is not None:
            if not ev.pressed and not ev.motion:
                act = self._apply_drag(ev.x, ev.y, vc, vr)
                self._finish_drag()
                return act
            if ev.motion:
                return self._apply_drag(ev.x, ev.y, vc, vr)
            return None

        # Zero hover wakeups when using ?1002h: ignore pure hover motion.
        if ev.motion or not ev.pressed or (ev.button & 3) != 0:
            return None

        hit = self.hit_at(ev.x, ev.y)
        if hit is None:
            return None
        canon = self._ACTION_ALIASES.get(hit.kind, hit.kind)
        if canon in ("titlebar", "resize") and self.last_rect is not None and not self.maximized:
            self.drag_mode = "move" if canon == "titlebar" else "resize"
            self._drag_origin = (ev.x, ev.y)
            self._drag_start_rect = self.last_rect
            return None
        if canon == "toggle":
            return ("toggle", hit.target)
        if canon == "modal_link":
            return ("modal_link", hit.target)
        if canon in ("minimize", "maximize", "close", "install", "max_all", "uninstall", "purge", "modal_ok", "modal_cancel"):
            if canon == "maximize":
                self.toggle_maximize("menu", vc, vr)
            return (canon,)
        return None


class FocusRing:
    """Cyclic keyboard focus ring supporting Tab, Shift+Tab, Up, Down, Home & End."""

    def __init__(self, items: Sequence[str] = ()) -> None:
        self._items: list[str] = [str(i) for i in items]
        self._idx: int = 0

    @property
    def current(self) -> str | None:
        """Return currently focused item ID, or None if ring is empty."""
        return self._items[self._idx] if self._items else None

    def set_items(self, items: Sequence[str]) -> str | None:
        """Replace items while preserving focus on the current ID if still present."""
        prev = self.current
        self._items = [str(i) for i in items]
        if not self._items:
            self._idx = 0
            return None
        self._idx = self._items.index(prev) if prev in self._items else 0
        return self._items[self._idx]

    def next(self) -> str | None:
        """Advance focus forward (wrapping cleanly)."""
        if not self._items:
            return None
        self._idx = (self._idx + 1) % len(self._items)
        return self._items[self._idx]

    def prev(self) -> str | None:
        """Move focus backward (wrapping cleanly)."""
        if not self._items:
            return None
        self._idx = (self._idx - 1) % len(self._items)
        return self._items[self._idx]

    def home(self) -> str | None:
        """Jump focus to the first item."""
        if not self._items:
            return None
        self._idx = 0
        return self._items[0]

    def end(self) -> str | None:
        """Jump focus to the last item."""
        if not self._items:
            return None
        self._idx = len(self._items) - 1
        return self._items[self._idx]


class InputDecoder:
    """Streaming decoder for UTF-8 chars, SGR 1006 mouse, CSI I/O focus & nav keys."""

    def __init__(self) -> None:
        self._esc = bytearray()
        self._utf8 = bytearray()
        self._in_esc = False
        self._discard_esc = False
        self._str_mode = ""  # "" | "osc" | "dcs"
        self._str_esc = False
        self._str_len = 0

    def _utf8_expected_len(self, lead: int) -> int:
        if lead < 0x80:
            return 1
        if 0xC2 <= lead <= 0xDF:
            return 2
        if 0xE0 <= lead <= 0xEF:
            return 3
        if 0xF0 <= lead <= 0xF4:
            return 4
        return 0

    def _decode_csi(self, body: bytes) -> InputEvent | None:
        if not body:
            return None
        final = body[-1:]
        m_sgr = _SGR_MOUSE_RE.match(body)
        if m_sgr:
            cb, cx, cy, term = int(m_sgr.group(1)), int(m_sgr.group(2)), int(m_sgr.group(3)), m_sgr.group(4)
            # Reject out-of-range coordinates and invalid/reserved SGR 1006 button codes.
            base_btn = cb & ~0x3C  # clear Shift(4), Alt(8), Ctrl(16), Motion(32)
            if cx < 1 or cy < 1 or cb < 0 or cb > 255 or base_btn not in (0, 1, 2, 3, 64, 65, 66, 67):
                return None
            return InputEvent(
                kind="mouse", button=cb, x=cx - 1, y=cy - 1,
                pressed=(term == b"M"), motion=bool(cb & 32),
            )
        if body == b"[I":
            return InputEvent(kind="focus", value="in")
        if body == b"[O":
            return InputEvent(kind="focus", value="out")
        if body in (b"OH", b"OF"):
            return InputEvent(kind="key", value="Home" if body == b"OH" else "End")
        if final == b"~" and body.startswith(b"["):
            num = body[1:-1].split(b";", 1)[0]
            if num in _CSI_TILDE_MAP:
                return InputEvent(kind="key", value=_CSI_TILDE_MAP[num])
            return None
        if final in _CSI_FINAL_MAP and body.startswith(b"["):
            return InputEvent(kind="key", value=_CSI_FINAL_MAP[final])
        return None

    def _feed_str_byte(self, b: int) -> None:
        """Consume OSC/DCS/SOS/PM/APC payload byte until BEL/ST/CAN/SUB (O(1) memory)."""
        if self._str_esc:
            self._str_esc = False
            if b == 0x5C:  # ST: ESC \
                self._str_mode = ""
                self._str_len = 0
                return
            if b == 0x1B:
                self._str_esc = True
                return
            return
        if b == 0x07 and self._str_mode == "osc":
            self._str_mode = ""
            self._str_len = 0
            return
        if b in (0x9C, 0x18, 0x1A):  # 8-bit ST, CAN, SUB
            self._str_mode = ""
            self._str_len = 0
            return
        if b == 0x1B:
            self._str_esc = True
            return
        if self._str_len < _MAX_STR_BUF:
            self._str_len += 1

    def _feed_esc_byte(self, b: int) -> tuple[bool, InputEvent | None, bool]:
        """Feed one byte inside ESC sequence; returns `(done, event, reprocess_b)`."""
        if self._discard_esc:
            if 0x40 <= b <= 0x7E or b < 0x20:
                self._discard_esc = False
                return True, None, False
            return False, None, False
        if not self._esc:
            if b == 0x1B:
                # Double-ESC: emit first Esc, stay in ESC state for following sequence.
                return False, InputEvent(kind="key", value="Esc"), False
            if b == ord("]"):
                self._str_mode = "osc"
                self._str_esc = False
                self._str_len = 0
                return True, None, False
            if b in (ord("P"), ord("X"), ord("^"), ord("_")):
                self._str_mode = "dcs"
                self._str_esc = False
                self._str_len = 0
                return True, None, False
            if b in (ord("["), ord("O")):
                self._esc.append(b)
                return False, None, False
            return True, InputEvent(kind="key", value="Esc"), True
        self._esc.append(b)
        if len(self._esc) > _MAX_ESC_BUF:
            self._esc.clear()
            if 0x40 <= b <= 0x7E or b < 0x20:
                return True, None, False
            self._discard_esc = True
            return False, None, False
        buf = bytes(self._esc)
        if buf.startswith(b"O") and len(buf) == 2:
            ev = self._decode_csi(buf)
            self._esc.clear()
            return True, ev, False
        if buf.startswith(b"["):
            if 0x40 <= b <= 0x7E:
                ev = self._decode_csi(buf)
                self._esc.clear()
                return True, ev, False
            return False, None, False
        self._esc.clear()
        return True, None, False

    def _feed_single_byte(self, b: int, out: list[InputEvent]) -> None:
        if b == 0x1B:
            self._utf8.clear()
            self._in_esc = True
            self._esc.clear()
            return
        if b == 0x9D:
            self._utf8.clear()
            self._str_mode = "osc"
            self._str_esc = False
            self._str_len = 0
            return
        if b in (0x90, 0x98, 0x9E, 0x9F):
            self._utf8.clear()
            self._str_mode = "dcs"
            self._str_esc = False
            self._str_len = 0
            return
        if b < 0x80:
            self._utf8.clear()
            if b in (0x0D, 0x0A):
                out.append(InputEvent(kind="key", value="Enter"))
            elif b == 0x09:
                out.append(InputEvent(kind="key", value="Tab"))
            elif b == 0x20:
                out.append(InputEvent(kind="key", value="Space"))
            elif b in (0x7F, 0x08):
                out.append(InputEvent(kind="key", value="Backspace"))
            elif b == 0x03:
                out.append(InputEvent(kind="key", value="Ctrl+C"))
            elif b == 0x04:
                out.append(InputEvent(kind="key", value="Ctrl+D"))
            elif b == 0x15:
                out.append(InputEvent(kind="key", value="Ctrl+U"))
            elif 0x20 < b < 0x7F:
                out.append(InputEvent(kind="key", value=chr(b)))
            return
        if not self._utf8:
            exp = self._utf8_expected_len(b)
            if exp == 0:
                return
            self._utf8.append(b)
        elif 0x80 <= b <= 0xBF:
            self._utf8.append(b)
            exp = self._utf8_expected_len(self._utf8[0])
            if len(self._utf8) >= exp:
                try:
                    out.append(InputEvent(kind="key", value=bytes(self._utf8).decode("utf-8")))
                except UnicodeDecodeError:
                    pass
                self._utf8.clear()
        else:
            self._utf8.clear()
            if self._utf8_expected_len(b) > 0:
                self._utf8.append(b)

    def feed(self, data: bytes) -> list[InputEvent]:
        """Consume raw PTY byte chunk and return all completed InputEvent objects."""
        out: list[InputEvent] = []
        for b in data:
            if self._str_mode:
                self._feed_str_byte(b)
                continue
            if self._in_esc:
                done, ev, reprocess_b = self._feed_esc_byte(b)
                if ev is not None:
                    out.append(ev)
                if done:
                    self._in_esc = False
                    if reprocess_b:
                        self._feed_single_byte(b, out)
                continue
            self._feed_single_byte(b, out)
        return out

    def flush(self) -> list[InputEvent]:
        """Flush buffered lone ESC on idle timeout; discard corrupt partial sequences."""
        out: list[InputEvent] = []
        if self._in_esc:
            if len(self._esc) == 0 and not self._discard_esc:
                out.append(InputEvent(kind="key", value="Esc"))
            self._esc.clear()
            self._in_esc = False
            self._discard_esc = False
        self._str_mode = ""
        self._str_esc = False
        self._str_len = 0
        self._utf8.clear()
        return out


class OuterWindowSizer:
    """Opt-in XTWINOPS `CSI 8 ; r ; c t` window sizer with strict safety & restore-if-unchanged gates."""

    def __init__(self, *, enabled: bool = False, caps: Any | None = None,
                 env: dict[str, str] | None = None, fd_out: int | None = None) -> None:
        self.enabled = bool(enabled)
        self._caps = caps
        self._env = os.environ if env is None else env
        self._fd_out = fd_out
        self.orig_size: tuple[int, int] | None = None
        self.applied_size: tuple[int, int] | None = None

    def is_eligible(self) -> bool:
        """Return True only when opt-in enabled and terminal safely supports XTWINOPS resize."""
        if not self.enabled or self._caps is None:
            return False
        if not getattr(self._caps, "can_resize_window", False):
            return False
        if getattr(self._caps, "in_tmux", False) or getattr(self._caps, "in_screen", False):
            return False
        term_name = getattr(self._caps, "term", "")
        if term_name in ("linux", "dumb", "") or term_name.startswith(("tmux", "screen", "vt")):
            return False
        if getattr(self._caps, "emulator", "") not in _RESIZE_EMULATORS:
            return False
        if any(self._env.get(k) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "TMUX", "STY")):
            return False
        return True

    def clamp_target(self, target_cols: int, target_rows: int, max_cols: int = 0, max_rows: int = 0) -> tuple[int, int]:
        """Clamp requested `(cols, rows)` to <= 85% of `CSI 19 t` maximum screen cells (or safe ceiling)."""
        mc = max_cols if max_cols > 0 else int(getattr(self._caps, "max_cols", 0) or 0)
        mr = max_rows if max_rows > 0 else int(getattr(self._caps, "max_rows", 0) or 0)
        tc, tr = max(1, int(target_cols)), max(1, int(target_rows))
        tc = min(tc, max(1, int(mc * 0.85)) if mc > 0 else _DEFAULT_SAFE_MAX_COLS)
        tr = min(tr, max(1, int(mr * 0.85)) if mr > 0 else _DEFAULT_SAFE_MAX_ROWS)
        return (tc, tr)

    def _default_write(self, seq: bytes) -> None:
        if self._fd_out is not None and self._fd_out >= 0:
            os.write(self._fd_out, seq)

    def _default_get_size(self) -> tuple[int, int] | None:
        if self._fd_out is None or self._fd_out < 0:
            return None
        c, r, _wp, _hp = read_cell_pixels(self._fd_out)
        return (c, r) if (c > 0 and r > 0) else None

    def apply(
        self,
        target_cols: int,
        target_rows: int,
        *,
        orig_size: tuple[int, int] | None = None,
        write_fn: Callable[[bytes], Any] | None = None,
        get_size_fn: Callable[[], tuple[int, int] | None] | None = None,
        timeout_ms: int = 50,
    ) -> tuple[int, int] | None:
        """Request `CSI 8 ; r ; c t`, verify within `timeout_ms`, record `applied_size` only if confirmed."""
        if not self.is_eligible():
            return None
        getter = get_size_fn or self._default_get_size
        writer = write_fn or self._default_write
        cur_orig = orig_size if orig_size is not None else getter()
        tc, tr = self.clamp_target(target_cols, target_rows)
        try:
            writer(f"\x1b[8;{tr};{tc}t".encode("ascii"))
        except OSError:
            return None
        deadline = time.monotonic() + max(1, int(timeout_ms)) / 1000.0
        while True:
            cur = getter()
            if cur == (tc, tr):
                self.orig_size = cur_orig
                self.applied_size = (tc, tr)
                return (tc, tr)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.005)

    def restore(
        self,
        *,
        write_fn: Callable[[bytes], Any] | None = None,
        get_size_fn: Callable[[], tuple[int, int] | None] | None = None,
    ) -> bool:
        """Restore `orig_size` ONLY if current terminal dimensions still equal `applied_size`."""
        if self.applied_size is None or self.orig_size is None:
            return False
        getter = get_size_fn or self._default_get_size
        writer = write_fn or self._default_write
        cur = getter()
        if cur != self.applied_size:
            self.applied_size = None
            return False
        oc, orow = self.orig_size
        try:
            writer(f"\x1b[8;{orow};{oc}t".encode("ascii"))
        except OSError:
            return False
        self.applied_size = None
        return True
