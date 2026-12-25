#!/usr/bin/env python3
"""HearthShell Pillar E — Atomic Clipboard Auto-Clear Engine, Multi-Selection &
Multi-MIME Forensics, Wayland Focus-Gate Verification & Manager Detection
(H10, RS-07, RS-08, RS-09, RS-10).

Non-negotiable invariants:
- ZERO arbitrary subprocess execution (manager detection uses read-only `/proc`
  inspection + optional `Gio` session D-Bus `ListNames`; X11 `CUT_BUFFER0..7`
  scrub uses optional `ctypes` `libX11.so.6`).
- ZERO modifications to upstream `HearthAV/`.
- Atomic multi-selection scrub across `CLIPBOARD`, `PRIMARY`, `SECONDARY`, and
  X11 `CUT_BUFFER0..7` using ephemeral sentinel-token roundtrip verification
  followed by privacy-hinted empty overwrite + `store()` flush + `clear()`.
- Wayland Focus-Loss Fail-Closed (`RS-07`): NEVER treats `None` readback as
  clean! Only reports `VERIFIED_EMPTY` when readback confirms non-null `""`
  across all active selections and no clipboard-manager resurrection occurred.
  Arms automatic `on_window_focus_in()` re-scrub whenever focus is lost.
- Multi-MIME `text/html`-vs-`text/plain` and `PRIMARY`-only auditing (`RS-09`).
- Honest clipboard-manager timing warnings (`RS-09`, `RS-10`).
- Anti-accidental-paste copy-out guard (`authorize_copy_out`): hard-blocks
  `T3`/`T4` without explicit two-step confirmation and ALWAYS strips raw ANSI
  CSI/OSC/DCS, CR, BiDi, Unicode Tags, zero-width chars, and trailing
  auto-exec newlines before writing to clipboard.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import secrets
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable

# ============================================================================
# Hard Budgets, Selection Names & Status Constants
# ============================================================================

SCHEMA_VERSION_CLIPBOARD = "hearthshell.clipboard.v1"

MAX_CLIPBOARD_BYTES = 262_144  # 256 KiB hard intake cap

SELECTION_CLIPBOARD = "CLIPBOARD"
SELECTION_PRIMARY = "PRIMARY"
SELECTION_SECONDARY = "SECONDARY"
ALL_SELECTIONS: tuple[str, ...] = (
    SELECTION_CLIPBOARD,
    SELECTION_PRIMARY,
    SELECTION_SECONDARY,
)
CRITICAL_SELECTIONS: tuple[str, ...] = (
    SELECTION_CLIPBOARD,
    SELECTION_PRIMARY,
)

PLAIN_MIME_TARGETS: tuple[str, ...] = (
    "text/plain;charset=utf-8",
    "UTF8_STRING",
    "text/plain",
    "STRING",
)
HTML_MIME_TARGET = "text/html"
AUDITED_MIME_TARGETS: tuple[str, ...] = PLAIN_MIME_TARGETS + (HTML_MIME_TARGET,)

PRIVACY_HINT_TARGETS: dict[str, bytes] = {
    "x-kde-passwordManagerHint": b"secret",
    "application/x-copyq-ignore": b"1",
    "x-gnome-privacy-scope": b"sensitive",
}

SCRUB_STATUS_VERIFIED_EMPTY = "VERIFIED_EMPTY"
SCRUB_STATUS_PENDING_FOCUS = "PENDING_SCRUB_ON_FOCUS"
SCRUB_STATUS_FAILED_PRESENT = "SCRUB_FAILED_STILL_PRESENT"
SCRUB_STATUS_UNSCRUBBED = "UNSCRUBBED"

BANNER_SAFE = "SAFE"
BANNER_WARNING = "WARNING"
BANNER_CRITICAL = "CRITICAL"

_BLOCKED_COPY_OUT_TIERS: frozenset[str] = frozenset({"T3", "T4", "DANGEROUS", "CRITICAL"})
_TIER_NORMALIZE: dict[str, str] = {
    "T0": "T0",
    "SAFE": "T0",
    "T1": "T1",
    "INFO": "T1",
    "LOW": "T1",
    "T2": "T2",
    "CAUTION": "T2",
    "REVIEW": "T2",
    "MEDIUM": "T2",
    "T3": "T3",
    "DANGEROUS": "T3",
    "HIGH": "T3",
    "T4": "T4",
    "CRITICAL": "T4",
}

# ============================================================================
# Known Linux Clipboard History Managers Catalog
# ============================================================================


@dataclass(frozen=True)
class _ManagerSpec:
    name: str
    display_name: str
    proc_comms: tuple[str, ...]
    cmdline_substrings: tuple[str, ...]
    dbus_names: tuple[str, ...]
    supports_opt_in_purge: bool
    honors_password_hint: bool
    user_instructions: str


KNOWN_CLIPBOARD_MANAGERS: tuple[_ManagerSpec, ...] = (
    _ManagerSpec(
        name="klipper",
        display_name="KDE Klipper",
        proc_comms=("klipper",),
        cmdline_substrings=("klipper",),
        dbus_names=("org.kde.klipper",),
        supports_opt_in_purge=True,
        honors_password_hint=True,
        user_instructions=(
            "Open the Klipper clipboard tray icon and click 'Clear History' "
            "(or confirm opt-in Klipper purge inside HearthShell) before pasting into a terminal."
        ),
    ),
    _ManagerSpec(
        name="gpaste",
        display_name="GNOME GPaste",
        proc_comms=("gpaste-daemon", "gpaste-ui", "gpaste-2"),
        cmdline_substrings=("gpaste-daemon",),
        dbus_names=("org.gnome.GPaste", "org.gnome.GPaste1", "org.gnome.GPaste2"),
        supports_opt_in_purge=True,
        honors_password_hint=True,
        user_instructions=(
            "Open GPaste (or run 'gpaste-client empty') to remove any archived copy "
            "captured before you pasted into HearthShell."
        ),
    ),
    _ManagerSpec(
        name="copyq",
        display_name="CopyQ",
        proc_comms=("copyq",),
        cmdline_substrings=("copyq",),
        dbus_names=("com.github.hluk.copyq",),
        supports_opt_in_purge=False,
        honors_password_hint=True,
        user_instructions=(
            "Open CopyQ and delete the top item from your clipboard history before "
            "pasting into a terminal."
        ),
    ),
    _ManagerSpec(
        name="xfce4-clipman",
        display_name="XFCE Clipman",
        proc_comms=("xfce4-clipman", "xfce4-clipman-h"),
        cmdline_substrings=("xfce4-clipman",),
        dbus_names=("org.xfce.clipman",),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "Click the XFCE Clipman panel icon and choose 'Clear History' before "
            "pasting into a terminal."
        ),
    ),
    _ManagerSpec(
        name="diodon",
        display_name="Diodon",
        proc_comms=("diodon",),
        cmdline_substrings=("diodon",),
        dbus_names=("net.launchpad.Diodon",),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "Open the Diodon indicator menu and click 'Clear' to wipe its saved history."
        ),
    ),
    _ManagerSpec(
        name="parcellite",
        display_name="Parcellite / ClipIt",
        proc_comms=("parcellite", "clipit"),
        cmdline_substrings=("parcellite", "clipit"),
        dbus_names=(),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "Open Parcellite/ClipIt from the system tray and choose 'Clear History'."
        ),
    ),
    _ManagerSpec(
        name="cliphist",
        display_name="cliphist",
        proc_comms=("cliphist",),
        cmdline_substrings=("cliphist store", "cliphist"),
        dbus_names=(),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "Run 'cliphist wipe' (or delete the newest cliphist entry) before "
            "selecting items from your clipboard picker."
        ),
    ),
    _ManagerSpec(
        name="wl-paste-watch",
        display_name="wl-paste --watch",
        proc_comms=(),
        cmdline_substrings=("wl-paste",),
        dbus_names=(),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "A 'wl-paste --watch' listener is active and may have archived the "
            "command when you copied it. Clear your Wayland clipboard history store."
        ),
    ),
    _ManagerSpec(
        name="greenclip",
        display_name="Greenclip",
        proc_comms=("greenclip",),
        cmdline_substrings=("greenclip daemon", "greenclip"),
        dbus_names=(),
        supports_opt_in_purge=False,
        honors_password_hint=False,
        user_instructions=(
            "Clear Greenclip history ('greenclip clear') before opening your launcher clipboard."
        ),
    ),
)

_MANAGER_SPEC_BY_NAME: dict[str, _ManagerSpec] = {
    spec.name: spec for spec in KNOWN_CLIPBOARD_MANAGERS
}


# ============================================================================
# Structured Audit & Authorization Data Models
# ============================================================================


@dataclass
class DetectedClipboardManager:
    name: str
    display_name: str
    detection_method: str
    persistence_risk: bool = True
    supports_opt_in_purge: bool = False
    user_instructions: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "detection_method": self.detection_method,
            "persistence_risk": self.persistence_risk,
            "supports_opt_in_purge": self.supports_opt_in_purge,
            "user_instructions": self.user_instructions,
        }


@dataclass
class SelectionScrubDetail:
    selection: str
    overwritten: bool = False
    sentinel_roundtrip_ok: bool = False
    privacy_hints_set: bool = False
    store_flushed: bool = False
    cleared: bool = False
    readback_non_null: bool = False
    readback_empty: bool = False
    readback_matches_payload: bool = False
    resurrected_by_manager: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "selection": self.selection,
            "overwritten": self.overwritten,
            "sentinel_roundtrip_ok": self.sentinel_roundtrip_ok,
            "privacy_hints_set": self.privacy_hints_set,
            "store_flushed": self.store_flushed,
            "cleared": self.cleared,
            "readback_non_null": self.readback_non_null,
            "readback_empty": self.readback_empty,
            "readback_matches_payload": self.readback_matches_payload,
            "resurrected_by_manager": self.resurrected_by_manager,
            "error": self.error,
        }


@dataclass
class ClipboardCaptureAndScrubResult:
    source: str
    display_backend: str
    window_had_focus: bool
    captured_selection: str
    captured_text: str
    captured_bytes_len: int
    truncated_over_256kib: bool
    payload_sha256: str
    clipboard_text_len: int = 0
    primary_text_len: int = 0
    primary_distinct_command_detected: bool = False
    primary_captured_text: str = ""
    alternate_selection_text: str = ""
    alternate_plain_payloads: list[str] = field(default_factory=list)
    offered_mime_types: list[str] = field(default_factory=list)
    mime_payloads_audited: dict[str, int] = field(default_factory=dict)
    html_text_extracted: str = ""
    mime_divergence_detected: bool = False
    mime_divergence_reason: str = ""
    scrub_status: str = SCRUB_STATUS_UNSCRUBBED
    scrub_verified: bool = False
    pending_scrub_on_focus: bool = False
    selections_scrubbed: dict[str, SelectionScrubDetail] = field(default_factory=dict)
    cut_buffers_cleared: bool = False
    detected_managers: list[DetectedClipboardManager] = field(default_factory=list)
    history_persistence_warning: bool = False
    banner_severity: str = BANNER_WARNING
    banner_headline: str = ""
    user_warning: str = ""
    schema_version: str = SCHEMA_VERSION_CLIPBOARD

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "display_backend": self.display_backend,
            "window_had_focus": self.window_had_focus,
            "captured_selection": self.captured_selection,
            "captured_bytes_len": self.captured_bytes_len,
            "truncated_over_256kib": self.truncated_over_256kib,
            "payload_sha256": self.payload_sha256,
            "clipboard_text_len": self.clipboard_text_len,
            "primary_text_len": self.primary_text_len,
            "primary_distinct_command_detected": self.primary_distinct_command_detected,
            "offered_mime_types": list(self.offered_mime_types),
            "mime_payloads_audited": dict(self.mime_payloads_audited),
            "mime_divergence_detected": self.mime_divergence_detected,
            "mime_divergence_reason": self.mime_divergence_reason,
            "scrub_status": self.scrub_status,
            "scrub_verified": self.scrub_verified,
            "pending_scrub_on_focus": self.pending_scrub_on_focus,
            "selections_scrubbed": {
                k: v.to_dict() for k, v in self.selections_scrubbed.items()
            },
            "cut_buffers_cleared": self.cut_buffers_cleared,
            "detected_managers": [m.to_dict() for m in self.detected_managers],
            "history_persistence_warning": self.history_persistence_warning,
            "banner_severity": self.banner_severity,
            "banner_headline": self.banner_headline,
            "user_warning": self.user_warning,
        }


@dataclass
class CopyOutAuthorization:
    allowed: bool
    verdict_tier: str
    explicit_override_used: bool
    reason: str
    sanitized_text: str
    stripped_hazards: list[str] = field(default_factory=list)
    written_to_clipboard: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "verdict_tier": self.verdict_tier,
            "explicit_override_used": self.explicit_override_used,
            "reason": self.reason,
            "sanitized_text": self.sanitized_text,
            "stripped_hazards": list(self.stripped_hazards),
            "written_to_clipboard": self.written_to_clipboard,
        }


# ============================================================================
# Safe Copy-Out Sanitizer & Defanger (ANSI/CR/BiDi/Tag/ZW/Auto-Exec Stripper)
# ============================================================================

# Linear-time non-backtracking escape patterns (O(n))
_RE_ANSI_OSC = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?")
_RE_ANSI_DCS_ETC = re.compile(r"(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c)?")
_RE_ANSI_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_RE_BARE_ESC = re.compile(r"\x1b[@-Z\\-_]?")

_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)

_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,
        0x034F,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0xFEFF,
    }
)

_NONSTANDARD_NEWLINES: frozenset[int] = frozenset({0x000B, 0x000C, 0x0085, 0x2028, 0x2029})


def _is_unicode_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def sanitize_for_copy_out(text: str) -> tuple[str, list[str]]:
    """Strip ALL raw ANSI CSI/OSC/DCS, CR, BiDi, Unicode Tags, zero-width chars,
    C0/C1 controls, and trailing auto-exec newlines before writing to clipboard.
    """
    hazards: list[str] = []
    s = str(text)

    if _RE_ANSI_OSC.search(s):
        hazards.append("ansi_osc")
        s = _RE_ANSI_OSC.sub("", s)
    if _RE_ANSI_DCS_ETC.search(s):
        hazards.append("ansi_dcs_apc_sos_pm")
        s = _RE_ANSI_DCS_ETC.sub("", s)
    if _RE_ANSI_CSI.search(s):
        hazards.append("ansi_csi")
        s = _RE_ANSI_CSI.sub("", s)
    if "\x1b" in s:
        hazards.append("raw_esc")
        s = _RE_BARE_ESC.sub("", s)

    out_chars: list[str] = []
    saw_cr = False
    saw_bidi = False
    saw_tag = False
    saw_zw = False
    saw_ctrl = False
    saw_nonstd_nl = False

    for ch in s:
        cp = ord(ch)
        if ch == "\r":
            saw_cr = True
            continue
        if cp in _BIDI_CODEPOINTS:
            saw_bidi = True
            continue
        if _is_unicode_tag(cp):
            saw_tag = True
            continue
        if cp in _ZERO_WIDTH_CODEPOINTS or _is_variation_selector(cp):
            saw_zw = True
            continue
        if cp in _NONSTANDARD_NEWLINES:
            saw_nonstd_nl = True
            continue
        if cp == 0 or (0x01 <= cp <= 0x1F and ch not in ("\n", "\t")) or cp == 0x7F or (0x80 <= cp <= 0x9F):
            saw_ctrl = True
            continue
        out_chars.append(ch)

    if saw_cr:
        hazards.append("carriage_return")
    if saw_bidi:
        hazards.append("bidi_controls")
    if saw_tag:
        hazards.append("unicode_tags")
    if saw_zw:
        hazards.append("zero_width_chars")
    if saw_nonstd_nl:
        hazards.append("nonstandard_newlines")
    if saw_ctrl:
        hazards.append("c0_c1_controls")

    cleaned = "".join(out_chars)

    # Strip trailing auto-exec newlines so pasting NEVER triggers immediate execution
    stripped = cleaned.rstrip("\n\r\x0b\x0c\u0085\u2028\u2029")
    if len(stripped) != len(cleaned):
        hazards.append("trailing_autoexec_newline")
    cleaned = stripped

    return cleaned, hazards


def format_defanged_report(text: str, verdict_tier: str, headline: str = "") -> str:
    """Produce a guaranteed inert, comment-prefixed defanged report safe to paste."""
    clean_text, _ = sanitize_for_copy_out(text)
    clean_headline, _ = sanitize_for_copy_out(headline)
    defanged = re.sub(
        r"\b(h)tt(ps?)://", r"\1xx\2[:]//", clean_text, flags=re.IGNORECASE
    )
    tier_norm = _TIER_NORMALIZE.get(str(verdict_tier).upper(), "T4")
    lines = [
        f"# [HEARTHSHELL-DEFANGED] Verdict: {tier_norm}",
    ]
    if clean_headline:
        lines.append(f"# [HEARTHSHELL-DEFANGED] Summary: {clean_headline}")
    for line in defanged.split("\n"):
        lines.append(f"# [HEARTHSHELL-DEFANGED] {line}")
    return "\n".join(lines)


# ============================================================================
# Safe Offline HTML-vs-Plain MIME Divergence Auditor (RS-09)
# ============================================================================

_HIDDEN_CSS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*(?:hidden|collapse)", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:\.0\d*)?(?:px|em|rem|pt|%)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"color\s*:\s*(?:transparent|(?:rgba|hsla)\([^)]*,\s*0(?:\.0+)?\s*\))", re.IGNORECASE),
    re.compile(r"left\s*:\s*-\d{3,}px", re.IGNORECASE),
    re.compile(r"top\s*:\s*-\d{3,}px", re.IGNORECASE),
    re.compile(r"clip\s*:\s*rect\(\s*0", re.IGNORECASE),
    re.compile(r"clip-path\s*:\s*(?:inset\(\s*(?:50|100)%|polygon\(\s*0)", re.IGNORECASE),
    re.compile(r"transform\s*:\s*[^;]*scale(?:3d|x|y)?\(\s*0(?:\.0+)?(?:\s*[,)])", re.IGNORECASE),
    re.compile(r"text-indent\s*:\s*-\d{3,}", re.IGNORECASE),
    re.compile(r"(?:^|;)\s*(?:max-)?width\s*:\s*0(?:px|em|rem|%)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"(?:^|;)\s*(?:max-)?height\s*:\s*0(?:px|em|rem|%)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"line-height\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"user-select\s*:\s*none", re.IGNORECASE),
)

_HTML_VOID_TAGS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_HTML_BLOCK_BREAK_TAGS: frozenset[str] = frozenset(
    {"br", "p", "div", "li", "pre", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}
)
_HTML_SKIP_CONTENT_TAGS: frozenset[str] = frozenset({"script", "style", "head", "title"})


class _SafeHtmlAuditor(HTMLParser):
    """Minimal, zero-exec HTML auditor extracting visible vs CSS-hidden text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: list[str] = []
        self.hidden_chunks: list[str] = []
        self.has_script_or_event_handler: bool = False
        self._hidden_depth: int = 0
        self._skip_content_depth: int = 0

    def _emit_block_break(self) -> None:
        if self._skip_content_depth > 0:
            return
        if self._hidden_depth > 0:
            if self.hidden_chunks and not self.hidden_chunks[-1].endswith(("\n", " ")):
                self.hidden_chunks.append("\n")
        else:
            if self.visible_chunks and not self.visible_chunks[-1].endswith(("\n", " ")):
                self.visible_chunks.append("\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _HTML_SKIP_CONTENT_TAGS:
            if t == "script":
                self.has_script_or_event_handler = True
            self._skip_content_depth += 1
            return
        if t in _HTML_BLOCK_BREAK_TAGS:
            self._emit_block_break()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for k in attr_map:
            if k.startswith("on"):
                self.has_script_or_event_handler = True
        if t in _HTML_VOID_TAGS:
            return
        style_val = attr_map.get("style", "")
        is_hidden = (
            "hidden" in attr_map
            or attr_map.get("aria-hidden", "").lower() == "true"
            or any(p.search(style_val) for p in _HIDDEN_CSS_PATTERNS)
        )
        if is_hidden or self._hidden_depth > 0:
            self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _HTML_SKIP_CONTENT_TAGS:
            if self._skip_content_depth > 0:
                self._skip_content_depth -= 1
            return
        if t in _HTML_BLOCK_BREAK_TAGS and t != "br":
            self._emit_block_break()
        if t in _HTML_VOID_TAGS:
            return
        if self._hidden_depth > 0:
            self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_content_depth > 0:
            return
        if self._hidden_depth > 0:
            self.hidden_chunks.append(data)
        else:
            self.visible_chunks.append(data)


def audit_html_vs_plain(plain_text: str, html_bytes: bytes | None) -> tuple[bool, str, str]:
    """Compare offered `text/html` against `text/plain` for ClickFix/CSS smuggling.

    Returns `(divergence_detected, reason, extracted_visible_text)`.
    """
    if not html_bytes:
        return False, "", ""
    bounded = html_bytes[:MAX_CLIPBOARD_BYTES]
    html_str = bounded.decode("utf-8", errors="replace")
    parser = _SafeHtmlAuditor()
    try:
        parser.feed(html_str)
        parser.close()
    except Exception:
        return True, "malformed_html_mime_payload", ""

    visible_text = "".join(parser.visible_chunks)
    hidden_text = "".join(parser.hidden_chunks).strip()
    norm_vis = " ".join(visible_text.split())
    norm_plain = " ".join(plain_text.split())
    combined_html_text = (visible_text + ("\n" + hidden_text if hidden_text and not visible_text.strip() else "")).strip()

    if hidden_text:
        return True, "html_css_hidden_payload_detected", combined_html_text or hidden_text
    if parser.has_script_or_event_handler:
        return True, "html_script_or_event_handler_in_clipboard", visible_text
    if norm_vis and not norm_plain:
        return True, "html_only_without_plain_text", visible_text
    if norm_vis and norm_plain and norm_vis != norm_plain:
        return True, "html_visible_vs_plain_text_mismatch", visible_text
    return False, "", visible_text


# ============================================================================
# Safe Clipboard Manager Detection (Zero Subprocess Execution!)
# ============================================================================


def _list_session_dbus_names() -> list[str]:
    """Safely query session D-Bus well-known names via Gio (zero subprocess)."""
    try:
        import gi  # type: ignore

        gi.require_version("Gio", "2.0")
        from gi.repository import Gio  # type: ignore

        conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        if conn is None:
            return []
        res = conn.call_sync(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ListNames",
            None,
            None,
            Gio.DBusCallFlags.NONE,
            500,
            None,
        )
        if res is None:
            return []
        unpacked = res.unpack()
        if unpacked and isinstance(unpacked[0], (list, tuple)):
            return [str(n) for n in unpacked[0]]
    except Exception:
        return []
    return []


def detect_linux_clipboard_managers(
    proc_root: str | Path = "/proc",
    dbus_names: list[str] | tuple[str, ...] | None = None,
    probe_live_dbus: bool = True,
) -> list[DetectedClipboardManager]:
    """Detect active Linux clipboard history daemons via read-only `/proc` and D-Bus.

    NEVER spawns external commands (`ps`, `pgrep`, `dbus-send`, `copyq`, etc.).
    """
    found: dict[str, DetectedClipboardManager] = {}

    # 1. Session D-Bus probe
    names_to_check: list[str] = []
    if dbus_names is not None:
        names_to_check = [str(n) for n in dbus_names]
    elif probe_live_dbus:
        names_to_check = _list_session_dbus_names()

    dbus_set = set(names_to_check)
    for spec in KNOWN_CLIPBOARD_MANAGERS:
        for dname in spec.dbus_names:
            if dname in dbus_set and spec.name not in found:
                found[spec.name] = DetectedClipboardManager(
                    name=spec.name,
                    display_name=spec.display_name,
                    detection_method=f"dbus:{dname}",
                    persistence_risk=True,
                    supports_opt_in_purge=spec.supports_opt_in_purge,
                    user_instructions=spec.user_instructions,
                )

    # 2. Read-only /proc/[pid]/comm & /proc/[pid]/cmdline inspection
    root = Path(proc_root)
    if root.is_dir():
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            entries = []
        for entry in entries:
            if not entry.name.isdigit():
                continue
            comm = ""
            cmdline_parts: list[str] = []
            try:
                comm = (entry / "comm").read_bytes()[:64].decode("utf-8", errors="ignore").strip()
            except OSError:
                pass
            try:
                raw_cmd = (entry / "cmdline").read_bytes()[:4096]
                cmdline_parts = [
                    p.decode("utf-8", errors="ignore")
                    for p in raw_cmd.split(b"\x00")
                    if p
                ]
            except OSError:
                pass

            comm_low = comm.lower()
            cmdline_joined = " ".join(cmdline_parts).lower()
            argv0_base = Path(cmdline_parts[0]).name.lower() if cmdline_parts else ""

            for spec in KNOWN_CLIPBOARD_MANAGERS:
                if spec.name in found:
                    continue
                if spec.name == "wl-paste-watch":
                    # Specifically match `wl-paste` running with `--watch`
                    if (
                        ("wl-paste" in (comm_low, argv0_base) or "wl-paste" in cmdline_joined)
                        and "--watch" in cmdline_joined
                    ):
                        found[spec.name] = DetectedClipboardManager(
                            name=spec.name,
                            display_name=spec.display_name,
                            detection_method=f"proc:{entry.name}:wl-paste --watch",
                            persistence_risk=True,
                            supports_opt_in_purge=spec.supports_opt_in_purge,
                            user_instructions=spec.user_instructions,
                        )
                    continue

                if comm_low in spec.proc_comms or argv0_base in spec.proc_comms:
                    found[spec.name] = DetectedClipboardManager(
                        name=spec.name,
                        display_name=spec.display_name,
                        detection_method=f"proc:{entry.name}:{comm_low or argv0_base}",
                        persistence_risk=True,
                        supports_opt_in_purge=spec.supports_opt_in_purge,
                        user_instructions=spec.user_instructions,
                    )
                    continue

                # Also catch wrapper invocation like `wl-paste --watch cliphist store`
                if spec.name == "cliphist" and "cliphist" in cmdline_joined:
                    found[spec.name] = DetectedClipboardManager(
                        name=spec.name,
                        display_name=spec.display_name,
                        detection_method=f"proc:{entry.name}:cmdline:cliphist",
                        persistence_risk=True,
                        supports_opt_in_purge=spec.supports_opt_in_purge,
                        user_instructions=spec.user_instructions,
                    )

    return [found[k] for k in sorted(found.keys())]


# ============================================================================
# ClipboardBackend Protocol
# ============================================================================


@runtime_checkable
class ClipboardBackend(Protocol):
    """Clean display-server clipboard protocol supporting GTK3 and virtual testing."""

    @property
    def display_backend(self) -> str: ...

    def has_window_focus(self) -> bool: ...

    def list_targets(self, selection: str) -> list[str]: ...

    def read_target(
        self, selection: str, target: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> bytes | None: ...

    def read_text(
        self, selection: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> str | None: ...

    def write_text_with_hints(
        self,
        selection: str,
        text: str,
        privacy_hints: dict[str, bytes] | None = None,
    ) -> bool: ...

    def clear_selection(self, selection: str) -> bool: ...

    def store_selection(self, selection: str) -> bool: ...

    def clear_cut_buffers(self) -> bool: ...

    def sync_display(self) -> None: ...

    def detect_clipboard_managers(self) -> list[DetectedClipboardManager]: ...


# ============================================================================
# Backend 1: Real GTK3 Clipboard Backend (X11 + Wayland + CUT_BUFFER0..7)
# ============================================================================


def _clear_x11_cut_buffers_ctypes() -> bool:
    """Clear legacy X11 root-window XA_CUT_BUFFER0..7 properties via libX11.

    Uses ctypes directly (zero subprocesses). Returns False cleanly if libX11
    or an X11 DISPLAY is unavailable.
    """
    if not os.environ.get("DISPLAY"):
        return False
    try:
        libx11 = ctypes.CDLL("libX11.so.6")
    except OSError:
        return False

    libx11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    libx11.XOpenDisplay.restype = ctypes.c_void_p
    libx11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    libx11.XDefaultRootWindow.restype = ctypes.c_ulong
    libx11.XChangeProperty.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    libx11.XChangeProperty.restype = ctypes.c_int
    libx11.XDeleteProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    libx11.XDeleteProperty.restype = ctypes.c_int
    libx11.XFlush.argtypes = [ctypes.c_void_p]
    libx11.XFlush.restype = ctypes.c_int
    libx11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    libx11.XCloseDisplay.restype = ctypes.c_int

    dpy = libx11.XOpenDisplay(None)
    if not dpy:
        return False
    try:
        root = libx11.XDefaultRootWindow(dpy)
        # X11 predefined atoms: XA_CUT_BUFFER0=9 .. XA_CUT_BUFFER7=16, XA_STRING=31, PropModeReplace=0
        xa_string = 31
        prop_mode_replace = 0
        for atom in range(9, 17):
            libx11.XChangeProperty(dpy, root, atom, xa_string, 8, prop_mode_replace, b"", 0)
            libx11.XDeleteProperty(dpy, root, atom)
        libx11.XFlush(dpy)
        return True
    except Exception:
        return False
    finally:
        libx11.XCloseDisplay(dpy)


class GtkClipboardBackend:
    """Real GTK3 clipboard backend for X11 and Wayland desktop sessions.

    Works around PyGObject GTK 3.24's skipped `Gtk.Clipboard.set_with_data`
    using a dedicated `Gtk.Invisible` selection owner serving privacy hints
    (`x-kde-passwordManagerHint`, `application/x-copyq-ignore`,
    `x-gnome-privacy-scope`) alongside UTF-8 text targets, plus `store()` flush
    and X11 `CUT_BUFFER0..7` cleanup.
    """

    def __init__(self, window: Any | None = None) -> None:
        import gi  # type: ignore

        gi.require_version("Gtk", "3.0")
        from gi.repository import Gdk, Gtk  # type: ignore

        self._Gtk = Gtk
        self._Gdk = Gdk
        self._window = window
        self._display = Gdk.Display.get_default()
        self._invisible: Any | None = None
        self._owned_payloads: dict[str, tuple[str, dict[str, bytes]]] = {}

        if self._display is not None:
            self._invisible = Gtk.Invisible()
            self._invisible.connect("selection-get", self._on_selection_get)

    @property
    def display_backend(self) -> str:
        if self._display is None:
            return "wayland" if os.environ.get("WAYLAND_DISPLAY") else "x11"
        type_name = type(self._display).__name__.lower()
        if "wayland" in type_name:
            return "wayland"
        return "x11"

    def set_window(self, window: Any | None) -> None:
        self._window = window

    def _selection_atom(self, selection: str) -> Any:
        Gdk = self._Gdk
        if selection == SELECTION_CLIPBOARD:
            return Gdk.SELECTION_CLIPBOARD
        if selection == SELECTION_PRIMARY:
            return Gdk.SELECTION_PRIMARY
        if selection == SELECTION_SECONDARY:
            return Gdk.SELECTION_SECONDARY
        return Gdk.Atom.intern(selection, False)

    def _get_clipboard(self, selection: str) -> Any | None:
        if self._display is None:
            return None
        return self._Gtk.Clipboard.get_for_display(
            self._display, self._selection_atom(selection)
        )

    def _on_selection_get(
        self, _widget: Any, selection_data: Any, _info: int, _timestamp: int
    ) -> None:
        sel_name = selection_data.get_selection().name()
        target_name = selection_data.get_target().name()
        text, hints = self._owned_payloads.get(sel_name, ("", {}))
        if target_name in hints:
            selection_data.set(
                self._Gdk.Atom.intern(target_name, False), 8, hints[target_name]
            )
        elif target_name in PLAIN_MIME_TARGETS:
            selection_data.set(
                self._Gdk.Atom.intern(target_name, False),
                8,
                text.encode("utf-8", errors="replace"),
            )

    def has_window_focus(self) -> bool:
        if self._window is not None:
            try:
                return bool(self._window.has_toplevel_focus())
            except Exception:
                return False
        # Without an attached window, Wayland cannot prove focus; X11 does not focus-gate
        return self.display_backend == "x11"

    def list_targets(self, selection: str) -> list[str]:
        cb = self._get_clipboard(selection)
        if cb is None:
            return []
        try:
            ok, atoms = cb.wait_for_targets()
            if not ok or not atoms:
                return []
            return [a.name() for a in atoms if a is not None]
        except Exception:
            return []

    def read_target(
        self, selection: str, target: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> bytes | None:
        if self.display_backend == "wayland" and not self.has_window_focus():
            return None
        cb = self._get_clipboard(selection)
        if cb is None:
            return None
        try:
            atom = self._Gdk.Atom.intern(target, False)
            data = cb.wait_for_contents(atom)
            if data is None:
                return None
            raw = data.get_data()
            if raw is None:
                return None
            return bytes(raw[: max_bytes + 1])
        except Exception:
            return None

    def read_text(
        self, selection: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> str | None:
        if self.display_backend == "wayland" and not self.has_window_focus():
            return None
        cb = self._get_clipboard(selection)
        if cb is None:
            return None
        try:
            txt = cb.wait_for_text()
            if txt is None:
                return None
            raw = txt.encode("utf-8", errors="replace")
            if len(raw) > max_bytes:
                return raw[:max_bytes].decode("utf-8", errors="ignore")
            return txt
        except Exception:
            return None

    def write_text_with_hints(
        self,
        selection: str,
        text: str,
        privacy_hints: dict[str, bytes] | None = None,
    ) -> bool:
        if self.display_backend == "wayland" and not self.has_window_focus():
            return False
        cb = self._get_clipboard(selection)
        if cb is None:
            return False

        hints = dict(privacy_hints or {})
        sel_atom = self._selection_atom(selection)

        # Register privacy-hinted targets via Gtk.Invisible when supported
        if self._invisible is not None and hints:
            try:
                self._owned_payloads[sel_atom.name()] = (text, hints)
                self._Gtk.selection_clear_targets(self._invisible, sel_atom)
                for idx, tgt in enumerate(PLAIN_MIME_TARGETS):
                    self._Gtk.selection_add_target(
                        self._invisible, sel_atom, self._Gdk.Atom.intern(tgt, False), idx
                    )
                for idx, tgt in enumerate(hints.keys(), start=100):
                    self._Gtk.selection_add_target(
                        self._invisible, sel_atom, self._Gdk.Atom.intern(tgt, False), idx
                    )
                owned = self._Gtk.selection_owner_set_for_display(
                    self._display, self._invisible, sel_atom, self._Gdk.CURRENT_TIME
                )
                if owned:
                    self.sync_display()
                    return True
            except Exception:
                pass

        # Fallback to native Gtk.Clipboard.set_text
        try:
            encoded = text.encode("utf-8", errors="replace")
            cb.set_text(text, len(encoded))
            self.sync_display()
            return True
        except Exception:
            return False

    def store_selection(self, selection: str) -> bool:
        if self.display_backend == "wayland" and not self.has_window_focus():
            return False
        cb = self._get_clipboard(selection)
        if cb is None:
            return False
        try:
            cb.store()
            self.sync_display()
            return True
        except Exception:
            return False

    def clear_selection(self, selection: str) -> bool:
        if self.display_backend == "wayland" and not self.has_window_focus():
            return False
        cb = self._get_clipboard(selection)
        if cb is None:
            return False
        try:
            cb.set_text("", 0)
            cb.store()
            cb.clear()
            self.sync_display()
            return True
        except Exception:
            return False

    def clear_cut_buffers(self) -> bool:
        if self.display_backend != "x11":
            return True
        return _clear_x11_cut_buffers_ctypes()

    def sync_display(self) -> None:
        if self._display is not None:
            try:
                self._display.sync()
            except Exception:
                pass

    def detect_clipboard_managers(self) -> list[DetectedClipboardManager]:
        return detect_linux_clipboard_managers()

    def purge_supported_manager_history(
        self, manager_name: str, *, user_confirmed: bool = False
    ) -> tuple[bool, str]:
        """Opt-in user-confirmed D-Bus history purge (NEVER runs silently)."""
        if not user_confirmed:
            return False, "User confirmation is required before clearing clipboard history."
        try:
            import gi  # type: ignore

            gi.require_version("Gio", "2.0")
            from gi.repository import Gio  # type: ignore

            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            if conn is None:
                return False, "Session D-Bus is unavailable."
            if manager_name == "klipper":
                conn.call_sync(
                    "org.kde.klipper",
                    "/klipper",
                    "org.kde.klipper.klipper",
                    "clearClipboardHistory",
                    None,
                    None,
                    Gio.DBusCallFlags.NONE,
                    1000,
                    None,
                )
                return True, "KDE Klipper clipboard history cleared via D-Bus."
            if manager_name == "gpaste":
                for iface in ("org.gnome.GPaste2", "org.gnome.GPaste1"):
                    try:
                        conn.call_sync(
                            "org.gnome.GPaste",
                            "/org/gnome/GPaste",
                            iface,
                            "EmptyHistory",
                            None,
                            None,
                            Gio.DBusCallFlags.NONE,
                            1000,
                            None,
                        )
                        return True, f"GNOME GPaste history cleared via {iface}."
                    except Exception:
                        continue
                return False, "Could not invoke GPaste EmptyHistory over D-Bus."
            return False, f"Manager '{manager_name}' does not expose a safe D-Bus purge interface."
        except Exception as exc:
            return False, f"D-Bus purge failed: {exc}"


# ============================================================================
# Backend 2: Faithful Virtual X11 & Wayland + Clipboard Manager Simulator
# ============================================================================


@dataclass
class SimulatedClipboardManager:
    """Deterministic model of Klipper / CopyQ / GPaste / cliphist / etc."""

    name: str
    detection_method: str = ""
    honors_password_hint: bool | None = None
    resurrect_on_clear: bool = False
    resurrect_on_empty: bool = False
    history: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        spec = _MANAGER_SPEC_BY_NAME.get(self.name)
        if not self.detection_method:
            if spec and spec.dbus_names:
                self.detection_method = f"dbus:{spec.dbus_names[0]}"
            else:
                self.detection_method = f"proc:9999:{self.name}"
        if self.honors_password_hint is None:
            self.honors_password_hint = spec.honors_password_hint if spec else False

    def to_detected(self) -> DetectedClipboardManager:
        spec = _MANAGER_SPEC_BY_NAME.get(self.name)
        return DetectedClipboardManager(
            name=self.name,
            display_name=spec.display_name if spec else self.name,
            detection_method=self.detection_method,
            persistence_risk=True,
            supports_opt_in_purge=spec.supports_opt_in_purge if spec else False,
            user_instructions=(
                spec.user_instructions
                if spec
                else f"Clear {self.name} clipboard history before pasting into a terminal."
            ),
        )


class VirtualDisplayClipboardBackend:
    """Faithful X11 & Wayland display-server + clipboard-manager simulator.

    Models:
    - `CLIPBOARD`, `PRIMARY`, `SECONDARY` with arbitrary per-MIME payloads
      (`text/plain;charset=utf-8`, `UTF8_STRING`, `text/plain`, `STRING`, `text/html`)
    - X11 `CUT_BUFFER0` .. `CUT_BUFFER7`
    - Wayland strict focus-gating (unfocused reads return `None`; unfocused
      writes/clears are dropped by compositor while preserving prior payload!)
    - Deterministic focus-loss injection (`lose_focus_after_reads`) simulating
      user Alt+Tab between paste capture and scrub verification
    - Active clipboard managers capturing items on seed (pre-capture race),
      honoring/ignoring `x-kde-passwordManagerHint` / `application/x-copyq-ignore`,
      and optionally resurrecting saved entries on clear/empty overwrite!
    """

    def __init__(
        self,
        mode: str = "x11",
        *,
        window_focused: bool = True,
        managers: list[SimulatedClipboardManager] | None = None,
        lose_focus_after_reads: int | None = None,
        lose_focus_on_write_count: int | None = None,
    ) -> None:
        if mode not in ("x11", "wayland"):
            raise ValueError(f"mode must be 'x11' or 'wayland', got {mode!r}")
        self._mode = mode
        self._window_focused = bool(window_focused)
        self._managers: list[SimulatedClipboardManager] = list(managers or [])
        self._lose_focus_after_reads = lose_focus_after_reads
        self._lose_focus_on_write_count = lose_focus_on_write_count
        self._read_counter = 0
        self._write_counter = 0

        self.selections: dict[str, dict[str, bytes]] = {
            SELECTION_CLIPBOARD: {},
            SELECTION_PRIMARY: {},
            SELECTION_SECONDARY: {},
        }
        self.selection_privacy_hints: dict[str, dict[str, bytes]] = {
            SELECTION_CLIPBOARD: {},
            SELECTION_PRIMARY: {},
            SELECTION_SECONDARY: {},
        }
        self.selection_stored: dict[str, bool] = {
            SELECTION_CLIPBOARD: False,
            SELECTION_PRIMARY: False,
            SELECTION_SECONDARY: False,
        }
        self.cut_buffers: dict[int, bytes] = {i: b"" for i in range(8)}
        self.op_log: list[tuple[str, Any]] = []

    @property
    def display_backend(self) -> str:
        return f"virtual_{self._mode}"

    def set_window_focus(self, focused: bool) -> None:
        self._window_focused = bool(focused)
        if self._window_focused:
            # Explicit focus regain clears one-shot focus-loss fault injectors
            self._lose_focus_after_reads = None
            self._lose_focus_on_write_count = None
        self.op_log.append(("set_focus", self._window_focused))

    def has_window_focus(self) -> bool:
        return self._window_focused

    def seed_selection(
        self,
        selection: str,
        text: str | None = None,
        *,
        mime_targets: dict[str, bytes] | None = None,
        also_seed_cut_buffer0: bool = False,
    ) -> None:
        """Simulate an external app (browser/editor) placing content in a selection."""
        targets: dict[str, bytes] = {}
        if text is not None:
            raw = text.encode("utf-8", errors="replace")
            for tgt in PLAIN_MIME_TARGETS:
                targets[tgt] = raw
        if mime_targets:
            for k, v in mime_targets.items():
                targets[k] = bytes(v)
        self.selections[selection] = targets
        self.selection_privacy_hints[selection] = {}
        self.selection_stored[selection] = False
        if also_seed_cut_buffer0 and self._mode == "x11":
            seed_bytes = (
                text.encode("utf-8", errors="replace")
                if text is not None
                else next(iter(targets.values()), b"")
            )
            self.cut_buffers[0] = seed_bytes

        # Active clipboard managers capture external copy within ~10-50 ms (RS-10)
        captured_plain = ""
        if text is not None:
            captured_plain = text
        else:
            for pt in PLAIN_MIME_TARGETS:
                if pt in targets:
                    captured_plain = targets[pt].decode("utf-8", errors="replace")
                    break
        if captured_plain and selection in (SELECTION_CLIPBOARD, SELECTION_PRIMARY):
            for mgr in self._managers:
                if not mgr.history or mgr.history[0] != captured_plain:
                    mgr.history.insert(0, captured_plain)

        self.op_log.append(("seed", (selection, list(targets.keys()))))

    def seed_cut_buffer(self, index: int, data: bytes) -> None:
        if not 0 <= index <= 7:
            raise ValueError("CUT_BUFFER index must be 0..7")
        self.cut_buffers[index] = bytes(data)

    def _is_wayland_unfocused(self) -> bool:
        return self._mode == "wayland" and not self._window_focused

    def list_targets(self, selection: str) -> list[str]:
        if self._is_wayland_unfocused():
            self.op_log.append(("list_targets_blocked_unfocused", selection))
            return []
        return sorted(self.selections.get(selection, {}).keys())

    def read_target(
        self, selection: str, target: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> bytes | None:
        self._read_counter += 1
        if (
            self._lose_focus_after_reads is not None
            and self._read_counter > self._lose_focus_after_reads
        ):
            self._window_focused = False
            self._lose_focus_after_reads = None
        if self._is_wayland_unfocused():
            self.op_log.append(("read_target_none_unfocused", (selection, target)))
            return None
        val = self.selections.get(selection, {}).get(target)
        if val is None:
            return None
        return val[: max_bytes + 1]

    def read_text(
        self, selection: str, max_bytes: int = MAX_CLIPBOARD_BYTES
    ) -> str | None:
        self._read_counter += 1
        if (
            self._lose_focus_after_reads is not None
            and self._read_counter > self._lose_focus_after_reads
        ):
            self._window_focused = False
            self._lose_focus_after_reads = None
        if self._is_wayland_unfocused():
            self.op_log.append(("read_text_none_unfocused", selection))
            return None
        store = self.selections.get(selection, {})
        for tgt in PLAIN_MIME_TARGETS:
            if tgt in store:
                raw = store[tgt]
                if len(raw) > max_bytes:
                    return raw[:max_bytes].decode("utf-8", errors="ignore")
                return raw.decode("utf-8", errors="replace")
        return ""

    def _maybe_resurrect(self, selection: str, trigger: str) -> None:
        if selection not in (SELECTION_CLIPBOARD, SELECTION_PRIMARY):
            return
        for mgr in self._managers:
            if not mgr.history:
                continue
            should_restore = (
                (trigger == "clear" and mgr.resurrect_on_clear)
                or (trigger == "empty" and mgr.resurrect_on_empty)
            )
            if should_restore:
                restored = mgr.history[0].encode("utf-8", errors="replace")
                self.selections[selection] = {tgt: restored for tgt in PLAIN_MIME_TARGETS}
                self.op_log.append(("manager_resurrect", (mgr.name, selection, trigger)))
                return

    def write_text_with_hints(
        self,
        selection: str,
        text: str,
        privacy_hints: dict[str, bytes] | None = None,
    ) -> bool:
        self._write_counter += 1
        if (
            self._lose_focus_on_write_count is not None
            and self._write_counter >= self._lose_focus_on_write_count
        ):
            self._window_focused = False
            self._lose_focus_on_write_count = None
        if self._is_wayland_unfocused():
            self.op_log.append(("write_dropped_unfocused", selection))
            return False

        raw = text.encode("utf-8", errors="replace")
        hints = dict(privacy_hints or {})
        new_targets: dict[str, bytes] = {tgt: raw for tgt in PLAIN_MIME_TARGETS}
        for hk, hv in hints.items():
            new_targets[hk] = bytes(hv)
        self.selections[selection] = new_targets
        self.selection_privacy_hints[selection] = hints
        self.selection_stored[selection] = False
        self.op_log.append(("write", (selection, len(raw), sorted(hints.keys()))))

        # Update manager history unless privacy hint suppresses it
        has_secret_hint = (
            "x-kde-passwordManagerHint" in hints
            or "application/x-copyq-ignore" in hints
        )
        if text and selection in (SELECTION_CLIPBOARD, SELECTION_PRIMARY):
            for mgr in self._managers:
                if has_secret_hint and mgr.honors_password_hint:
                    continue
                mgr.history.insert(0, text)

        if text == "":
            self._maybe_resurrect(selection, "empty")
        return True

    def store_selection(self, selection: str) -> bool:
        if self._is_wayland_unfocused():
            return False
        self.selection_stored[selection] = True
        self.op_log.append(("store", selection))
        return True

    def clear_selection(self, selection: str) -> bool:
        if self._is_wayland_unfocused():
            self.op_log.append(("clear_dropped_unfocused", selection))
            return False
        # Leave empty plain target so X11/Wayland readback confirms empty ""
        self.selections[selection] = {tgt: b"" for tgt in PLAIN_MIME_TARGETS}
        self.op_log.append(("clear", selection))
        self._maybe_resurrect(selection, "clear")
        return True

    def clear_cut_buffers(self) -> bool:
        for i in range(8):
            self.cut_buffers[i] = b""
        self.op_log.append(("clear_cut_buffers", True))
        return True

    def sync_display(self) -> None:
        self.op_log.append(("sync", True))

    def detect_clipboard_managers(self) -> list[DetectedClipboardManager]:
        return sorted(
            [m.to_detected() for m in self._managers], key=lambda d: d.name
        )


# ============================================================================
# Atomic Clipboard Auto-Clear Engine (H10, RS-07..RS-10)
# ============================================================================


class HearthShellClipboardEngine:
    """Atomic Capture, Multi-Selection Scrub, Wayland Focus-Gate & Copy-Out Guard."""

    def __init__(
        self,
        backend: ClipboardBackend,
        *,
        on_status_change: Callable[[ClipboardCaptureAndScrubResult], None] | None = None,
    ) -> None:
        self.backend = backend
        self._on_status_change = on_status_change
        self.pending_scrub_on_focus: bool = False
        self._pending_payload_sha256: str = ""
        self.last_result: ClipboardCaptureAndScrubResult | None = None

    @staticmethod
    def _sha256_text(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    def _audit_selection_mimes(
        self, selection: str
    ) -> tuple[str, int, bool, list[str], dict[str, int], bool, str, str]:
        """Read all plain & HTML MIME targets for one selection with 256 KiB cap.

        Returns:
            `(primary_plain_text, byte_len, truncated, offered_targets,
              audited_sizes, mime_divergence, divergence_reason, html_visible)`
        """
        offered = self.backend.list_targets(selection)
        audited_sizes: dict[str, int] = {}
        plain_variants: dict[str, str] = {}
        truncated = False

        for tgt in PLAIN_MIME_TARGETS:
            raw = self.backend.read_target(selection, tgt, max_bytes=MAX_CLIPBOARD_BYTES)
            if raw is None:
                continue
            if len(raw) > MAX_CLIPBOARD_BYTES:
                truncated = True
                raw = raw[:MAX_CLIPBOARD_BYTES]
            audited_sizes[tgt] = len(raw)
            plain_variants[tgt] = raw.decode("utf-8", errors="replace")

        html_raw = self.backend.read_target(
            selection, HTML_MIME_TARGET, max_bytes=MAX_CLIPBOARD_BYTES
        )
        if html_raw is not None:
            if len(html_raw) > MAX_CLIPBOARD_BYTES:
                truncated = True
                html_raw = html_raw[:MAX_CLIPBOARD_BYTES]
            audited_sizes[HTML_MIME_TARGET] = len(html_raw)

        # Fallback to backend.read_text() if target-level reads returned nothing
        chosen_plain = ""
        if plain_variants:
            for tgt in PLAIN_MIME_TARGETS:
                if tgt in plain_variants and plain_variants[tgt]:
                    chosen_plain = plain_variants[tgt]
                    break
            if not chosen_plain:
                chosen_plain = next(iter(plain_variants.values()), "")
        else:
            fallback = self.backend.read_text(selection, max_bytes=MAX_CLIPBOARD_BYTES)
            if fallback:
                chosen_plain = fallback
                audited_sizes["fallback_text"] = len(
                    chosen_plain.encode("utf-8", errors="replace")
                )

        mime_divergence = False
        divergence_reason = ""
        html_visible = ""

        # Check plain-target disagreement (e.g., UTF8_STRING vs text/plain;charset=utf-8)
        alt_plains: list[str] = []
        seen_plains: set[str] = {chosen_plain} if chosen_plain else set()
        for tgt in PLAIN_MIME_TARGETS:
            val = plain_variants.get(tgt, "")
            if val and val not in seen_plains:
                seen_plains.add(val)
                alt_plains.append(val)
        non_empty_plains = {v for v in plain_variants.values() if v}
        if len(non_empty_plains) > 1:
            mime_divergence = True
            divergence_reason = "multi_plain_mime_target_mismatch"

        # Audit text/html vs text/plain (ClickFix CSS hiding / HTML smuggling)
        html_div, html_reason, html_visible = audit_html_vs_plain(chosen_plain, html_raw)
        if html_div:
            mime_divergence = True
            divergence_reason = (
                f"{divergence_reason}+{html_reason}" if divergence_reason else html_reason
            )

        byte_len = len(chosen_plain.encode("utf-8", errors="replace"))
        return (
            chosen_plain,
            byte_len,
            truncated,
            offered,
            audited_sizes,
            mime_divergence,
            divergence_reason,
            html_visible,
            alt_plains,
        )

    def _scrub_selections_atomic(
        self, payload_sha256: str
    ) -> tuple[str, bool, bool, dict[str, SelectionScrubDetail], bool]:
        """Execute synchronized 3-phase sentinel-roundtrip + privacy-hinted empty scrub +
        double-pass raw-target & text readback verification (defeats cross-selection
        PRIMARY/CLIPBOARD sync races, C-string NUL readback truncation, lingering
        text/html targets, and delayed 1-tick clipboard manager resurrection).

        Returns `(scrub_status, scrub_verified, pending_on_focus, details, cut_cleared)`.
        """
        details: dict[str, SelectionScrubDetail] = {
            sel: SelectionScrubDetail(selection=sel) for sel in ALL_SELECTIONS
        }
        sentinel = f"__hs_scrub_{secrets.token_hex(8)}__"

        # Phase A: Synchronized sentinel ownership proof across ALL selections
        for sel in ALL_SELECTIONS:
            det = details[sel]
            wrote_sentinel = self.backend.write_text_with_hints(
                sel, sentinel, privacy_hints=PRIVACY_HINT_TARGETS
            )
            if wrote_sentinel:
                det.privacy_hints_set = True
            else:
                det.error = "sentinel_write_rejected_or_unfocused"
        self.backend.sync_display()
        for sel in ALL_SELECTIONS:
            det = details[sel]
            if det.privacy_hints_set:
                rb_sentinel = self.backend.read_text(sel, max_bytes=256)
                det.sentinel_roundtrip_ok = (rb_sentinel == sentinel)

        # Phase B: Synchronized empty overwrite + privacy hints + store() + clear() + CUT_BUFFER0..7
        for sel in ALL_SELECTIONS:
            det = details[sel]
            wrote_empty = self.backend.write_text_with_hints(
                sel, "", privacy_hints=PRIVACY_HINT_TARGETS
            )
            det.overwritten = bool(wrote_empty)
            if wrote_empty:
                det.store_flushed = bool(self.backend.store_selection(sel))
                det.cleared = bool(self.backend.clear_selection(sel))
        cut_cleared = bool(self.backend.clear_cut_buffers())
        self.backend.sync_display()

        # Phase C: Double-pass fail-closed readback verification (text + raw MIME target bytes!)
        # Pass 1 verifies immediate state; sync_display() + Pass 2 catches delayed 1-tick
        # manager resurrection and cross-selection sync races; raw target byte checks defeat
        # C-string leading-NUL truncation (`gtk_clipboard_wait_for_text` stopping at `\x00`)
        # and lingering non-plain MIME targets (`text/html`).
        any_none_or_unfocused = not bool(self.backend.has_window_focus())
        any_still_present = False

        for verify_pass in range(2):
            if verify_pass == 1:
                self.backend.sync_display()
            focus_ok = bool(self.backend.has_window_focus())
            if not focus_ok:
                any_none_or_unfocused = True

            for sel in ALL_SELECTIONS:
                det = details[sel]
                rb = self.backend.read_text(sel, max_bytes=MAX_CLIPBOARD_BYTES)
                if rb is None:
                    det.readback_non_null = False
                    det.readback_empty = False
                    if sel in CRITICAL_SELECTIONS:
                        any_none_or_unfocused = True
                    continue

                # Also audit raw MIME target bytes so leading `\x00` cannot hide payload behind rb == ""
                non_empty_raw_bytes: bytes | None = None
                for tgt in AUDITED_MIME_TARGETS:
                    raw_tgt = self.backend.read_target(sel, tgt, max_bytes=MAX_CLIPBOARD_BYTES)
                    if raw_tgt is not None and len(raw_tgt) > 0:
                        non_empty_raw_bytes = raw_tgt
                        break

                if verify_pass == 0:
                    det.readback_non_null = True
                    det.readback_empty = (rb == "" and non_empty_raw_bytes is None)
                else:
                    det.readback_non_null = det.readback_non_null and True
                    if rb != "" or non_empty_raw_bytes is not None:
                        det.readback_empty = False

                if rb != "" or non_empty_raw_bytes is not None:
                    effective_str = (
                        rb
                        if rb != ""
                        else (non_empty_raw_bytes.decode("utf-8", errors="replace") if non_empty_raw_bytes else "")
                    )
                    if payload_sha256 and effective_str and self._sha256_text(effective_str) == payload_sha256:
                        det.readback_matches_payload = True
                    if det.overwritten:
                        det.resurrected_by_manager = True
                    any_still_present = True
                elif sel in CRITICAL_SELECTIONS and not det.sentinel_roundtrip_ok:
                    # Sentinel never took effect -> cannot trust ownership on Wayland
                    if not focus_ok:
                        any_none_or_unfocused = True
                    else:
                        any_still_present = True

        # Fail-closed status resolution
        if any_still_present:
            return (
                SCRUB_STATUS_FAILED_PRESENT,
                False,
                True,
                details,
                cut_cleared,
            )
        if any_none_or_unfocused:
            return (
                SCRUB_STATUS_PENDING_FOCUS,
                False,
                True,
                details,
                cut_cleared,
            )

        # Verify ALL critical selections proved sentinel + non-null empty readback
        all_critical_ok = all(
            details[s].sentinel_roundtrip_ok
            and details[s].readback_non_null
            and details[s].readback_empty
            and not details[s].resurrected_by_manager
            for s in CRITICAL_SELECTIONS
        )
        if all_critical_ok:
            return (
                SCRUB_STATUS_VERIFIED_EMPTY,
                True,
                False,
                details,
                cut_cleared,
            )
        return (
            SCRUB_STATUS_PENDING_FOCUS,
            False,
            True,
            details,
            cut_cleared,
        )

    @staticmethod
    def _build_banner_copy(
        scrub_status: str,
        managers: list[DetectedClipboardManager],
        mime_divergence: bool,
        primary_distinct: bool,
    ) -> tuple[str, str, str]:
        """Generate honest, plain-English clipboard safety banner headline & warning."""
        mgr_names = ", ".join(m.display_name for m in managers)
        extra_notes: list[str] = []
        if mime_divergence:
            extra_notes.append(
                "Clipboard contained divergent HTML/MIME formats (possible ClickFix hidden text)."
            )
        if primary_distinct:
            extra_notes.append(
                "Middle-click selection (PRIMARY) held a different command than Ctrl+C (CLIPBOARD); both were scrubbed."
            )

        if scrub_status == SCRUB_STATUS_VERIFIED_EMPTY:
            if managers:
                headline = (
                    f"Active clipboard cleared — Warning: {mgr_names} history manager is running"
                )
                instructions = " ".join(m.user_instructions for m in managers)
                warning = (
                    f"Active CLIPBOARD and middle-click PRIMARY selections were scrubbed and "
                    f"verified empty, but {mgr_names} is running and may have archived a copy "
                    f"when you originally copied the command. {instructions}"
                )
                if extra_notes:
                    warning += " " + " ".join(extra_notes)
                return BANNER_WARNING, headline, warning

            headline = "Clipboard & middle-click selection cleared and verified empty"
            warning = " ".join(extra_notes) if extra_notes else (
                "CLIPBOARD, PRIMARY (middle-click), SECONDARY, and X11 cut buffers were "
                "overwritten and verified empty."
            )
            severity = BANNER_WARNING if (mime_divergence or primary_distinct) else BANNER_SAFE
            return severity, headline, warning

        if scrub_status == SCRUB_STATUS_PENDING_FOCUS:
            headline = "Warning: Clipboard scrub pending window focus — command may STILL be armed"
            warning = (
                "HearthShell lost Wayland/window focus before clipboard readback could verify "
                "an empty state (readback returned unavailable/None). Do NOT paste into a "
                "terminal — return focus to this HearthAV window to complete automatic scrubbing."
            )
            if managers:
                warning += f" Also note: {mgr_names} is running and may retain history."
            return BANNER_CRITICAL, headline, warning

        # SCRUB_STATUS_FAILED_PRESENT
        headline = "DANGER: Clipboard scrub FAILED — command text is STILL present"
        warning = (
            "Readback after scrubbing still returned non-empty text"
            + (f" ({mgr_names} may have locked or restored it)." if managers else ".")
            + " Do NOT press Ctrl+V or middle-click inside a terminal until you manually clear "
            "your clipboard and clipboard history."
        )
        return BANNER_CRITICAL, headline, warning

    def capture_and_scrub(self, source: str = "paste_button") -> ClipboardCaptureAndScrubResult:
        """Atomic capture from CLIPBOARD + PRIMARY (all MIME targets) followed by
        immediate verified multi-selection scrub.
        """
        managers = self.backend.detect_clipboard_managers()
        had_focus = bool(self.backend.has_window_focus())

        # 1. Audit CLIPBOARD and PRIMARY
        (
            cb_text,
            cb_len,
            cb_trunc,
            cb_targets,
            cb_sizes,
            cb_div,
            cb_div_reason,
            cb_html_vis,
            cb_alt_plains,
        ) = self._audit_selection_mimes(SELECTION_CLIPBOARD)

        (
            pr_text,
            pr_len,
            pr_trunc,
            pr_targets,
            pr_sizes,
            pr_div,
            pr_div_reason,
            pr_html_vis,
            pr_alt_plains,
        ) = self._audit_selection_mimes(SELECTION_PRIMARY)

        # Determine primary capture payload (middle-click prefers PRIMARY; otherwise
        # CLIPBOARD with automatic PRIMARY-only AND HTML-only fallbacks so nothing is blind!)
        primary_distinct = bool(cb_text and pr_text and cb_text != pr_text)
        alternate_selection_text = ""
        if source == "middle_click" and pr_text:
            captured_selection = "BOTH" if primary_distinct else SELECTION_PRIMARY
            captured_text = pr_text
            if primary_distinct:
                alternate_selection_text = cb_text
        elif cb_text:
            captured_selection = "BOTH" if primary_distinct else SELECTION_CLIPBOARD
            captured_text = cb_text
            if primary_distinct:
                alternate_selection_text = pr_text
        elif pr_text:
            captured_selection = SELECTION_PRIMARY
            captured_text = pr_text
        elif cb_html_vis.strip():
            captured_selection = "CLIPBOARD_HTML"
            captured_text = cb_html_vis.strip()
        elif pr_html_vis.strip():
            captured_selection = "PRIMARY_HTML"
            captured_text = pr_html_vis.strip()
        else:
            captured_selection = "NONE"
            captured_text = ""

        alternate_plain_payloads: list[str] = []
        seen_alt: set[str] = {captured_text}
        if alternate_selection_text:
            seen_alt.add(alternate_selection_text)
        for cand in cb_alt_plains + pr_alt_plains:
            if cand and cand not in seen_alt:
                seen_alt.add(cand)
                alternate_plain_payloads.append(cand)

        captured_bytes_len = len(captured_text.encode("utf-8", errors="replace"))
        truncated = bool(cb_trunc or pr_trunc)
        payload_sha256 = self._sha256_text(captured_text) if captured_text else ""

        offered_all = sorted(set(cb_targets) | set(pr_targets))
        audited_sizes = {f"CLIPBOARD:{k}": v for k, v in cb_sizes.items()}
        for k, v in pr_sizes.items():
            audited_sizes[f"PRIMARY:{k}"] = v

        mime_divergence = bool(cb_div or pr_div)
        reasons = [r for r in (cb_div_reason, pr_div_reason) if r]
        divergence_reason = "; ".join(reasons)
        html_visible = cb_html_vis or pr_html_vis

        # 2. Immediately scrub ALL selections + CUT_BUFFER0..7 and verify readback
        (
            scrub_status,
            scrub_verified,
            pending_on_focus,
            details,
            cut_cleared,
        ) = self._scrub_selections_atomic(payload_sha256)

        self.pending_scrub_on_focus = pending_on_focus
        self._pending_payload_sha256 = payload_sha256 if pending_on_focus else ""

        banner_sev, banner_head, user_warn = self._build_banner_copy(
            scrub_status, managers, mime_divergence, primary_distinct
        )

        result = ClipboardCaptureAndScrubResult(
            source=source,
            display_backend=self.backend.display_backend,
            window_had_focus=had_focus,
            captured_selection=captured_selection,
            captured_text=captured_text,
            captured_bytes_len=captured_bytes_len,
            truncated_over_256kib=truncated,
            payload_sha256=payload_sha256,
            clipboard_text_len=cb_len,
            primary_text_len=pr_len,
            primary_distinct_command_detected=primary_distinct,
            primary_captured_text=pr_text if primary_distinct else "",
            alternate_selection_text=alternate_selection_text,
            alternate_plain_payloads=alternate_plain_payloads,
            offered_mime_types=offered_all,
            mime_payloads_audited=audited_sizes,
            html_text_extracted=html_visible,
            mime_divergence_detected=mime_divergence,
            mime_divergence_reason=divergence_reason,
            scrub_status=scrub_status,
            scrub_verified=scrub_verified,
            pending_scrub_on_focus=pending_on_focus,
            selections_scrubbed=details,
            cut_buffers_cleared=cut_cleared,
            detected_managers=managers,
            history_persistence_warning=bool(managers),
            banner_severity=banner_sev,
            banner_headline=banner_head,
            user_warning=user_warn,
        )
        self.last_result = result
        if self._on_status_change is not None:
            self._on_status_change(result)
        return result

    def scrub_all(
        self,
        *,
        source: str = "manual_scrub",
        expected_payload_sha256: str = "",
    ) -> ClipboardCaptureAndScrubResult:
        """Immediately scrub CLIPBOARD, PRIMARY, SECONDARY, and CUT_BUFFER0..7."""
        managers = self.backend.detect_clipboard_managers()
        had_focus = bool(self.backend.has_window_focus())
        sha = expected_payload_sha256 or self._pending_payload_sha256

        (
            scrub_status,
            scrub_verified,
            pending_on_focus,
            details,
            cut_cleared,
        ) = self._scrub_selections_atomic(sha)

        self.pending_scrub_on_focus = pending_on_focus
        if not pending_on_focus:
            self._pending_payload_sha256 = ""

        banner_sev, banner_head, user_warn = self._build_banner_copy(
            scrub_status, managers, False, False
        )
        result = ClipboardCaptureAndScrubResult(
            source=source,
            display_backend=self.backend.display_backend,
            window_had_focus=had_focus,
            captured_selection="NONE",
            captured_text="",
            captured_bytes_len=0,
            truncated_over_256kib=False,
            payload_sha256=sha,
            scrub_status=scrub_status,
            scrub_verified=scrub_verified,
            pending_scrub_on_focus=pending_on_focus,
            selections_scrubbed=details,
            cut_buffers_cleared=cut_cleared,
            detected_managers=managers,
            history_persistence_warning=bool(managers),
            banner_severity=banner_sev,
            banner_headline=banner_head,
            user_warning=user_warn,
        )
        self.last_result = result
        if self._on_status_change is not None:
            self._on_status_change(result)
        return result

    def on_window_focus_in(self) -> ClipboardCaptureAndScrubResult | None:
        """Automatic fail-closed Wayland focus-regain re-scrub hook (`RS-07`)."""
        if not self.pending_scrub_on_focus:
            return None
        return self.scrub_all(
            source="focus_in_rescrub",
            expected_payload_sha256=self._pending_payload_sha256,
        )

    def authorize_copy_out(
        self,
        text: str,
        verdict_tier: str,
        *,
        explicit_override_confirmed: bool = False,
        write_to_clipboard: bool = True,
    ) -> CopyOutAuthorization:
        """Anti-accidental-paste copy-out gate.

        - HARD-BLOCKS `T3` (`DANGEROUS`) and `T4` (`CRITICAL`) unless
          `explicit_override_confirmed=True` (two-step confirmation).
        - ALWAYS strips raw ANSI CSI/OSC/DCS, CR, BiDi controls, Unicode Tags,
          zero-width chars, C0/C1 controls, and trailing auto-exec newlines
          before writing to `CLIPBOARD` (never exports to `PRIMARY`).
        """
        raw_tier = str(verdict_tier or "T4").strip().upper()
        norm_tier = _TIER_NORMALIZE.get(raw_tier, "T4")
        sanitized, hazards = sanitize_for_copy_out(text)

        is_blocked_tier = norm_tier in _BLOCKED_COPY_OUT_TIERS or raw_tier in _BLOCKED_COPY_OUT_TIERS
        if is_blocked_tier and not explicit_override_confirmed:
            return CopyOutAuthorization(
                allowed=False,
                verdict_tier=norm_tier,
                explicit_override_used=False,
                reason=(
                    f"Copy-out blocked for {norm_tier} command to prevent accidental "
                    "terminal execution. Explicit two-step confirmation is required."
                ),
                sanitized_text=sanitized,
                stripped_hazards=hazards,
                written_to_clipboard=False,
            )

        written = False
        if write_to_clipboard:
            # Write ONLY to CLIPBOARD (never export to PRIMARY!)
            written = bool(
                self.backend.write_text_with_hints(
                    SELECTION_CLIPBOARD,
                    sanitized,
                    privacy_hints=None,
                )
            )
            if written:
                self.backend.store_selection(SELECTION_CLIPBOARD)
                self.backend.sync_display()

        return CopyOutAuthorization(
            allowed=True,
            verdict_tier=norm_tier,
            explicit_override_used=bool(is_blocked_tier and explicit_override_confirmed),
            reason=(
                "Copied sanitized command to CLIPBOARD after explicit two-step override."
                if is_blocked_tier
                else f"Copied sanitized {norm_tier} command to CLIPBOARD."
            ),
            sanitized_text=sanitized,
            stripped_hazards=hazards,
            written_to_clipboard=written,
        )

    def copy_defanged_report(
        self,
        text: str,
        verdict_tier: str,
        headline: str = "",
    ) -> tuple[bool, str]:
        """Always-safe copy-out of a `# [HEARTHSHELL-DEFANGED]` inert report."""
        report = format_defanged_report(text, verdict_tier, headline)
        written = bool(
            self.backend.write_text_with_hints(
                SELECTION_CLIPBOARD, report, privacy_hints=None
            )
        )
        if written:
            self.backend.store_selection(SELECTION_CLIPBOARD)
            self.backend.sync_display()
        return written, report
