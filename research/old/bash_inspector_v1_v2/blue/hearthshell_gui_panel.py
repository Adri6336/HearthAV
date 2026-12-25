#!/usr/bin/env python3
"""HearthShell Pillar E — Hardened GTK3 Command Inspector Panel & Headless-Testable
Controller (H10, RS-07, RS-08, RS-09, RS-10).

Design & Security Invariants:
- Matches `HearthAV/desktop.py` CSS theme (`#hearth`), widget primitives
  (`card`, `label`, `button`, `box`, `scroll`), and off-UI-thread worker model
  (`threading.Thread(daemon=True)` -> `GLib.idle_add`) WITHOUT modifying `HearthAV/`.
- Strict Intake Gating (`RS-08`):
  - `drag_dest_unset()` + `drag-data-received` stop on input `Gtk.TextView`
  - Intercepts `paste-clipboard`, `button-press-event` (middle-click button 2
    `PRIMARY` paste), `key-press-event` (`Ctrl+V` / `Shift+Insert`), and
    `insert-text` so EVERY intake path routes through `capture_and_scrub()`.
  - Disables copy-out, drag-out (`drag_source_unset()`), and `PRIMARY` selection
    export (`remove_selection_clipboard(PRIMARY)`) on dangerous preview views.
- Strict Pango / HarfBuzz / Cairo Safety (`RS-10`):
  - ALL untrusted display text passes through C11
    `hearthshell_lex.escape_display(..., escape_pango_xml=True)` with bounded
    display length (`<= 65,536` bytes) and visual line-wrapping (`<= 512` chars,
    strictly `<= 4,096` chars per visual line to defeat Cairo 32,767px crashes).
  - ZERO calls to `set_markup()` anywhere in this module (uses `.set_text()` and
    programmatic `Gtk.TextTag` spans exclusively).
- Crisp Plain-English UI Sections:
  1. Clipboard Safety Banner (live verified status + manager/focus warnings)
  2. Verdict Hero Card (`SAFE` / `INFO` / `CAUTION` / `DANGEROUS` / `CRITICAL`)
  3. What This Command Does (Plain English + extracted targets/URLs/paths)
  4. Hidden Tricks & Obfuscation Uncovered (visual spoofing + layers + HearthProbe)
  5. Safe Escaped Preview (`[ESC]`, `[CR]`, `[RLO]`, `[TAG]` badge highlighting,
     copy-out hard-blocked for `T3`/`T4` without explicit two-step confirmation).
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

import hearthshell_clipboard as hs_clip
import hearthshell_lex as hs_lex
import hearthshell_probe_bridge as hs_probe

# ============================================================================
# Hard UI Rendering Budgets & CSS Theme (Matching HearthAV/desktop.py)
# ============================================================================

MAX_UI_PREVIEW_BYTES = 65_536  # 64 KiB strict preview cap (RS-10)
MAX_UI_LINE_CHARS = 512  # Default soft wrap width (<< 4,096 Cairo safety ceiling)
HARD_MAX_UI_LINE_CHARS = 4_096  # Absolute maximum chars per visual line (RS-10)
_TRUNCATION_MARKER = "\n[TRUNCATED FOR SAFE DISPLAY]"

VERDICT_META: dict[str, tuple[str, str]] = {
    "T0": ("SAFE", "verdict-safe"),
    "T1": ("INFO", "verdict-info"),
    "T2": ("CAUTION", "verdict-caution"),
    "T3": ("DANGEROUS", "verdict-dangerous"),
    "T4": ("CRITICAL", "verdict-critical"),
}

HEARTHSHELL_CSS = b"""
#hearth .hs-banner { border-radius: 12px; border: 1px solid #dfd8d9; background: #fff; }
#hearth .hs-banner.clip-safe { background: #eef7f3; border-color: #9fd0bc; }
#hearth .hs-banner.clip-safe label { color: #194d3a; }
#hearth .hs-banner.clip-warning { background: #fff0e5; border-color: #f5c6a6; }
#hearth .hs-banner.clip-warning label { color: #693522; }
#hearth .hs-banner.clip-critical { background: #fdecec; border-color: #e48e96; }
#hearth .hs-banner.clip-critical label { color: #7a1420; font-weight: bold; }
#hearth .hero.verdict-safe { background-image: linear-gradient(112deg, #1d4d3e, #2b6b56); }
#hearth .hero.verdict-info { background-image: linear-gradient(112deg, #352c40, #533347 65%, #874838); }
#hearth .hero.verdict-caution { background-image: linear-gradient(112deg, #6e4514, #9c611b); }
#hearth .hero.verdict-dangerous { background-image: linear-gradient(110deg, #6b1f2c, #9a2f3a); }
#hearth .hero.verdict-critical { background-image: linear-gradient(110deg, #4b0f1b, #8d1526); }
#hearth textview.cmd-input, #hearth textview.cmd-preview {
  background: #fdfbfa;
  color: #302c37;
  border: 1px solid #e9e3e0;
  border-radius: 8px;
}
#hearth .hs-pill { font-size: 9pt; font-weight: bold; color: #993c20; }
"""

# Regex matching C11 escape badges produced by hs_lex.escape_display()
_RE_HAZARD_BADGE = re.compile(
    r"\[(?:"
    r"ESC(?:\[[^\]]*)?|"
    r"OSC(?:52|8)?[^\]]*|"
    r"DCS[^\]]*|APC[^\]]*|SOS[^\]]*|PM[^\]]*|"
    r"CR|LF|FF|VT|NEL|LS|PS|NUL|"
    r"(?:RLO|LRO|LRE|RLE|PDF|LRI|RLI|FSI|PDI|ALM|LRM|RLM|BIDI)(?:\s+U\+[0-9A-F]+)?|"
    r"TAG(?:\s+U\+[0-9A-F]+)?|"
    r"ZWSP|ZWNJ|ZWJ|BOM|WJ|SHY|ZW(?:\s+U\+[0-9A-F]+)?|"
    r"CTRL\s+0x[0-9A-F]+|C1\s+0x[0-9A-F]+|BAD-UTF8[^\]]*|ZALGO[^\]]*|HOMOGLYPH[^\]]*|"
    r"TRUNCATED FOR SAFE DISPLAY"
    r")\]"
)

_CRITICAL_BADGE_PREFIXES = (
    "[ESC",
    "[OSC52",
    "[OSC8",
    "[DCS",
    "[CR]",
    "[RLO",
    "[LRO",
    "[RLI",
    "[LRI",
    "[FSI",
    "[PDI",
    "[BIDI",
    "[TAG",
    "[NUL]",
)


# ============================================================================
# Strict C11 Pango/HarfBuzz/Cairo Safe Display Helpers (RS-10)
# ============================================================================


def _wrap_long_lines(text: str, max_line_chars: int) -> str:
    """Hard-wrap any visual line exceeding `max_line_chars` (<= 4,096) to prevent
    Cairo 32,767px coordinate-space crashes on giant single-line inputs, while
    NEVER splitting an XML/Pango entity (`&lt;`, `&gt;`, `&amp;`, `&apos;`, `&quot;`).
    """
    limit = max(32, min(int(max_line_chars), HARD_MAX_UI_LINE_CHARS))
    out_lines: list[str] = []
    for line in text.split("\n"):
        n = len(line)
        if n <= limit:
            out_lines.append(line)
            continue
        idx = 0
        while idx < n:
            end = min(idx + limit, n)
            if end < n:
                # Never slice through the middle of an XML entity (&...;)
                search_start = max(idx, end - 14)
                amp = line.rfind("&", search_start, end)
                if amp != -1 and ";" not in line[amp:end] and amp > idx:
                    end = amp
            out_lines.append(line[idx:end])
            idx = end
    return "\n".join(out_lines)


def _truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate string cleanly on a UTF-8 codepoint AND XML-entity boundary to <= max_bytes."""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, False
    marker_bytes = _TRUNCATION_MARKER.encode("utf-8")
    keep = max(0, max_bytes - len(marker_bytes))
    clipped = raw[:keep].decode("utf-8", errors="ignore")
    # Drop any incomplete trailing XML entity (&amp, &lt, etc.) so Pango.parse_markup never fails
    amp = clipped.rfind("&", max(0, len(clipped) - 16))
    if amp != -1 and ";" not in clipped[amp:]:
        clipped = clipped[:amp]
    return clipped + _TRUNCATION_MARKER, True


def sanitize_ui_text(
    raw: str | bytes | bytearray,
    *,
    max_bytes: int = MAX_UI_PREVIEW_BYTES,
    max_line_chars: int = MAX_UI_LINE_CHARS,
) -> tuple[str, bool]:
    """Guaranteed Pango/HarfBuzz/Cairo-safe rendering pipeline via C11 `hs_lex`.

    - Runs C11 `hearthshell_lex.escape_display(..., escape_pango_xml=True)`
    - Wraps every line to `<= min(max_line_chars, 4096)` chars
    - Caps total UTF-8 length to `<= min(max_bytes, 65536)` bytes
    """
    cap_bytes = max(64, min(int(max_bytes), MAX_UI_PREVIEW_BYTES))
    escaped, c11_trunc = hs_lex.escape_display(
        raw,
        escape_pango_xml=True,
        out_cap=cap_bytes,
    )
    wrapped = _wrap_long_lines(escaped, max_line_chars=max_line_chars)
    bounded, byte_trunc = _truncate_utf8_bytes(wrapped, cap_bytes)
    return bounded, bool(c11_trunc or byte_trunc)


def sanitize_ui_label(raw: Any, *, max_bytes: int = 4_096) -> str:
    """Single-value helper returning C11-escaped, bounded UI label text."""
    text, _ = sanitize_ui_text(
        "" if raw is None else str(raw),
        max_bytes=min(max_bytes, MAX_UI_PREVIEW_BYTES),
        max_line_chars=MAX_UI_LINE_CHARS,
    )
    return text


def extract_hazard_badge_spans(safe_text: str) -> list[tuple[int, int, str]]:
    """Locate `[ESC...]`, `[CR]`, `[RLO ...]`, `[TAG ...]`, etc. spans for TextTag styling."""
    spans: list[tuple[int, int, str]] = []
    for match in _RE_HAZARD_BADGE.finditer(safe_text):
        tok = match.group(0)
        kind = (
            "badge_crit"
            if any(tok.startswith(pfx) for pfx in _CRITICAL_BADGE_PREFIXES)
            else "badge_warn"
        )
        spans.append((match.start(), match.end(), kind))
    return spans


def create_safe_preview_buffer() -> Any:
    """Create a headless-capable GTK3 `Gtk.TextBuffer` pre-configured with hazard
    `Gtk.TextTag` styles (usable both in real GTK3 UI and display-independent tests).
    """
    import gi  # type: ignore

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk  # type: ignore

    buf = Gtk.TextBuffer()
    buf.create_tag(
        "badge_crit",
        background="#8d1526",
        foreground="#fffaf7",
        weight=700,
    )
    buf.create_tag(
        "badge_warn",
        background="#fff0e5",
        foreground="#993c20",
        weight=700,
    )
    return buf


def populate_safe_preview_buffer(
    text_buffer: Any,
    safe_text: str,
    badge_spans: list[tuple[int, int, str]] | None = None,
) -> None:
    """Write C11-escaped text into a `Gtk.TextBuffer` and apply `Gtk.TextTag` spans."""
    text_buffer.set_text(safe_text)
    spans = badge_spans if badge_spans is not None else extract_hazard_badge_spans(safe_text)
    for start_off, end_off, tag_name in spans:
        start_iter = text_buffer.get_iter_at_offset(start_off)
        end_iter = text_buffer.get_iter_at_offset(end_off)
        text_buffer.apply_tag_by_name(tag_name, start_iter, end_iter)


def guard_text_buffer_insert(
    text_buffer: Any,
    location: Any,
    inserted_text: str,
    _length: int,
    *,
    guard_state: dict[str, bool],
    on_untrusted_insert: Callable[[str], None] | None = None,
) -> None:
    """`Gtk.TextBuffer::insert-text` safety guard preventing raw control/BiDi/Zalgo/
    oversized text from entering GTK3/Pango/HarfBuzz directly (`RS-08`, `RS-10`).
    """
    if guard_state.get("internal_write", False):
        return
    # Stop default raw insertion; route through C11 sanitizer / controller!
    text_buffer.stop_emission_by_name("insert-text")
    if on_untrusted_insert is not None:
        on_untrusted_insert(inserted_text)
        return
    safe_chunk, _ = sanitize_ui_text(
        inserted_text,
        max_bytes=MAX_UI_PREVIEW_BYTES,
        max_line_chars=MAX_UI_LINE_CHARS,
    )
    guard_state["internal_write"] = True
    try:
        text_buffer.insert(location, safe_chunk)
    finally:
        guard_state["internal_write"] = False


# ============================================================================
# Headless-Testable View-Model Dataclasses (5 Crisp Plain-English UI Sections)
# ============================================================================


@dataclass
class ClipboardBannerVM:
    status: str = hs_clip.SCRUB_STATUS_UNSCRUBBED
    severity: str = hs_clip.BANNER_SAFE
    headline: str = "Ready to safely inspect a copied command"
    detail: str = (
        "Use &apos;Paste &amp; Inspect Safely&apos; (or Ctrl+V / Ctrl+Shift+V / middle-click). "
        "HearthShell captures your clipboard and immediately clears CLIPBOARD, "
        "PRIMARY (middle-click), SECONDARY, and X11 cut buffers."
    )
    pending_focus: bool = False
    detected_managers: list[str] = field(default_factory=list)
    mime_divergence: bool = False
    primary_distinct: bool = False


@dataclass
class VerdictHeroVM:
    tier: str = "T0"
    label: str = "SAFE"
    risk_score: float = 0.0
    headline: str = "No command inspected yet."
    recommendation: str = "Copy a command and click &apos;Paste &amp; Inspect Safely&apos; to check it offline."
    css_class: str = "verdict-info"


@dataclass
class PlainEnglishVM:
    steps: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    files_written_or_deleted: list[str] = field(default_factory=list)
    persistence_locations: list[str] = field(default_factory=list)
    uses_admin_privileges: bool = False


@dataclass
class HiddenTricksVM:
    visual_spoofing_items: list[str] = field(default_factory=list)
    obfuscation_layers: list[str] = field(default_factory=list)
    hearthprobe_hits: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    clipboard_mime_warnings: list[str] = field(default_factory=list)
    has_hidden_tricks: bool = False


@dataclass
class SafePreviewVM:
    text: str = ""
    truncated: bool = False
    hazard_badges: list[tuple[int, int, str]] = field(default_factory=list)
    copy_out_blocked: bool = False
    raw_command_present: bool = False


@dataclass
class InspectorViewModel:
    scanning: bool = False
    clipboard_banner: ClipboardBannerVM = field(default_factory=ClipboardBannerVM)
    verdict_hero: VerdictHeroVM = field(default_factory=VerdictHeroVM)
    plain_english: PlainEnglishVM = field(default_factory=PlainEnglishVM)
    hidden_tricks: HiddenTricksVM = field(default_factory=HiddenTricksVM)
    safe_preview: SafePreviewVM = field(default_factory=SafePreviewVM)
    drag_drop_blocked_count: int = 0
    intake_events: list[str] = field(default_factory=list)


# ============================================================================
# Default Offline Analyzer (Pillars A-D)
# ============================================================================


def _default_analyzer(raw_bytes: bytes) -> dict[str, Any]:
    return hs_probe.analyze_pillar_d(raw_bytes, enable_rust_worker=False)


# ============================================================================
# Pure Headless-Testable Controller (`CommandInspectorController`)
# ============================================================================


class CommandInspectorController:
    """Headless-testable state machine + Pango-safe view-model renderer.

    Coordinates `HearthShellClipboardEngine`, background daemon analysis threads,
    `GLib.idle_add` (or injected dispatcher) UI updates, intake gating, and
    copy-out authorization.
    """

    def __init__(
        self,
        clipboard_engine: hs_clip.HearthShellClipboardEngine,
        *,
        analyzer_fn: Callable[[bytes], dict[str, Any]] | None = None,
        ui_dispatch: Callable[[Callable[[], Any]], Any] | None = None,
        on_view_model_updated: Callable[[InspectorViewModel], None] | None = None,
    ) -> None:
        self.clipboard_engine = clipboard_engine
        self._analyzer_fn = analyzer_fn or _default_analyzer
        self._ui_dispatch = ui_dispatch or self._default_glib_dispatch
        self._on_view_model_updated = on_view_model_updated

        self.view_model = InspectorViewModel()
        self.closed: bool = False
        self._raw_command_text: str = ""
        self._last_report: dict[str, Any] | None = None
        self._last_clipboard_result: hs_clip.ClipboardCaptureAndScrubResult | None = None
        self._scan_gen: int = 0
        self._lock = threading.Lock()
        self._active_thread: threading.Thread | None = None
        self._analysis_thread_ids: list[int] = []

    @staticmethod
    def _default_glib_dispatch(fn: Callable[[], Any]) -> Any:
        from gi.repository import GLib  # type: ignore

        return GLib.idle_add(fn)

    def _notify_ui(self) -> None:
        if self._on_view_model_updated is not None and not self.closed:
            self._on_view_model_updated(self.view_model)

    def _apply_clipboard_result_to_banner(
        self, clip_res: hs_clip.ClipboardCaptureAndScrubResult
    ) -> None:
        self._last_clipboard_result = clip_res
        self.view_model.clipboard_banner = ClipboardBannerVM(
            status=sanitize_ui_label(clip_res.scrub_status, max_bytes=128),
            severity=sanitize_ui_label(clip_res.banner_severity, max_bytes=64),
            headline=sanitize_ui_label(clip_res.banner_headline, max_bytes=1024),
            detail=sanitize_ui_label(clip_res.user_warning, max_bytes=2048),
            pending_focus=bool(clip_res.pending_scrub_on_focus),
            detected_managers=[
                sanitize_ui_label(m.display_name, max_bytes=128)
                for m in clip_res.detected_managers
            ],
            mime_divergence=bool(clip_res.mime_divergence_detected),
            primary_distinct=bool(clip_res.primary_distinct_command_detected),
        )

    def _build_view_model_from_report(
        self,
        raw_text: str,
        report: dict[str, Any],
        clip_res: hs_clip.ClipboardCaptureAndScrubResult | None,
    ) -> None:
        tier = str(report.get("tier", "T4")).upper()
        if tier not in VERDICT_META:
            tier = "T4"
        label_name, css_class = VERDICT_META[tier]
        risk_score = float(report.get("risk_score", 0.0))

        self.view_model.verdict_hero = VerdictHeroVM(
            tier=tier,
            label=label_name,
            risk_score=risk_score,
            headline=sanitize_ui_label(
                report.get("headline", f"{label_name}: Inspection complete."),
                max_bytes=2048,
            ),
            recommendation=sanitize_ui_label(
                report.get("recommendation", ""),
                max_bytes=2048,
            ),
            css_class=css_class,
        )

        # Section 3: What This Command Does (Plain English)
        raw_steps = report.get("plain_english_steps") or []
        steps = [sanitize_ui_label(s, max_bytes=2048) for s in raw_steps[:64]]
        iocs = report.get("extracted_iocs") or {}
        sys_chg = report.get("system_changes") or {}
        self.view_model.plain_english = PlainEnglishVM(
            steps=steps,
            urls=[sanitize_ui_label(u, max_bytes=1024) for u in (iocs.get("urls") or [])[:32]],
            domains=[sanitize_ui_label(d, max_bytes=512) for d in (iocs.get("domains") or [])[:32]],
            ips=[sanitize_ui_label(i, max_bytes=256) for i in (iocs.get("ips") or [])[:32]],
            sensitive_paths=[
                sanitize_ui_label(p, max_bytes=1024)
                for p in (iocs.get("sensitive_paths") or [])[:32]
            ],
            files_written_or_deleted=[
                sanitize_ui_label(p, max_bytes=1024)
                for p in (sys_chg.get("files_written_or_deleted") or [])[:32]
            ],
            persistence_locations=[
                sanitize_ui_label(p, max_bytes=1024)
                for p in (sys_chg.get("persistence_locations") or [])[:32]
            ],
            uses_admin_privileges=bool(sys_chg.get("uses_admin_privileges", False)),
        )

        # Section 4: Hidden Tricks & Obfuscation Uncovered
        hidden_items = [
            sanitize_ui_label(h, max_bytes=2048)
            for h in (report.get("hidden_behaviors_uncovered") or [])[:64]
        ]

        pillar_b = report.get("pillar_b") or {}
        layers_out: list[str] = []
        raw_layers = pillar_b.get("layers") or []
        for idx, layer in enumerate(raw_layers[:16]):
            if not isinstance(layer, dict):
                continue
            transforms = layer.get("transforms") or layer.get("transforms_applied") or []
            edge = layer.get("edge_kind") or layer.get("reason") or "unwrap"
            preview_str = (
                layer.get("resolved_command")
                or layer.get("canonical_bash")
                or layer.get("decoded_text")
                or layer.get("text")
                or ""
            )
            if idx == 0 and not transforms:
                continue
            t_label = ", ".join(str(t) for t in transforms) if transforms else str(edge)
            snippet = sanitize_ui_label(preview_str[:240], max_bytes=512)
            layers_out.append(
                sanitize_ui_label(f"Layer {idx} ({t_label}): {snippet}", max_bytes=1024)
            )
        if pillar_b.get("opaque_dynamic_exec"):
            layers_out.append(
                sanitize_ui_label(
                    "Opaque dynamic execution detected: runtime/encrypted payload flows into a shell sink.",
                    max_bytes=512,
                )
            )

        probe = report.get("probe_bridge") or {}
        hp_hits: list[str] = []
        for sig in (probe.get("hearthprobe_signals") or [])[:32]:
            if isinstance(sig, dict):
                code = sig.get("code", "signal")
                detail = sig.get("detail", "")
                mitre = sig.get("mitre", "")
                entry = f"[{code}] {detail}" + (f" ({mitre})" if mitre else "")
                hp_hits.append(sanitize_ui_label(entry, max_bytes=1024))
            else:
                hp_hits.append(sanitize_ui_label(sig, max_bytes=512))
        if probe.get("rust_worker_verdict") == "review":
            hp_hits.append(
                sanitize_ui_label(
                    "Rust hearth-scan-worker flagged matched YARA-X / HearthProbe rules.",
                    max_bytes=512,
                )
            )

        mitre_list = [
            sanitize_ui_label(m, max_bytes=64)
            for m in (report.get("mitre_techniques") or [])[:32]
        ]

        mime_warns: list[str] = []
        if clip_res is not None:
            if clip_res.mime_divergence_detected:
                mime_warns.append(
                    sanitize_ui_label(
                        f"Clipboard MIME divergence detected ({clip_res.mime_divergence_reason}): "
                        "HTML and plain-text clipboard formats disagree.",
                        max_bytes=1024,
                    )
                )
            if clip_res.primary_distinct_command_detected:
                mime_warns.append(
                    sanitize_ui_label(
                        "Middle-click PRIMARY selection held a different command than Ctrl+C CLIPBOARD.",
                        max_bytes=1024,
                    )
                )
            if clip_res.truncated_over_256kib:
                mime_warns.append(
                    sanitize_ui_label(
                        "Oversized clipboard payload (>256 KiB) was safely truncated at intake.",
                        max_bytes=512,
                    )
                )

        self.view_model.hidden_tricks = HiddenTricksVM(
            visual_spoofing_items=hidden_items,
            obfuscation_layers=layers_out,
            hearthprobe_hits=hp_hits,
            mitre_techniques=mitre_list,
            clipboard_mime_warnings=mime_warns,
            has_hidden_tricks=bool(hidden_items or layers_out or hp_hits or mime_warns),
        )

        # Section 5: Safe Escaped Preview (strictly C11 escaped, <= 64 KiB, <= 512 chars/line)
        safe_preview_str, was_trunc = sanitize_ui_text(
            raw_text,
            max_bytes=MAX_UI_PREVIEW_BYTES,
            max_line_chars=MAX_UI_LINE_CHARS,
        )
        badges = extract_hazard_badge_spans(safe_preview_str)
        self.view_model.safe_preview = SafePreviewVM(
            text=safe_preview_str,
            truncated=was_trunc,
            hazard_badges=badges,
            copy_out_blocked=(tier in ("T3", "T4")),
            raw_command_present=bool(raw_text),
        )

    # ------------------------------------------------------------------
    # Synchronous & Threaded Analysis Entrypoints
    # ------------------------------------------------------------------

    def inspect_sync(
        self,
        raw_text: str,
        *,
        clip_res: hs_clip.ClipboardCaptureAndScrubResult | None = None,
    ) -> InspectorViewModel:
        """Analyze `raw_text` synchronously and populate the Pango-safe ViewModel."""
        self._raw_command_text = raw_text
        raw_bytes = raw_text.encode("utf-8", errors="replace")[: hs_clip.MAX_CLIPBOARD_BYTES]

        # If PRIMARY held a distinct command alongside CLIPBOARD, inspect both
        # by concatenating with a clear newline if needed, or inspecting primary too
        report = self._analyzer_fn(raw_bytes)
        if clip_res is not None and clip_res.primary_distinct_command_detected and clip_res.primary_captured_text:
            pr_bytes = clip_res.primary_captured_text.encode("utf-8", errors="replace")[
                : hs_clip.MAX_CLIPBOARD_BYTES
            ]
            pr_report = self._analyzer_fn(pr_bytes)
            if int(pr_report.get("tier_num", 0)) > int(report.get("tier_num", 0)):
                report = pr_report

        self._last_report = report
        if clip_res is not None:
            self._apply_clipboard_result_to_banner(clip_res)
        self._build_view_model_from_report(raw_text, report, clip_res)
        self.view_model.scanning = False
        self._notify_ui()
        return self.view_model

    def inspect_async(
        self,
        raw_text: str,
        *,
        clip_res: hs_clip.ClipboardCaptureAndScrubResult | None = None,
        on_complete: Callable[[InspectorViewModel], None] | None = None,
    ) -> threading.Thread:
        """Run heavy command analysis strictly in a background daemon thread and
        marshal UI updates via `ui_dispatch` (`GLib.idle_add`), matching `desktop.py`.
        """
        with self._lock:
            self._scan_gen += 1
            gen = self._scan_gen
            self._raw_command_text = raw_text

        self.view_model.scanning = True
        if clip_res is not None:
            self._apply_clipboard_result_to_banner(clip_res)
        # Immediately render safe escaped preview while background scan runs
        safe_pre, was_trunc = sanitize_ui_text(
            raw_text,
            max_bytes=MAX_UI_PREVIEW_BYTES,
            max_line_chars=MAX_UI_LINE_CHARS,
        )
        self.view_model.safe_preview = SafePreviewVM(
            text=safe_pre,
            truncated=was_trunc,
            hazard_badges=extract_hazard_badge_spans(safe_pre),
            copy_out_blocked=True,  # Fail-closed while scanning!
            raw_command_present=bool(raw_text),
        )
        self._notify_ui()

        raw_bytes = raw_text.encode("utf-8", errors="replace")[: hs_clip.MAX_CLIPBOARD_BYTES]

        def _work() -> None:
            self._analysis_thread_ids.append(threading.get_ident())
            try:
                report = self._analyzer_fn(raw_bytes)
                if (
                    clip_res is not None
                    and clip_res.primary_distinct_command_detected
                    and clip_res.primary_captured_text
                ):
                    pr_bytes = clip_res.primary_captured_text.encode(
                        "utf-8", errors="replace"
                    )[: hs_clip.MAX_CLIPBOARD_BYTES]
                    pr_report = self._analyzer_fn(pr_bytes)
                    if int(pr_report.get("tier_num", 0)) > int(report.get("tier_num", 0)):
                        report = pr_report
            except Exception as exc:
                report = {
                    "tier": "T3",
                    "tier_num": 3,
                    "verdict": "DANGEROUS",
                    "risk_score": 0.75,
                    "headline": f"Analysis error (fail-closed): {exc}",
                    "recommendation": "Do not run this command until it can be inspected cleanly.",
                    "plain_english_steps": ["1. Inspection failed closed due to an internal error."],
                    "hidden_behaviors_uncovered": [],
                    "extracted_iocs": {},
                    "system_changes": {},
                    "pillar_b": {},
                    "probe_bridge": {},
                    "mitre_techniques": [],
                }

            def _apply_on_ui() -> bool:
                if self.closed or gen != self._scan_gen:
                    return False
                self._last_report = report
                self._build_view_model_from_report(raw_text, report, clip_res)
                self.view_model.scanning = False
                self._notify_ui()
                if on_complete is not None:
                    on_complete(self.view_model)
                return False

            self._ui_dispatch(_apply_on_ui)

        t = threading.Thread(target=_work, name=f"hs-inspect-{gen}", daemon=True)
        self._active_thread = t
        t.start()
        return t

    # ------------------------------------------------------------------
    # Intake Gating Handlers (RS-08 — EVERY channel calls capture_and_scrub)
    # ------------------------------------------------------------------

    def _capture_and_inspect(
        self, source: str, *, async_mode: bool = False
    ) -> tuple[hs_clip.ClipboardCaptureAndScrubResult, InspectorViewModel]:
        self.view_model.intake_events.append(source)
        clip_res = self.clipboard_engine.capture_and_scrub(source=source)
        self._apply_clipboard_result_to_banner(clip_res)

        if not clip_res.captured_text:
            self.view_model.verdict_hero = VerdictHeroVM(
                tier="T0",
                label="SAFE",
                risk_score=0.0,
                headline=sanitize_ui_label("Clipboard was empty (nothing to inspect)."),
                recommendation=sanitize_ui_label(
                    "Copy a command first, then click 'Paste & Inspect Safely'."
                ),
                css_class="verdict-info",
            )
            self.view_model.plain_english = PlainEnglishVM()
            self.view_model.hidden_tricks = HiddenTricksVM(
                clipboard_mime_warnings=(
                    [sanitize_ui_label(clip_res.mime_divergence_reason)]
                    if clip_res.mime_divergence_detected
                    else []
                ),
                has_hidden_tricks=bool(clip_res.mime_divergence_detected),
            )
            self.view_model.safe_preview = SafePreviewVM()
            self._notify_ui()
            return clip_res, self.view_model

        if async_mode:
            self.inspect_async(clip_res.captured_text, clip_res=clip_res)
        else:
            self.inspect_sync(clip_res.captured_text, clip_res=clip_res)
        return clip_res, self.view_model

    def handle_paste_button(
        self, *, async_mode: bool = False
    ) -> tuple[hs_clip.ClipboardCaptureAndScrubResult, InspectorViewModel]:
        return self._capture_and_inspect("paste_button", async_mode=async_mode)

    def handle_paste_shortcut(
        self, shortcut: str = "ctrl_v", *, async_mode: bool = False
    ) -> tuple[hs_clip.ClipboardCaptureAndScrubResult, InspectorViewModel]:
        return self._capture_and_inspect(shortcut, async_mode=async_mode)

    def handle_middle_click_paste(
        self, *, async_mode: bool = False
    ) -> tuple[hs_clip.ClipboardCaptureAndScrubResult, InspectorViewModel]:
        return self._capture_and_inspect("middle_click", async_mode=async_mode)

    def handle_text_insert_intercept(
        self, inserted_text: str, *, async_mode: bool = False
    ) -> tuple[hs_clip.ClipboardCaptureAndScrubResult, InspectorViewModel]:
        """Intercept direct `insert-text` events: always scrub clipboard immediately
        and inspect the inserted text safely without letting raw bytes enter Pango.
        """
        self.view_model.intake_events.append("insert_text")
        clip_res = self.clipboard_engine.capture_and_scrub(source="insert_text")
        self._apply_clipboard_result_to_banner(clip_res)
        payload = inserted_text if inserted_text else clip_res.captured_text
        if async_mode:
            self.inspect_async(payload, clip_res=clip_res)
        else:
            self.inspect_sync(payload, clip_res=clip_res)
        return clip_res, self.view_model

    def handle_drag_drop_blocked(self) -> InspectorViewModel:
        """Record and surface a blocked drag-and-drop intake attempt (`RS-08`)."""
        self.view_model.drag_drop_blocked_count += 1
        self.view_model.intake_events.append("drag_drop_blocked")
        self.view_model.clipboard_banner = ClipboardBannerVM(
            status=self.view_model.clipboard_banner.status,
            severity=hs_clip.BANNER_WARNING,
            headline=sanitize_ui_label("Drag-and-drop blocked for safety"),
            detail=sanitize_ui_label(
                "Direct drag-and-drop is disabled to prevent bypassing clipboard sanitization. "
                "Copy the command and click 'Paste & Inspect Safely' instead."
            ),
            pending_focus=self.clipboard_engine.pending_scrub_on_focus,
            detected_managers=list(self.view_model.clipboard_banner.detected_managers),
        )
        self._notify_ui()
        return self.view_model

    def handle_window_focus_in(self) -> hs_clip.ClipboardCaptureAndScrubResult | None:
        """Trigger Wayland fail-closed re-scrub on focus regain (`RS-07`)."""
        res = self.clipboard_engine.on_window_focus_in()
        if res is not None:
            self._apply_clipboard_result_to_banner(res)
            self._notify_ui()
        return res

    def handle_manual_scrub(self) -> hs_clip.ClipboardCaptureAndScrubResult:
        res = self.clipboard_engine.scrub_all(source="manual_scrub")
        self._apply_clipboard_result_to_banner(res)
        self._notify_ui()
        return res

    def handle_copy_out_request(
        self, *, explicit_override_confirmed: bool = False
    ) -> hs_clip.CopyOutAuthorization:
        tier = self.view_model.verdict_hero.tier
        return self.clipboard_engine.authorize_copy_out(
            self._raw_command_text,
            tier,
            explicit_override_confirmed=explicit_override_confirmed,
            write_to_clipboard=True,
        )

    def handle_copy_defanged_report(self) -> tuple[bool, str]:
        return self.clipboard_engine.copy_defanged_report(
            self._raw_command_text,
            self.view_model.verdict_hero.tier,
            self.view_model.verdict_hero.headline,
        )

    def shutdown(self) -> None:
        self.closed = True


# ============================================================================
# Real GTK3 Widget Panel (`CommandInspectorPanel`) — Ready for HearthAV/desktop.py
# ============================================================================


def _gtk_modules() -> tuple[Any, Any, Any, Any]:
    import gi  # type: ignore

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gdk, GLib, Gtk, Pango  # type: ignore

    return Gtk, Gdk, GLib, Pango


def _style(widget: Any, name: str) -> Any:
    widget.get_style_context().add_class(name)
    return widget


def _label(text: str = "", *, wrap: bool = False, role: str | None = None) -> Any:
    Gtk, _Gdk, _GLib, Pango = _gtk_modules()
    w = Gtk.Label(label=sanitize_ui_label(text), xalign=0)
    w.set_selectable(False)  # NEVER auto-export to PRIMARY!
    w.set_line_wrap(wrap)
    if wrap:
        w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(68)
    if role:
        _style(w, role)
    return w


def _button(title: str, fn: Callable[..., Any], primary: bool = False) -> Any:
    Gtk, _Gdk, _GLib, _Pango = _gtk_modules()
    w = Gtk.Button.new_with_label(sanitize_ui_label(title, max_bytes=256))
    if primary:
        _style(w, "primary")
    w.connect("clicked", fn)
    return w


def _box(
    vertical: bool = False,
    gap: int = 10,
    role: str | None = None,
    pad: int = 0,
) -> Any:
    Gtk, _Gdk, _GLib, _Pango = _gtk_modules()
    w = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
        spacing=gap,
    )
    if role:
        _style(w, role)
    for setter in (
        w.set_margin_start,
        w.set_margin_end,
        w.set_margin_top,
        w.set_margin_bottom,
    ):
        setter(pad)
    return w


def _card(
    vertical: bool = False,
    gap: int = 8,
    pad: int = 17,
    role: str = "panel",
) -> tuple[Any, Any]:
    outer = _box(vertical, 0, role)
    inner = _box(vertical, gap, pad=pad)
    outer.pack_start(inner, True, True, 0)
    return outer, inner


def _put(parent: Any, *children: Any) -> None:
    for child in children:
        parent.pack_start(child, False, False, 0)


def _scroll(widget: Any, min_height: int = 110) -> Any:
    Gtk, _Gdk, _GLib, _Pango = _gtk_modules()
    view = Gtk.ScrolledWindow()
    view.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    view.set_min_content_height(min_height)
    view.add(widget)
    return view


def install_hearthshell_css(screen: Any | None = None) -> Any:
    """Load `HEARTHSHELL_CSS` into a `Gtk.CssProvider` (attaching to screen if live)."""
    Gtk, Gdk, _GLib, _Pango = _gtk_modules()
    provider = Gtk.CssProvider()
    provider.load_from_data(HEARTHSHELL_CSS)
    target_screen = screen or (Gdk.Screen.get_default() if Gdk.Display.get_default() else None)
    if target_screen is not None:
        Gtk.StyleContext.add_provider_for_screen(
            target_screen,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
    return provider


try:
    import gi as _gi  # type: ignore

    _gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk as _GtkBase  # type: ignore

    _PANEL_BASE: Any = _GtkBase.Box
except Exception:  # pragma: no cover - fallback only if PyGObject absent
    _PANEL_BASE = object


class CommandInspectorPanel(_PANEL_BASE):
    """Hardened GTK3 `Gtk.Box` Command Inspector panel ready to drop directly
    into `HearthAV/desktop.py`'s `Gtk.Stack` under `"Inspect a command"`.
    """

    STACK_PAGE_TITLE = "Inspect a command"
    STACK_PAGE_ICON = "utilities-terminal-symbolic"

    def __init__(
        self,
        *,
        window: Any | None = None,
        clipboard_backend: hs_clip.ClipboardBackend | None = None,
        analyzer_fn: Callable[[bytes], dict[str, Any]] | None = None,
    ) -> None:
        Gtk, Gdk, GLib, _Pango = _gtk_modules()
        if _PANEL_BASE is not object:
            super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self._Gtk = Gtk
        self._Gdk = Gdk
        self._GLib = GLib
        self._window = window
        self._input_guard_state: dict[str, bool] = {"internal_write": False}
        self._preview_guard_state: dict[str, bool] = {"internal_write": False}

        install_hearthshell_css()

        backend = clipboard_backend or hs_clip.GtkClipboardBackend(window=window)
        self.clipboard_engine = hs_clip.HearthShellClipboardEngine(backend)
        self.controller = CommandInspectorController(
            self.clipboard_engine,
            analyzer_fn=analyzer_fn,
            ui_dispatch=GLib.idle_add,
            on_view_model_updated=self._render_view_model,
        )

        # Self IS the root Gtk.Box matching desktop.py page spacing
        self.widget = self
        self._build_ui()

        # Connect Wayland/X11 focus-in re-scrub hook
        if window is not None:
            window.connect("focus-in-event", self._on_window_focus_in)
        else:
            self.connect("hierarchy-changed", self._on_hierarchy_changed)

        self._render_view_model(self.controller.view_model)

    def _on_hierarchy_changed(self, widget: Any, _prev_toplevel: Any) -> None:
        toplevel = widget.get_toplevel()
        if toplevel is not None and toplevel.is_toplevel() and toplevel is not self._window:
            self._window = toplevel
            if isinstance(self.clipboard_engine.backend, hs_clip.GtkClipboardBackend):
                self.clipboard_engine.backend.set_window(toplevel)
            toplevel.connect("focus-in-event", self._on_window_focus_in)

    def _build_ui(self) -> None:
        Gtk = self._Gtk
        Gdk = self._Gdk

        # Header row
        header = _box(False, 10)
        header.pack_start(_label(self.STACK_PAGE_TITLE, role="heading"), True, True, 0)
        self.spinner = Gtk.Spinner()
        self.paste_btn = _button(
            "Paste & Inspect Safely", self._on_paste_button_clicked, primary=True
        )
        self.scrub_btn = _button("Scrub Clipboard Now", self._on_scrub_clicked)
        _put(header, self.spinner, self.scrub_btn, self.paste_btn)
        _put(self.widget, header)

        # Section 1: Clipboard Safety Banner
        self.clip_banner_card, clip_inner = _card(True, 4, 14, "hs-banner")
        self.clip_banner_title = _label("", wrap=True, role="smallhead")
        self.clip_banner_detail = _label("", wrap=True, role="muted")
        _put(clip_inner, self.clip_banner_title, self.clip_banner_detail)
        _put(self.widget, self.clip_banner_card)

        # Hardened Intake Box (RS-08: drag_dest_unset + paste/middle-click/key/insert-text gated)
        intake_card, intake_inner = _card(True, 6, 14, "panel")
        _put(
            intake_inner,
            _label(
                "Safe Paste Zone (Ctrl+V, Shift+Insert, or Middle-Click automatically captures & scrubs clipboard)",
                wrap=True,
                role="muted",
            ),
        )
        self.input_view = Gtk.TextView(monospace=True)
        _style(self.input_view, "cmd-input")
        self.input_view.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.input_view.set_size_request(-1, 68)
        self.input_view.get_accessible().set_name("Safe command intake area")
        # RS-08 mandatory intake & anti-leak hardening (including copy-out & context menu!)
        self.input_view.drag_dest_unset()
        self.input_view.drag_source_unset()
        self.input_view.connect("drag-data-received", self._on_drag_in_blocked)
        self.input_view.connect("drag-begin", self._on_drag_out_blocked)
        self.input_view.connect("paste-clipboard", self._on_paste_clipboard)
        self.input_view.connect("copy-clipboard", self._on_preview_copy_clipboard)
        self.input_view.connect("cut-clipboard", self._on_preview_cut_clipboard)
        self.input_view.connect("populate-popup", self._on_preview_populate_popup)
        self.input_view.connect("button-press-event", self._on_input_button_press)
        self.input_view.connect("key-press-event", self._on_input_key_press)
        self.input_buf = self.input_view.get_buffer()
        self.input_buf.connect("insert-text", self._on_input_insert_text)
        if Gdk.Display.get_default() is not None:
            self.input_buf.remove_selection_clipboard(
                Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY)
            )
        _put(intake_inner, _scroll(self.input_view, min_height=68))
        _put(self.widget, intake_card)

        # Section 2: Verdict Hero Card
        self.hero_card, hero_inner = _card(True, 6, 17, "hero")
        self.hero_tier_label = _label("", role="muted")
        self.hero_headline = _label("", wrap=True, role="heading")
        self.hero_recommendation = _label("", wrap=True, role="muted")
        _put(hero_inner, self.hero_tier_label, self.hero_headline, self.hero_recommendation)
        _put(self.widget, self.hero_card)

        # Section 3: What This Command Does (Plain English)
        plain_card, plain_inner = _card(True, 6, 15, "panel")
        _put(plain_inner, _label("What This Command Does (Plain English)", role="smallhead"))
        self.plain_steps_label = _label("", wrap=True)
        self.plain_targets_label = _label("", wrap=True, role="muted")
        _put(plain_inner, self.plain_steps_label, self.plain_targets_label)
        _put(self.widget, plain_card)

        # Section 4: Hidden Tricks & Obfuscation Uncovered
        self.hidden_card, hidden_inner = _card(True, 6, 15, "review")
        _put(
            hidden_inner,
            _label("Hidden Tricks & Obfuscation Uncovered", role="smallhead"),
        )
        self.hidden_body_label = _label("", wrap=True)
        self.hidden_probe_label = _label("", wrap=True, role="muted")
        _put(hidden_inner, self.hidden_body_label, self.hidden_probe_label)
        _put(self.widget, self.hidden_card)

        # Section 5: Safe Escaped Preview (Copy-Out Blocked for T3/T4, PRIMARY Unbound, Drag-Out Blocked)
        preview_card, preview_inner = _card(True, 8, 15, "panel")
        preview_head = _box(False, 8)
        preview_head.pack_start(
            _label("Safe Escaped Preview (Control & Spoofing Tokens Highlighted)", role="smallhead"),
            True,
            True,
            0,
        )
        self.copy_defanged_btn = _button(
            "Copy Defanged Report", self._on_copy_defanged_clicked
        )
        self.copy_clean_btn = _button(
            "Copy Clean Command", self._on_copy_clean_clicked
        )
        _put(preview_head, self.copy_defanged_btn, self.copy_clean_btn)
        _put(preview_inner, preview_head)

        self.preview_buf = create_safe_preview_buffer()
        self.preview_view = Gtk.TextView.new_with_buffer(self.preview_buf)
        _style(self.preview_view, "cmd-preview")
        self.preview_view.set_monospace(True)
        self.preview_view.set_editable(False)
        self.preview_view.set_cursor_visible(False)
        self.preview_view.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.preview_view.get_accessible().set_name("Safe escaped command preview")
        # RS-08 anti-accidental-paste hardening on raw/dangerous preview
        self.preview_view.drag_source_unset()
        self.preview_view.drag_dest_unset()
        self.preview_view.connect("drag-begin", self._on_drag_out_blocked)
        self.preview_view.connect("copy-clipboard", self._on_preview_copy_clipboard)
        self.preview_view.connect("cut-clipboard", self._on_preview_cut_clipboard)
        self.preview_view.connect("populate-popup", self._on_preview_populate_popup)
        if Gdk.Display.get_default() is not None:
            self.preview_buf.remove_selection_clipboard(
                Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY)
            )
        self.copy_status_label = _label("", wrap=True, role="muted")
        _put(preview_inner, _scroll(self.preview_view, min_height=120), self.copy_status_label)
        _put(self.widget, preview_card)

    # ------------------------------------------------------------------
    # GTK3 Signal Handlers (RS-07, RS-08)
    # ------------------------------------------------------------------

    def _on_window_focus_in(self, *_args: Any) -> bool:
        self.controller.handle_window_focus_in()
        return False

    def _on_paste_button_clicked(self, *_args: Any) -> None:
        self.controller.handle_paste_button(async_mode=True)

    def _on_scrub_clicked(self, *_args: Any) -> None:
        self.controller.handle_manual_scrub()

    def _on_drag_in_blocked(self, widget: Any, *_args: Any) -> bool:
        widget.stop_emission_by_name("drag-data-received")
        self.controller.handle_drag_drop_blocked()
        return True

    def _on_drag_out_blocked(self, widget: Any, *_args: Any) -> bool:
        widget.stop_emission_by_name("drag-begin")
        return True

    def _on_paste_clipboard(self, widget: Any, *_args: Any) -> None:
        widget.stop_emission_by_name("paste-clipboard")
        self.controller.handle_paste_shortcut("ctrl_v", async_mode=True)

    def _on_input_button_press(self, _widget: Any, event: Any) -> bool:
        # Middle-click (button 2) PRIMARY paste MUST route through capture_and_scrub!
        if getattr(event, "button", 0) == 2:
            self.controller.handle_middle_click_paste(async_mode=True)
            return True
        return False

    def _on_input_key_press(self, _widget: Any, event: Any) -> bool:
        Gdk = self._Gdk
        Gtk = self._Gtk
        mods = event.state & Gtk.accelerator_get_default_mod_mask()
        keyval = event.keyval
        ctrl_only = mods == Gdk.ModifierType.CONTROL_MASK
        ctrl_shift = mods == (Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK)
        shift_only = mods == Gdk.ModifierType.SHIFT_MASK

        if ctrl_only and keyval in (Gdk.KEY_v, Gdk.KEY_V):
            self.controller.handle_paste_shortcut("ctrl_v", async_mode=True)
            return True
        if ctrl_shift and keyval in (Gdk.KEY_v, Gdk.KEY_V):
            self.controller.handle_paste_shortcut("ctrl_shift_v", async_mode=True)
            return True
        if shift_only and keyval in (Gdk.KEY_Insert, Gdk.KEY_KP_Insert):
            self.controller.handle_paste_shortcut("shift_insert", async_mode=True)
            return True
        # Prevent raw keyboard copy/cut bypasses out of input_view
        if (ctrl_only or ctrl_shift) and keyval in (Gdk.KEY_c, Gdk.KEY_C, Gdk.KEY_x, Gdk.KEY_X):
            return True
        if ctrl_only and keyval in (Gdk.KEY_Insert, Gdk.KEY_KP_Insert):
            return True
        if shift_only and keyval in (Gdk.KEY_Delete, Gdk.KEY_KP_Delete):
            return True
        return False

    def _on_input_insert_text(
        self, text_buffer: Any, location: Any, text: str, length: int
    ) -> None:
        guard_text_buffer_insert(
            text_buffer,
            location,
            text,
            length,
            guard_state=self._input_guard_state,
            on_untrusted_insert=lambda raw: self.controller.handle_text_insert_intercept(
                raw, async_mode=True
            ),
        )

    def _on_preview_copy_clipboard(self, widget: Any, *_args: Any) -> None:
        # Always stop default raw copy; route through authorize_copy_out guard
        widget.stop_emission_by_name("copy-clipboard")
        if self.controller.view_model.safe_preview.copy_out_blocked:
            self.copy_status_label.set_text(
                sanitize_ui_label(
                    "Direct copy blocked on DANGEROUS/CRITICAL command. Use 'Copy Defanged Report' "
                    "or confirm explicit override."
                )
            )
            return
        auth = self.controller.handle_copy_out_request(explicit_override_confirmed=False)
        self.copy_status_label.set_text(sanitize_ui_label(auth.reason))

    def _on_preview_cut_clipboard(self, widget: Any, *_args: Any) -> None:
        widget.stop_emission_by_name("cut-clipboard")

    def _on_preview_populate_popup(self, _widget: Any, menu: Any) -> None:
        """Unconditionally disable raw GTK context-menu Copy/Cut/Paste/Delete/Emoji
        actions on ALL tiers (strip mnemonic '_' so 'Cu_t' / '_Copy' / '_Paste' can
        never bypass authorize_copy_out() or capture_and_scrub()).
        """
        blocked_tokens = ("copy", "cut", "paste", "delete", "insert", "emoji")
        for item in menu.get_children():
            raw_lbl = item.get_label() if hasattr(item, "get_label") else ""
            norm_lbl = str(raw_lbl or "").replace("_", "").strip().lower()
            if norm_lbl and any(tok in norm_lbl for tok in blocked_tokens):
                item.set_sensitive(False)

    def _confirm_dangerous_override(self, tier: str) -> bool:
        Gtk = self._Gtk
        dialog = Gtk.MessageDialog(
            transient_for=self._window,
            modal=True,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=sanitize_ui_label(f"Copy {tier} dangerous command to clipboard?"),
        )
        dialog.format_secondary_text(
            sanitize_ui_label(
                "HearthShell rated this command DANGEROUS/CRITICAL. Copying it re-arms "
                "your clipboard. Control escapes, BiDi tricks, and trailing auto-exec "
                "newlines will still be stripped."
            )
        )
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("I understand — Copy stripped text", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        response = dialog.run()
        dialog.destroy()
        return response == Gtk.ResponseType.OK

    def _on_copy_clean_clicked(self, *_args: Any) -> None:
        vm = self.controller.view_model
        override = False
        if vm.safe_preview.copy_out_blocked:
            override = self._confirm_dangerous_override(vm.verdict_hero.tier)
            if not override:
                self.copy_status_label.set_text(
                    sanitize_ui_label("Copy cancelled — clipboard remains clean.")
                )
                return
        auth = self.controller.handle_copy_out_request(
            explicit_override_confirmed=override
        )
        self.copy_status_label.set_text(sanitize_ui_label(auth.reason))

    def _on_copy_defanged_clicked(self, *_args: Any) -> None:
        ok, _ = self.controller.handle_copy_defanged_report()
        msg = (
            "Defanged report copied to CLIPBOARD (inert comments only)."
            if ok
            else "Could not copy defanged report (window may not be focused)."
        )
        self.copy_status_label.set_text(sanitize_ui_label(msg))

    # ------------------------------------------------------------------
    # Render Pango-Safe ViewModel into GTK3 Widgets (ZERO set_markup!)
    # ------------------------------------------------------------------

    def _render_view_model(self, vm: InspectorViewModel) -> None:
        if vm.scanning:
            self.spinner.start()
        else:
            self.spinner.stop()

        # 1. Clipboard Safety Banner
        b_ctx = self.clip_banner_card.get_style_context()
        for cls in ("clip-safe", "clip-warning", "clip-critical"):
            b_ctx.remove_class(cls)
        sev_cls = {
            hs_clip.BANNER_SAFE: "clip-safe",
            hs_clip.BANNER_WARNING: "clip-warning",
            hs_clip.BANNER_CRITICAL: "clip-critical",
        }.get(vm.clipboard_banner.severity, "clip-warning")
        b_ctx.add_class(sev_cls)
        self.clip_banner_title.set_text(vm.clipboard_banner.headline)
        self.clip_banner_detail.set_text(vm.clipboard_banner.detail)

        # 2. Verdict Hero Card
        h_ctx = self.hero_card.get_style_context()
        for _t, (_lbl, cls) in VERDICT_META.items():
            h_ctx.remove_class(cls)
        h_ctx.add_class(vm.verdict_hero.css_class)
        self.hero_tier_label.set_text(
            sanitize_ui_label(
                f"{vm.verdict_hero.tier} · {vm.verdict_hero.label} "
                f"(Risk {vm.verdict_hero.risk_score:.2f})"
            )
        )
        self.hero_headline.set_text(vm.verdict_hero.headline)
        self.hero_recommendation.set_text(vm.verdict_hero.recommendation)

        # 3. What This Command Does (Plain English)
        steps_text = (
            "\n".join(vm.plain_english.steps)
            if vm.plain_english.steps
            else "No actions extracted yet."
        )
        self.plain_steps_label.set_text(sanitize_ui_label(steps_text, max_bytes=16_384))
        target_parts: list[str] = []
        if vm.plain_english.urls:
            target_parts.append("URLs: " + ", ".join(vm.plain_english.urls))
        if vm.plain_english.domains:
            target_parts.append("Domains: " + ", ".join(vm.plain_english.domains))
        if vm.plain_english.ips:
            target_parts.append("IPs: " + ", ".join(vm.plain_english.ips))
        if vm.plain_english.sensitive_paths:
            target_parts.append("Sensitive paths: " + ", ".join(vm.plain_english.sensitive_paths))
        if vm.plain_english.files_written_or_deleted:
            target_parts.append(
                "Files modified/deleted: " + ", ".join(vm.plain_english.files_written_or_deleted)
            )
        if vm.plain_english.persistence_locations:
            target_parts.append(
                "Persistence targets: " + ", ".join(vm.plain_english.persistence_locations)
            )
        if vm.plain_english.uses_admin_privileges:
            target_parts.append("Requests administrator (sudo/root) privileges.")
        self.plain_targets_label.set_text(
            sanitize_ui_label("\n".join(target_parts) if target_parts else "No external URLs or sensitive paths detected.")
        )

        # 4. Hidden Tricks & Obfuscation Uncovered
        hidden_lines: list[str] = []
        hidden_lines.extend(vm.hidden_tricks.clipboard_mime_warnings)
        hidden_lines.extend(vm.hidden_tricks.visual_spoofing_items)
        hidden_lines.extend(vm.hidden_tricks.obfuscation_layers)
        self.hidden_body_label.set_text(
            sanitize_ui_label(
                "\n".join(hidden_lines)
                if hidden_lines
                else "No visual spoofing or multi-layer obfuscation detected.",
                max_bytes=16_384,
            )
        )
        probe_lines = list(vm.hidden_tricks.hearthprobe_hits)
        if vm.hidden_tricks.mitre_techniques:
            probe_lines.append("MITRE ATT&CK: " + ", ".join(vm.hidden_tricks.mitre_techniques))
        self.hidden_probe_label.set_text(
            sanitize_ui_label(
                "\n".join(probe_lines)
                if probe_lines
                else "HearthProbe deep scan: no threat signatures matched.",
                max_bytes=8_192,
            )
        )

        # 5. Safe Escaped Preview + Input Box sync (never raw untrusted text!)
        self._input_guard_state["internal_write"] = True
        try:
            self.input_buf.set_text(vm.safe_preview.text)
        finally:
            self._input_guard_state["internal_write"] = False

        populate_safe_preview_buffer(
            self.preview_buf,
            vm.safe_preview.text,
            vm.safe_preview.hazard_badges,
        )
        self.copy_clean_btn.set_sensitive(vm.safe_preview.raw_command_present)
        self.copy_defanged_btn.set_sensitive(vm.safe_preview.raw_command_present)
        if vm.safe_preview.copy_out_blocked and vm.safe_preview.raw_command_present:
            self.copy_status_label.set_text(
                sanitize_ui_label(
                    "Copy-out is LOCKED for this DANGEROUS/CRITICAL command (requires two-step confirmation)."
                )
            )
        else:
            self.copy_status_label.set_text("")

    def shutdown(self) -> None:
        self.controller.shutdown()
