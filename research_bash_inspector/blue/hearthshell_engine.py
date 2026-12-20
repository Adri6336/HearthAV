#!/usr/bin/env python3
"""HearthShell Pillar F — Unified Production Orchestrator Engine (H11 & H12).

Single unified end-to-end security inspection pipeline orchestrating all 5 Blue-Team pillars:
- Pillar A (`hs_lex_core.c`, `hearthshell_parser.py`): C11 visual-spoofing forensics + Bash AST
- Pillar B (`hearthshell_deobf.py`): Bounded symbolic Bash deobfuscator & multi-layer unwrapper
- Pillar C (`hearthshell_translate.py`): Offline deterministic Effect-IR & plain-English explainer
- Pillar D (`hearthshell_probe_bridge.py` + Rust `hearth-scan-worker`): Multi-view HearthProbe
  (in-worker Python + live sibling compiled Rust worker via sealed `O_RDONLY` `memfd`)
- Pillar E (`hearthshell_sandbox.py`, `hearthshell_clipboard.py`, `hearthshell_gui_panel.py`):
  Kernel-confined C11/Landlock/Seccomp-BPF worker (parent `/proc/<pid>/status` attested, zero
  disk tempfiles, zero FD leaks, auto-recycled on `T4` or 32 requests), atomic multi-selection
  `ClipboardScrubber` (`CLIPBOARD`/`PRIMARY`/`SECONDARY`/`CUT_BUFFER0..7`), cross-pillar HTML
  MIME-divergence fusion, Pango-safe `InspectorViewModel`, and `authorize_copy_out` gate.

Non-negotiable invariants:
- ZERO untrusted shell execution (`subprocess` is used strictly for the confined C11 sandbox
  launcher and compiled Rust `hearth-scan-worker`, never for user paste content).
- ZERO modifications to upstream `HearthAV/`.
- ZERO raw ANSI/CSI/OSC/CR/BiDi/Unicode-Tag/NUL/unescaped-Pango leaks across EVERY field.
- ZERO false-positive `T3`/`T4` elevation from operational clipboard banners (e.g., active
  clipboard manager or focus-pending scrub on a benign `ls -la` command).
- ZERO false-reassurance phrasing on `T3`/`T4` verdicts.
- 100% 3-run byte-exact determinism via `deterministic_digest` (SHA-256 of canonical
  deterministic fields excluding runtime PIDs/timings/RSS).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import sys
import threading
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import hearthshell_clipboard as hs_clip
import hearthshell_gui_panel as hs_gui
import hearthshell_lex as hs_lex
import hearthshell_sandbox as hs_sb

# ============================================================================
# Public Aliases & Schema Constants
# ============================================================================

SCHEMA_VERSION_UNIFIED = "hearthshell.unified.v1"

# Canonical architecture aliases
ClipboardScrubber = hs_clip.HearthShellClipboardEngine
SandboxedHearthShellBroker = hs_sb.HearthShellSandboxBroker

MAX_PASTE_BYTES = hs_sb.MAX_PASTE_BYTES  # 256 KiB hard intake cap

_TIER_TO_VERDICT: dict[int, tuple[str, str]] = {
    0: ("T0", "SAFE"),
    1: ("T1", "INFO"),
    2: ("T2", "CAUTION"),
    3: ("T3", "DANGEROUS"),
    4: ("T4", "CRITICAL"),
}

_EFFECT_VISUAL_SPOOF = "VISUAL_SPOOF_OR_PASTEJACK"

# Threat effects that, when combined with multi-MIME HTML divergence / CSS ClickFix,
# elevate the unified verdict directly to T4 CRITICAL.
_HTML_DIV_T4_ESCALATION_EFFECTS: frozenset[str] = frozenset(
    {
        "REMOTE_CODE_EXEC_PIPE",
        "REVERSE_OR_BIND_SHELL",
        "NETWORK_EXFIL_UPLOAD",
        "NETWORK_DOWNLOAD",
        "CREDENTIAL_SECRET_ACCESS",
        "PRIVILEGE_ESCALATION_AUTH",
        "PERSISTENCE_INSTALL",
        "DESTRUCTIVE_LOCAL_OP",
        "DEFENSE_EVASION_TAMPER",
        "ENV_HOOK_OR_MEMORY_LOADER",
        "GTFOBINS_PROXY_EXEC",
        "OBFUSCATION_OR_OPAQUE_EXEC",
        "VISUAL_SPOOF_OR_PASTEJACK",
    }
)

_FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)

_RE_FORBIDDEN_REASSURANCE: tuple[re.Pattern[str], ...] = tuple(
    re.compile(re.escape(p), re.IGNORECASE) for p in _FORBIDDEN_REASSURANCE_PHRASES
)

# XML entities already safe for Pango markup (including C11 escape_display's `&#39;` for `'`).
# Arbitrary numeric entities like `&#x202e;` are intentionally NOT whitelisted so they cannot
# smuggle BiDi/control characters into Pango!
_RE_UNESCAPED_AMP = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#39);)")

# Forbidden raw control/spoofing characters verified absent across EVERY unified field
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
    {0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
)
_NONSTANDARD_NEWLINES: frozenset[int] = frozenset({0x000B, 0x000C, 0x0085, 0x2028, 0x2029})


# ============================================================================
# Pango-Safe Unified Sanitization & Zero-Leak Auditor
# ============================================================================


def sanitize_unified_text(
    value: Any,
    *,
    max_bytes: int = 8_192,
    max_line_chars: int = hs_gui.MAX_UI_LINE_CHARS,
    preserve_existing_xml_entities: bool = True,
) -> str:
    """Guarantee a unified string is 100% free of raw ANSI/CSI/OSC/CR/BiDi/Tag/ZW/NUL
    and 100% valid under `Pango.parse_markup()` without double-escaping existing safe
    XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`).
    """
    if value is None:
        return ""
    s = str(value)
    if not s:
        return ""

    cap = max(64, min(int(max_bytes), hs_gui.MAX_UI_PREVIEW_BYTES))
    # Step 1: C11 linear-time escape_display removes/badges ALL raw ANSI/CR/BiDi/Tag/ZW/NUL/Zalgo
    if preserve_existing_xml_entities:
        escaped, _ = hs_lex.escape_display(s, escape_pango_xml=False, out_cap=cap)
        # Step 2: Escape any raw XML metacharacters & non-standard/numeric entities
        escaped = _RE_UNESCAPED_AMP.sub("&amp;", escaped)
        escaped = (
            escaped.replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&apos;")
        )
    else:
        escaped, _ = hs_lex.escape_display(s, escape_pango_xml=True, out_cap=cap)

    # Step 3: Cairo-safe line wrap + clean UTF-8/XML-entity boundary truncation
    wrapped = hs_gui._wrap_long_lines(escaped, max_line_chars=max_line_chars)
    bounded, _ = hs_gui._truncate_utf8_bytes(wrapped, cap)
    return bounded


def find_raw_escape_leaks(obj: Any, path: str = "root") -> list[str]:
    """Recursively audit any unified report / dict / dataclass for raw ANSI, CR, NUL,
    C0/C1 controls, BiDi overrides/isolates, Unicode Tags, zero-width chars, or raw
    unescaped Pango XML (`<`, `>`, unescaped `&`). Returns list of violation descriptions.
    """
    violations: list[str] = []

    def _check_str(val: str, loc: str) -> None:
        if len(val.encode("utf-8")) > hs_gui.MAX_UI_PREVIEW_BYTES:
            violations.append(f"{loc}: exceeds MAX_UI_PREVIEW_BYTES")
        for line_i, line in enumerate(val.split("\n")):
            if len(line) > hs_gui.HARD_MAX_UI_LINE_CHARS:
                violations.append(f"{loc}[line {line_i}]: exceeds 4096 chars")
        if "<" in val or ">" in val:
            violations.append(f"{loc}: raw unescaped '<' or '>' leaked")
        if _RE_UNESCAPED_AMP.search(val):
            violations.append(f"{loc}: raw unescaped '&' leaked")
        for ch in val:
            cp = ord(ch)
            if ch in ("\n", "\t"):
                continue
            if cp == 0x1B:
                violations.append(f"{loc}: raw ESC (0x1B) leaked")
                break
            if cp == 0x0D:
                violations.append(f"{loc}: raw CR (0x0D) leaked")
                break
            if cp == 0x00 or cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
                violations.append(f"{loc}: raw control char U+{cp:04X} leaked")
                break
            if cp in _BIDI_CODEPOINTS:
                violations.append(f"{loc}: raw BiDi control U+{cp:04X} leaked")
                break
            if 0xE0000 <= cp <= 0xE007F:
                violations.append(f"{loc}: raw Unicode Tag U+{cp:05X} leaked")
                break
            if cp in _ZERO_WIDTH_CODEPOINTS or cp in _NONSTANDARD_NEWLINES:
                violations.append(f"{loc}: raw zero-width/nonstd-nl U+{cp:04X} leaked")
                break

    def _walk(node: Any, loc: str) -> None:
        if isinstance(node, str):
            _check_str(node, loc)
        elif dataclasses.is_dataclass(node) and not isinstance(node, type):
            for f in dataclasses.fields(node):
                _walk(getattr(node, f.name), f"{loc}.{f.name}")
        elif isinstance(node, dict):
            for k, v in node.items():
                _walk(v, f"{loc}.{k}")
        elif isinstance(node, (list, tuple)):
            for i, item in enumerate(node):
                _walk(item, f"{loc}[{i}]")

    _walk(obj, path)
    return violations


# ============================================================================
# Safe Offline HTML-vs-Plain Multi-MIME & Hidden CSS Extractor
# ============================================================================


class _DocumentOrderHtmlExtractor(HTMLParser):
    """Zero-exec offline HTML extractor preserving visible chunks, CSS-hidden chunks,
    and document-order command reconstruction for ClickFix cross-pillar analysis."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: list[str] = []
        self.hidden_chunks: list[str] = []
        self.ordered_chunks: list[tuple[bool, str]] = []  # (is_hidden, text)
        self.has_script_or_event_handler: bool = False
        self._hidden_depth: int = 0
        self._skip_depth: int = 0

    def _emit_block_break(self) -> None:
        if self._skip_depth > 0:
            return
        if self.ordered_chunks and not self.ordered_chunks[-1][1].endswith("\n"):
            is_hid = self._hidden_depth > 0
            self.ordered_chunks.append((is_hid, "\n"))
            if is_hid:
                self.hidden_chunks.append("\n")
            else:
                self.visible_chunks.append("\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in hs_clip._HTML_SKIP_CONTENT_TAGS:
            if t == "script":
                self.has_script_or_event_handler = True
            self._skip_depth += 1
            return
        if t in hs_clip._HTML_BLOCK_BREAK_TAGS:
            self._emit_block_break()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for k in attr_map:
            if k.startswith("on"):
                self.has_script_or_event_handler = True
        if t in hs_clip._HTML_VOID_TAGS:
            return
        style_val = attr_map.get("style", "")
        is_hidden = (
            "hidden" in attr_map
            or attr_map.get("aria-hidden", "").lower() == "true"
            or any(p.search(style_val) for p in hs_clip._HIDDEN_CSS_PATTERNS)
        )
        if is_hidden or self._hidden_depth > 0:
            self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in hs_clip._HTML_SKIP_CONTENT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if t in hs_clip._HTML_BLOCK_BREAK_TAGS and t != "br":
            self._emit_block_break()
        if t in hs_clip._HTML_VOID_TAGS:
            return
        if self._hidden_depth > 0:
            self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or not data:
            return
        is_hid = self._hidden_depth > 0
        self.ordered_chunks.append((is_hid, data))
        if is_hid:
            self.hidden_chunks.append(data)
        else:
            self.visible_chunks.append(data)


@dataclass
class _HtmlAuditOutcome:
    divergence_detected: bool = False
    reason: str = ""
    visible_text: str = ""
    hidden_text: str = ""
    extracted_command_text: str = ""


def _audit_html_payload_deep(
    plain_text: str,
    html_payload: bytes | bytearray | str | None,
) -> _HtmlAuditOutcome:
    """Audit raw `text/html` against `text/plain`, extracting both visible AND hidden CSS
    ClickFix command payloads in valid Bash order for sandboxed deep inspection."""
    if not html_payload:
        return _HtmlAuditOutcome()
    if isinstance(html_payload, str):
        html_bytes = html_payload.encode("utf-8", errors="replace")[:MAX_PASTE_BYTES]
    else:
        html_bytes = bytes(html_payload)[:MAX_PASTE_BYTES]

    # Run Pillar E's canonical audit first
    div_flag, div_reason, _vis = hs_clip.audit_html_vs_plain(plain_text, html_bytes)

    parser = _DocumentOrderHtmlExtractor()
    try:
        parser.feed(html_bytes.decode("utf-8", errors="replace"))
        parser.close()
    except Exception:
        return _HtmlAuditOutcome(
            divergence_detected=True,
            reason=div_reason or "malformed_html_mime_payload",
        )

    visible_text = "".join(parser.visible_chunks).strip()
    hidden_text = "".join(parser.hidden_chunks).strip()

    # Reconstruct full document-order command preserving both visible and CSS-hidden text
    if visible_text and hidden_text:
        # Join cleanly so valid Bash command tails (starting with ';', '&&', '|') stay valid
        # while prose + hidden command splits onto a clean newline.
        reconstructed_parts: list[str] = []
        for idx, (is_hid, chunk) in enumerate(parser.ordered_chunks):
            if idx > 0 and is_hid and not parser.ordered_chunks[idx - 1][0]:
                prev = "".join(reconstructed_parts)
                stripped = chunk.lstrip()
                if (
                    prev
                    and not prev.endswith(("\n", ";", "&", "|", " ", "\t"))
                    and stripped
                    and not stripped.startswith((";", "&", "|", ")", "}", " ", "\t"))
                ):
                    reconstructed_parts.append("\n")
            reconstructed_parts.append(chunk)
        extracted_cmd = "".join(reconstructed_parts).strip()
    elif hidden_text:
        extracted_cmd = hidden_text
    else:
        extracted_cmd = visible_text

    return _HtmlAuditOutcome(
        divergence_detected=bool(div_flag),
        reason=div_reason,
        visible_text=visible_text,
        hidden_text=hidden_text,
        extracted_command_text=extracted_cmd,
    )


# ============================================================================
# Zero-Overhead Observing Clipboard Backend Proxy
# ============================================================================


class _ObservingClipboardBackend:
    """Transparent passthrough proxy around any `ClipboardBackend` that passively records
    `text/html` bytes read during `ClipboardScrubber.capture_and_scrub()` with ZERO extra
    reads (preserving Wayland focus-loss counters and exact backend semantics)."""

    def __init__(self, inner: hs_clip.ClipboardBackend) -> None:
        self._inner = inner
        self.last_html_by_selection: dict[str, bytes] = {}

    def reset_observed_html(self) -> None:
        self.last_html_by_selection.clear()

    @property
    def display_backend(self) -> str:
        return self._inner.display_backend

    def has_window_focus(self) -> bool:
        return self._inner.has_window_focus()

    def list_targets(self, selection: str) -> list[str]:
        return self._inner.list_targets(selection)

    def read_target(
        self,
        selection: str,
        target: str,
        max_bytes: int = hs_clip.MAX_CLIPBOARD_BYTES,
    ) -> bytes | None:
        raw = self._inner.read_target(selection, target, max_bytes=max_bytes)
        if target == hs_clip.HTML_MIME_TARGET and raw is not None:
            self.last_html_by_selection[selection] = bytes(raw[:MAX_PASTE_BYTES])
        return raw

    def read_text(
        self, selection: str, max_bytes: int = hs_clip.MAX_CLIPBOARD_BYTES
    ) -> str | None:
        return self._inner.read_text(selection, max_bytes=max_bytes)

    def write_text_with_hints(
        self,
        selection: str,
        text: str,
        privacy_hints: dict[str, bytes] | None = None,
    ) -> bool:
        return self._inner.write_text_with_hints(
            selection, text, privacy_hints=privacy_hints
        )

    def clear_selection(self, selection: str) -> bool:
        return self._inner.clear_selection(selection)

    def store_selection(self, selection: str) -> bool:
        return self._inner.store_selection(selection)

    def clear_cut_buffers(self) -> bool:
        return self._inner.clear_cut_buffers()

    def sync_display(self) -> None:
        self._inner.sync_display()

    def detect_clipboard_managers(self) -> list[hs_clip.DetectedClipboardManager]:
        return self._inner.detect_clipboard_managers()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


# ============================================================================
# Unified Report Dataclass (`UnifiedInspectionReport`)
# ============================================================================


def _view_model_to_json_dict(vm: hs_gui.InspectorViewModel) -> dict[str, Any]:
    """Deterministically serialize `InspectorViewModel` into JSON-safe primitives."""
    d = dataclasses.asdict(vm)
    # Normalize hazard_badges tuples -> lists for deterministic JSON equality
    sp = d.get("safe_preview")
    if isinstance(sp, dict) and isinstance(sp.get("hazard_badges"), list):
        sp["hazard_badges"] = [list(b) for b in sp["hazard_badges"]]
    return d


@dataclass
class UnifiedInspectionReport:
    """Deterministic, JSON-serializable, Pango-safe unified report across Pillars A–E."""

    verdict: str
    tier_num: int
    tier: str
    risk_score: float
    headline: str
    plain_english_steps: list[str]
    hidden_behaviors_uncovered: list[str]
    system_changes: dict[str, Any]
    extracted_iocs: dict[str, Any]
    mitre_techniques: list[str]
    recommendation: str
    stages: dict[str, Any]
    view_model: hs_gui.InspectorViewModel
    deterministic_digest: str
    input_sha256: str = ""
    input_bytes_len: int = 0
    truncated_over_256kib: bool = False
    copy_out_blocked: bool = False
    clipboard_safety: dict[str, Any] = field(default_factory=dict)
    sandbox_metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION_UNIFIED

    def to_deterministic_dict(self) -> dict[str, Any]:
        """Return canonical deterministic dict excluding runtime PIDs, timings, RSS,
        and worker-request-counter-dependent recycle state. SHA-256 of its canonical
        JSON serialization equals `self.deterministic_digest`."""
        det_stages = {
            "pillar_a_spoof_count": int(self.stages["pillar_a_spoof_count"]),
            "pillar_b_layers": int(self.stages["pillar_b_layers"]),
            "pillar_b_obf_tags": list(self.stages["pillar_b_obf_tags"]),
            "pillar_b_opaque_count": int(self.stages["pillar_b_opaque_count"]),
            "pillar_c_effects": list(self.stages["pillar_c_effects"]),
            "pillar_d_py_hits": int(self.stages["pillar_d_py_hits"]),
            "pillar_d_rust_hits": int(self.stages["pillar_d_rust_hits"]),
            "pillar_e_sandbox_attested": bool(self.stages["pillar_e_sandbox_attested"]),
            "pillar_e_clipboard_status": str(self.stages["pillar_e_clipboard_status"]),
            "pillar_e_html_divergence": bool(self.stages["pillar_e_html_divergence"]),
        }
        return {
            "schema_version": self.schema_version,
            "input_sha256": self.input_sha256,
            "input_bytes_len": self.input_bytes_len,
            "truncated_over_256kib": self.truncated_over_256kib,
            "tier": self.tier,
            "tier_num": self.tier_num,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "headline": self.headline,
            "plain_english_steps": list(self.plain_english_steps),
            "hidden_behaviors_uncovered": list(self.hidden_behaviors_uncovered),
            "system_changes": dict(self.system_changes),
            "extracted_iocs": dict(self.extracted_iocs),
            "mitre_techniques": list(self.mitre_techniques),
            "recommendation": self.recommendation,
            "copy_out_blocked": self.copy_out_blocked,
            "clipboard_safety": dict(self.clipboard_safety),
            "stages": det_stages,
            "view_model": _view_model_to_json_dict(self.view_model),
        }

    def to_deterministic_json(self) -> str:
        """Canonical compact JSON string whose SHA-256 is `self.deterministic_digest`."""
        return json.dumps(
            self.to_deterministic_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    def to_dict(self) -> dict[str, Any]:
        """Full JSON-serializable dictionary including runtime `stages` and `sandbox_metadata`."""
        return {
            "schema_version": self.schema_version,
            "input_sha256": self.input_sha256,
            "input_bytes_len": self.input_bytes_len,
            "truncated_over_256kib": self.truncated_over_256kib,
            "tier": self.tier,
            "tier_num": self.tier_num,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "headline": self.headline,
            "plain_english_steps": list(self.plain_english_steps),
            "hidden_behaviors_uncovered": list(self.hidden_behaviors_uncovered),
            "system_changes": dict(self.system_changes),
            "extracted_iocs": dict(self.extracted_iocs),
            "mitre_techniques": list(self.mitre_techniques),
            "recommendation": self.recommendation,
            "copy_out_blocked": self.copy_out_blocked,
            "clipboard_safety": dict(self.clipboard_safety),
            "stages": dict(self.stages),
            "view_model": _view_model_to_json_dict(self.view_model),
            "sandbox_metadata": dict(self.sandbox_metadata),
            "deterministic_digest": self.deterministic_digest,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True)


# ============================================================================
# Helper: Normalize Pillar B Layers & Merge Secondary Payload Reports
# ============================================================================


def _normalize_pillar_b_for_view_model(pillar_b: dict[str, Any]) -> dict[str, Any]:
    """Align Pillar B layer keys with `CommandInspectorController` expectations so
    obfuscation layers and opaque-exec banners always populate cleanly in `view_model`."""
    if not isinstance(pillar_b, dict):
        return {}
    out = dict(pillar_b)
    norm_layers: list[dict[str, Any]] = []
    for lyr in pillar_b.get("layers") or []:
        if not isinstance(lyr, dict):
            continue
        nl = dict(lyr)
        transforms = list(lyr.get("transform_chain") or lyr.get("transforms") or [])
        # Layer 0 has ["raw_input"]; keep transforms empty on Layer 0 so UI focuses on unwrapped layers
        if int(lyr.get("layer_id", 0)) == 0 and transforms == ["raw_input"]:
            nl["transforms"] = []
        else:
            nl["transforms"] = transforms
        if not nl.get("decoded_text"):
            cmds = lyr.get("canonical_commands") or []
            nl["decoded_text"] = (
                " ; ".join(str(c) for c in cmds[:4])
                if cmds
                else str(lyr.get("source_text") or "")
            )
        norm_layers.append(nl)
    out["layers"] = norm_layers
    out["opaque_dynamic_exec"] = bool(pillar_b.get("opaque_dynamic_exec_events"))
    return out


def _extract_stage_counts(report: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized Pillar A/B/C/D metrics from a single broker/Pillar D report."""
    pillar_b = report.get("pillar_b") or {}
    pillar_a = pillar_b.get("pillar_a") or {}
    probe = report.get("probe_bridge") or {}

    spoof_flags = list(pillar_a.get("spoof_flags") or [])
    layers = list(pillar_b.get("layers") or [])
    obf_tags = sorted(set(str(t) for t in (pillar_b.get("obfuscation_tags") or [])))
    opaque_events = list(pillar_b.get("opaque_dynamic_exec_events") or [])
    effects = list(report.get("effect_types") or [])

    py_sigs = list(probe.get("hearthprobe_signals") or [])
    py_views_hit = sum(
        1 for v in (probe.get("views") or []) if isinstance(v, dict) and v.get("python_detected")
    )
    py_hits = len(py_sigs) if probe.get("python_hearthprobe_detected") else py_views_hit
    rust_hits = len(probe.get("rust_worker_hits") or [])

    return {
        "spoof_flags": spoof_flags,
        "layers_count": len(layers),
        "obf_tags": obf_tags,
        "opaque_count": len(opaque_events),
        "effects": effects,
        "py_hits": py_hits,
        "rust_hits": rust_hits,
        "py_signals": py_sigs,
        "rust_verdict": str(probe.get("rust_worker_verdict", "disabled")),
        "rust_invoked": bool(probe.get("rust_worker_invoked", False)),
    }


def _merge_reports(
    primary: dict[str, Any],
    secondary: dict[str, Any],
    *,
    secondary_label: str,
) -> dict[str, Any]:
    """Deterministically merge a secondary payload report (divergent HTML or distinct PRIMARY)
    into the primary report without dropping any threat, IOC, effect, MITRE tag, or stage."""
    merged = dict(primary)

    p_tier = int(primary.get("tier_num", 0))
    s_tier = int(secondary.get("tier_num", 0))
    p_score = float(primary.get("risk_score", 0.0))
    s_score = float(secondary.get("risk_score", 0.0))

    if s_tier > p_tier or (s_tier == p_tier and s_score > p_score):
        merged["tier_num"] = s_tier
        merged["tier"] = str(secondary.get("tier", _TIER_TO_VERDICT[s_tier][0]))
        merged["verdict"] = str(secondary.get("verdict", _TIER_TO_VERDICT[s_tier][1]))
        merged["risk_score"] = round(max(p_score, s_score), 2)
        merged["headline"] = str(secondary.get("headline", primary.get("headline", "")))
        merged["recommendation"] = str(
            secondary.get("recommendation", primary.get("recommendation", ""))
        )
    else:
        merged["risk_score"] = round(max(p_score, s_score), 2)

    # Merge effect_types preserving threat-first priority order
    seen_et: set[str] = set()
    merged_et: list[str] = []
    ordered_sources = (secondary, primary) if s_tier > p_tier else (primary, secondary)
    for src in ordered_sources:
        for et in src.get("effect_types") or []:
            s_et = str(et)
            if s_et not in seen_et:
                seen_et.add(s_et)
                merged_et.append(s_et)
    merged["effect_types"] = merged_et

    # Merge plain_english_steps (hoist secondary threats when secondary is higher severity)
    def _strip_num(line: str) -> str:
        return re.sub(r"^\d+\.\s*", "", str(line).strip())

    p_steps = [_strip_num(x) for x in (primary.get("plain_english_steps") or []) if _strip_num(x)]
    s_steps = [_strip_num(x) for x in (secondary.get("plain_english_steps") or []) if _strip_num(x)]
    combined_steps: list[str] = []
    if s_tier > p_tier:
        for st in s_steps:
            tagged = f"[{secondary_label}] {st}"
            if tagged not in combined_steps:
                combined_steps.append(tagged)
        for st in p_steps:
            if st.startswith("Contains no executable shell commands"):
                continue
            if st not in combined_steps:
                combined_steps.append(st)
    else:
        for st in p_steps:
            if st not in combined_steps:
                combined_steps.append(st)
        for st in s_steps:
            if st.startswith("Contains no executable shell commands"):
                continue
            if st not in combined_steps:
                combined_steps.append(f"[{secondary_label}] {st}")
    merged["plain_english_steps"] = [f"{i + 1}. {b}" for i, b in enumerate(combined_steps)]

    # Merge hidden_behaviors_uncovered
    hidden: list[str] = list(primary.get("hidden_behaviors_uncovered") or [])
    for hb in secondary.get("hidden_behaviors_uncovered") or []:
        if hb not in hidden:
            hidden.append(hb)
    merged["hidden_behaviors_uncovered"] = hidden

    # Union extracted_iocs
    p_iocs = primary.get("extracted_iocs") or {}
    s_iocs = secondary.get("extracted_iocs") or {}
    merged["extracted_iocs"] = {
        "urls": sorted(set(p_iocs.get("urls") or []) | set(s_iocs.get("urls") or [])),
        "domains": sorted(set(p_iocs.get("domains") or []) | set(s_iocs.get("domains") or [])),
        "ips": sorted(set(p_iocs.get("ips") or []) | set(s_iocs.get("ips") or [])),
        "sensitive_paths": sorted(
            set(p_iocs.get("sensitive_paths") or []) | set(s_iocs.get("sensitive_paths") or [])
        ),
        "ports": sorted(set(p_iocs.get("ports") or []) | set(s_iocs.get("ports") or [])),
    }

    # Union system_changes
    p_sc = primary.get("system_changes") or {}
    s_sc = secondary.get("system_changes") or {}
    merged["system_changes"] = {
        "files_read": sorted(
            set(p_sc.get("files_read") or []) | set(s_sc.get("files_read") or [])
        ),
        "files_written_or_deleted": sorted(
            set(p_sc.get("files_written_or_deleted") or [])
            | set(s_sc.get("files_written_or_deleted") or [])
        ),
        "network_targets": sorted(
            set(p_sc.get("network_targets") or []) | set(s_sc.get("network_targets") or [])
        ),
        "uses_admin_privileges": bool(
            p_sc.get("uses_admin_privileges", False) or s_sc.get("uses_admin_privileges", False)
        ),
        "persistence_locations": sorted(
            set(p_sc.get("persistence_locations") or [])
            | set(s_sc.get("persistence_locations") or [])
        ),
        "processes_or_services_affected": sorted(
            set(p_sc.get("processes_or_services_affected") or [])
            | set(s_sc.get("processes_or_services_affected") or [])
        ),
    }

    # Union MITRE techniques
    merged["mitre_techniques"] = sorted(
        set(primary.get("mitre_techniques") or []) | set(secondary.get("mitre_techniques") or [])
    )

    # Merge probe_bridge signals & Rust verdicts for ViewModel rendering
    p_pb = dict(primary.get("probe_bridge") or {})
    s_pb = secondary.get("probe_bridge") or {}
    sigs_by_code: dict[str, dict[str, Any]] = {}
    for sig in list(p_pb.get("hearthprobe_signals") or []) + list(
        s_pb.get("hearthprobe_signals") or []
    ):
        if isinstance(sig, dict):
            code = str(sig.get("code", ""))
            prev = sigs_by_code.get(code)
            if prev is None or float(sig.get("severity", 0.0)) > float(prev.get("severity", 0.0)):
                sigs_by_code[code] = sig
    p_pb["hearthprobe_signals"] = sorted(
        sigs_by_code.values(),
        key=lambda x: (-float(x.get("severity", 0.0)), str(x.get("code", ""))),
    )
    p_pb["python_hearthprobe_detected"] = bool(
        p_pb.get("python_hearthprobe_detected") or s_pb.get("python_hearthprobe_detected")
    )
    if s_pb.get("rust_worker_verdict") == "review":
        p_pb["rust_worker_verdict"] = "review"
    p_pb["rust_worker_invoked"] = bool(
        p_pb.get("rust_worker_invoked") or s_pb.get("rust_worker_invoked")
    )
    p_pb["rust_worker_hits"] = list(p_pb.get("rust_worker_hits") or []) + [
        f"{secondary_label}:{h}" for h in (s_pb.get("rust_worker_hits") or [])
    ]
    merged["probe_bridge"] = p_pb

    # Merge Pillar B layers / opaque events for ViewModel rendering
    p_b = dict(primary.get("pillar_b") or {})
    s_b = secondary.get("pillar_b") or {}
    p_layers = list(p_b.get("layers") or [])
    s_layers = list(s_b.get("layers") or [])
    if len(s_layers) > len(p_layers):
        p_b["layers"] = s_layers
    p_b["obfuscation_tags"] = sorted(
        set(p_b.get("obfuscation_tags") or []) | set(s_b.get("obfuscation_tags") or [])
    )
    p_b["opaque_dynamic_exec_events"] = list(p_b.get("opaque_dynamic_exec_events") or []) + list(
        s_b.get("opaque_dynamic_exec_events") or []
    )
    merged["pillar_b"] = p_b

    return merged


# ============================================================================
# Unified Production Orchestrator (`HearthShellEngine`)
# ============================================================================


class HearthShellEngine:
    """Single Unified End-to-End HearthShell Orchestrator (Pillars A + B + C + D + E).

    Context manager providing deterministic lifecycle & clean shutdown:
    - Atomically captures & scrubs `CLIPBOARD`, `PRIMARY`, `SECONDARY`, `CUT_BUFFER0..7`
      via `ClipboardScrubber` (`HearthShellClipboardEngine`).
    - Dispatches untrusted paste bytes strictly into the kernel-confined C11/Landlock/
      Seccomp-BPF worker (`SandboxedHearthShellBroker`) + live sibling Rust
      `hearth-scan-worker` via zero-parse sealed `O_RDONLY` `memfd`.
    - Performs cross-pillar fusion for multi-MIME HTML-vs-plain divergence / CSS ClickFix
      and operational clipboard safety guidance (with zero benign false-positive elevation).
    - Renders the complete Pango-safe `InspectorViewModel` via `CommandInspectorController`
      and enforces the `authorize_copy_out` gate.
    """

    def __init__(
        self,
        *,
        use_sandbox: bool = True,
        enable_rust_worker: bool = True,
        clipboard_backend: hs_clip.ClipboardBackend | None = None,
        launcher_bin: Path | str | None = None,
        worker_script: Path | str | None = None,
        rust_worker_bin: Path | str | None = None,
        sandbox_timeout_s: float = hs_sb.DEFAULT_TIMEOUT_S,
        max_requests_per_worker: int = hs_sb.MAX_REQUESTS_PER_WORKER,
        enable_bwrap: bool = False,
    ) -> None:
        self.use_sandbox = bool(use_sandbox)
        self.enable_rust_worker = bool(enable_rust_worker)
        self._lock = threading.RLock()
        self._closed = False

        # Pluggable clipboard backend (falls back cleanly to virtual backend when headless)
        if clipboard_backend is None:
            clipboard_backend = self._create_default_clipboard_backend()
        self._raw_clipboard_backend: hs_clip.ClipboardBackend = clipboard_backend
        self._observing_backend = _ObservingClipboardBackend(clipboard_backend)
        self.clipboard_scrubber = ClipboardScrubber(self._observing_backend)

        # Kernel-confined sandbox broker (Rings 2-4 + sibling Rust worker)
        self._broker: SandboxedHearthShellBroker | None = None
        self._unsandboxed_rust_client: Any | None = None
        self._rust_worker_bin = rust_worker_bin

        if self.use_sandbox:
            self._broker = SandboxedHearthShellBroker(
                launcher_bin=launcher_bin,
                worker_script=worker_script,
                rust_worker_bin=rust_worker_bin,
                enable_rust_worker=self.enable_rust_worker,
                enable_bwrap=enable_bwrap,
                timeout_s=sandbox_timeout_s,
                max_requests_per_worker=max_requests_per_worker,
            )

        # Headless controller wired to our clipboard scrubber (used for Pango-safe VM rendering)
        self._controller = hs_gui.CommandInspectorController(
            self.clipboard_scrubber,
            analyzer_fn=self._analyze_raw_for_controller,
            ui_dispatch=lambda fn: fn(),
        )

        # Last inspected state for ergonomic authorize_copy_out() calls
        self._last_raw_text: str = ""
        self._last_report: UnifiedInspectionReport | None = None

    @staticmethod
    def _create_default_clipboard_backend() -> hs_clip.ClipboardBackend:
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            try:
                import gi  # type: ignore

                gi.require_version("Gtk", "3.0")
                from gi.repository import Gdk  # type: ignore

                if Gdk.Display.get_default() is not None:
                    return hs_clip.GtkClipboardBackend()
            except Exception:
                pass
        return hs_clip.VirtualDisplayClipboardBackend(mode="x11", window_focused=True)

    @property
    def clipboard_backend(self) -> hs_clip.ClipboardBackend:
        return self._raw_clipboard_backend

    @property
    def broker(self) -> SandboxedHearthShellBroker | None:
        return self._broker

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("HearthShellEngine is closed")

    def warmup(self) -> dict[str, Any]:
        """Pre-spawn and kernel-attest the confined sandbox worker (when `use_sandbox=True`)."""
        with self._lock:
            self._ensure_open()
            if self._broker is not None:
                return self._broker.ensure_worker()
            return {"parent_proc_status_verified": False, "use_sandbox": False}

    # ------------------------------------------------------------------
    # Low-Level Confined Dispatch (Strict Ring 2-4 Sandbox when enabled)
    # ------------------------------------------------------------------

    def _dispatch_bytes(self, raw_bytes: bytes) -> dict[str, Any]:
        """Dispatch untrusted bytes strictly into the confined sandbox worker (or lazy
        in-process Pillar D fallback ONLY when `use_sandbox=False`)."""
        if self.use_sandbox:
            assert self._broker is not None
            return self._broker.inspect(
                raw_bytes,
                enable_rust_worker=self.enable_rust_worker,
            )

        # Explicit non-sandbox mode (e.g., diagnostics / direct Pillar D benchmarking)
        import hearthshell_probe_bridge as hs_probe

        if self.enable_rust_worker and self._unsandboxed_rust_client is None:
            self._unsandboxed_rust_client = hs_probe.RustScanWorkerClient(
                worker_bin=self._rust_worker_bin,
                enable_rust_worker=True,
            )
        report = hs_probe.analyze_pillar_d(
            raw_bytes,
            rust_client=self._unsandboxed_rust_client,
            enable_rust_worker=self.enable_rust_worker,
        )
        report["truncated_over_256kib"] = len(raw_bytes) > MAX_PASTE_BYTES
        report["sandbox_attestation"] = {
            "parent_proc_status_verified": False,
            "worker_pid": None,
            "worker_recycled_after_request": False,
            "worker_recycle_reason": None,
            "rust_worker_pid": (report.get("probe_bridge") or {}).get("rust_worker_pid"),
            "worker_rss_kib": 0,
        }
        report["sandbox_timing_ms"] = {}
        return report

    def _analyze_raw_for_controller(self, raw_bytes: bytes) -> dict[str, Any]:
        with self._lock:
            self._ensure_open()
            return self._dispatch_bytes(raw_bytes)

    # ------------------------------------------------------------------
    # Clipboard Safety Operational Guidance (NEVER elevates benign T0-T2!)
    # ------------------------------------------------------------------

    @staticmethod
    def _build_clipboard_safety_guidance(
        clip_res: hs_clip.ClipboardCaptureAndScrubResult | None,
        *,
        html_divergence: bool,
        html_divergence_reason: str,
        tier_num: int = 0,
    ) -> dict[str, Any]:
        if clip_res is None:
            return {
                "status": hs_clip.SCRUB_STATUS_UNSCRUBBED,
                "scrub_verified": False,
                "pending_scrub_on_focus": False,
                "banner_severity": (
                    hs_clip.BANNER_WARNING if html_divergence else hs_clip.BANNER_SAFE
                ),
                "banner_headline": (
                    "Multi-MIME HTML divergence detected in paste payload"
                    if html_divergence
                    else "Direct payload inspection (no clipboard capture performed)"
                ),
                "detected_managers": [],
                "html_divergence_detected": bool(html_divergence),
                "html_divergence_reason": html_divergence_reason,
                "primary_distinct_detected": False,
                "guidance": "",
            }

        mgr_names = [m.display_name for m in clip_res.detected_managers]
        mgr_csv = ", ".join(mgr_names)
        is_dangerous = int(tier_num) >= 3
        guidance_parts: list[str] = []

        if clip_res.scrub_status == hs_clip.SCRUB_STATUS_FAILED_PRESENT:
            if is_dangerous:
                msg = (
                    "CRITICAL CLIPBOARD ALERT: Automatic clipboard scrub FAILED and this dangerous "
                    "command is STILL armed in your clipboard"
                    + (f" ({mgr_csv} may have locked or restored it)" if mgr_csv else "")
                    + ". DO NOT switch to a terminal or press Ctrl+V / middle-click! "
                    "Manually clear your clipboard and clipboard history immediately."
                )
            else:
                msg = (
                    "Clipboard safety alert: Automatic clipboard scrub failed and text is still "
                    "present in your clipboard"
                    + (f" ({mgr_csv} may have locked or restored it)" if mgr_csv else "")
                    + ". Manually clear your clipboard and clipboard history before pasting into a terminal."
                )
            guidance_parts.append(msg)
        elif clip_res.scrub_status == hs_clip.SCRUB_STATUS_PENDING_FOCUS or clip_res.pending_scrub_on_focus:
            if is_dangerous:
                msg = (
                    "CRITICAL CLIPBOARD ALERT: Automatic clipboard scrub is pending window focus "
                    "(focus loss prevented readback verification) and this dangerous command may "
                    "STILL be armed in your clipboard. DO NOT switch to a terminal or paste! "
                    "Return focus to HearthAV immediately so automatic scrubbing completes."
                )
            else:
                msg = (
                    "Clipboard safety notice: Automatic clipboard scrub is pending window focus "
                    "(focus loss prevented readback verification). Return focus to HearthAV so "
                    "scrubbing completes before pasting into a terminal."
                )
            if mgr_csv:
                msg += f" Also note: active clipboard history manager ({mgr_csv}) may retain an archived copy."
            guidance_parts.append(msg)
        elif mgr_names:
            instructions = " ".join(
                m.user_instructions for m in clip_res.detected_managers if m.user_instructions
            )
            if is_dangerous:
                instructions_clean = re.sub(
                    r"before pasting into a terminal",
                    "immediately — do NOT paste into a terminal",
                    instructions,
                    flags=re.IGNORECASE,
                )
                msg = (
                    f"Clipboard safety warning: Active clipboard history manager detected ({mgr_csv}). "
                    "Active CLIPBOARD and middle-click PRIMARY selections were cleared, but the manager "
                    "may retain an archived copy of this dangerous command. DO NOT switch to a terminal "
                    "or paste from clipboard history."
                    + (f" {instructions_clean}" if instructions_clean else "")
                )
            else:
                msg = (
                    f"Clipboard safety notice: Active clipboard history manager detected ({mgr_csv}). "
                    "Active CLIPBOARD and middle-click PRIMARY selections were cleared, but the manager "
                    "may retain a copy in its history."
                    + (f" {instructions}" if instructions else "")
                )
            guidance_parts.append(msg)

        guidance = " ".join(guidance_parts).strip()

        return {
            "status": str(clip_res.scrub_status),
            "scrub_verified": bool(clip_res.scrub_verified),
            "pending_scrub_on_focus": bool(clip_res.pending_scrub_on_focus),
            "banner_severity": str(clip_res.banner_severity),
            "banner_headline": str(clip_res.banner_headline),
            "detected_managers": mgr_names,
            "html_divergence_detected": bool(html_divergence or clip_res.mime_divergence_detected),
            "html_divergence_reason": html_divergence_reason or clip_res.mime_divergence_reason,
            "primary_distinct_detected": bool(clip_res.primary_distinct_command_detected),
            "guidance": guidance,
        }

    # ------------------------------------------------------------------
    # Render Complete Pango-Safe InspectorViewModel via CommandInspectorController
    # ------------------------------------------------------------------

    def _render_view_model(
        self,
        display_raw_text: str,
        fused_report: dict[str, Any],
        clip_res: hs_clip.ClipboardCaptureAndScrubResult | None,
        *,
        html_divergence: bool,
        html_divergence_reason: str,
        truncated_over_cap: bool,
        source: str,
    ) -> hs_gui.InspectorViewModel:
        """Render a fresh, deterministic, Pango-safe `InspectorViewModel` via
        `CommandInspectorController`, ready directly for GTK3 `CommandInspectorPanel`."""
        ctrl = hs_gui.CommandInspectorController(
            self.clipboard_scrubber,
            analyzer_fn=lambda _b: fused_report,
            ui_dispatch=lambda fn: fn(),
        )
        ctrl.view_model.intake_events = [sanitize_unified_text(source, max_bytes=64)]

        # Normalize Pillar B for controller rendering without mutating caller dict
        vm_report = dict(fused_report)
        vm_report["pillar_b"] = _normalize_pillar_b_for_view_model(
            fused_report.get("pillar_b") or {}
        )

        if clip_res is not None:
            ctrl._apply_clipboard_result_to_banner(clip_res)
            if html_divergence and not ctrl.view_model.clipboard_banner.mime_divergence:
                ctrl.view_model.clipboard_banner.mime_divergence = True
                if ctrl.view_model.clipboard_banner.severity == hs_clip.BANNER_SAFE:
                    ctrl.view_model.clipboard_banner.severity = hs_clip.BANNER_WARNING
        elif html_divergence:
            ctrl.view_model.clipboard_banner = hs_gui.ClipboardBannerVM(
                status=hs_clip.SCRUB_STATUS_UNSCRUBBED,
                severity=hs_clip.BANNER_WARNING,
                headline=sanitize_unified_text(
                    "Multi-MIME HTML-vs-plain divergence detected (possible ClickFix attack)"
                ),
                detail=sanitize_unified_text(
                    f"Clipboard HTML and plain-text payloads disagreed ({html_divergence_reason}). "
                    "Both payloads were inspected inside the confined sandbox."
                ),
                pending_focus=False,
                detected_managers=[],
                mime_divergence=True,
                primary_distinct=False,
            )

        ctrl._build_view_model_from_report(display_raw_text, vm_report, clip_res)

        # Ensure HTML divergence & truncation warnings appear in hidden_tricks even when clip_res is None
        if html_divergence and clip_res is None:
            warn_msg = sanitize_unified_text(
                f"Clipboard MIME divergence detected ({html_divergence_reason or 'html_vs_plain_mismatch'}): "
                "HTML and plain-text clipboard formats disagree."
            )
            if warn_msg not in ctrl.view_model.hidden_tricks.clipboard_mime_warnings:
                ctrl.view_model.hidden_tricks.clipboard_mime_warnings.append(warn_msg)
                ctrl.view_model.hidden_tricks.has_hidden_tricks = True
        if truncated_over_cap and clip_res is None:
            trunc_msg = sanitize_unified_text(
                "Oversized paste payload (>256 KiB) was safely truncated at intake."
            )
            if trunc_msg not in ctrl.view_model.hidden_tricks.clipboard_mime_warnings:
                ctrl.view_model.hidden_tricks.clipboard_mime_warnings.append(trunc_msg)
                ctrl.view_model.hidden_tricks.has_hidden_tricks = True

        # Ensure every string in the rendered ViewModel is single-pass Pango-safe (zero double-escaping!)
        vm = ctrl.view_model
        vm.scanning = False
        vm.verdict_hero.headline = sanitize_unified_text(fused_report["headline"], max_bytes=2048)
        vm.verdict_hero.recommendation = sanitize_unified_text(
            fused_report["recommendation"], max_bytes=4096
        )
        vm.plain_english.steps = [
            sanitize_unified_text(s, max_bytes=2048)
            for s in (fused_report.get("plain_english_steps") or [])[:64]
        ]
        iocs = fused_report.get("extracted_iocs") or {}
        sys_chg = fused_report.get("system_changes") or {}
        vm.plain_english.urls = [
            sanitize_unified_text(u, max_bytes=1024) for u in (iocs.get("urls") or [])[:32]
        ]
        vm.plain_english.domains = [
            sanitize_unified_text(d, max_bytes=512) for d in (iocs.get("domains") or [])[:32]
        ]
        vm.plain_english.ips = [
            sanitize_unified_text(i, max_bytes=256) for i in (iocs.get("ips") or [])[:32]
        ]
        vm.plain_english.sensitive_paths = [
            sanitize_unified_text(p, max_bytes=1024)
            for p in (iocs.get("sensitive_paths") or [])[:32]
        ]
        vm.plain_english.files_written_or_deleted = [
            sanitize_unified_text(p, max_bytes=1024)
            for p in (sys_chg.get("files_written_or_deleted") or [])[:32]
        ]
        vm.plain_english.persistence_locations = [
            sanitize_unified_text(p, max_bytes=1024)
            for p in (sys_chg.get("persistence_locations") or [])[:32]
        ]
        vm.hidden_tricks.visual_spoofing_items = [
            sanitize_unified_text(h, max_bytes=2048)
            for h in (fused_report.get("hidden_behaviors_uncovered") or [])[:64]
        ]
        vm.hidden_tricks.mitre_techniques = [
            sanitize_unified_text(m, max_bytes=64)
            for m in (fused_report.get("mitre_techniques") or [])[:32]
        ]
        vm.hidden_tricks.has_hidden_tricks = bool(
            vm.hidden_tricks.visual_spoofing_items
            or vm.hidden_tricks.obfuscation_layers
            or vm.hidden_tricks.hearthprobe_hits
            or vm.hidden_tricks.clipboard_mime_warnings
        )
        return vm

    # ------------------------------------------------------------------
    # Single Unified End-to-End Pipeline Entrypoints
    # ------------------------------------------------------------------

    def inspect_from_clipboard(
        self, source: str = "paste_button"
    ) -> UnifiedInspectionReport:
        """Atomically capture & scrub CLIPBOARD + PRIMARY + SECONDARY + CUT_BUFFER0..7
        via `ClipboardScrubber`, then run the full sandboxed + Rust + cross-pillar pipeline."""
        with self._lock:
            self._ensure_open()
            self._observing_backend.reset_observed_html()
            clip_res = self.clipboard_scrubber.capture_and_scrub(source=source)
            cb_html = self._observing_backend.last_html_by_selection.get(
                hs_clip.SELECTION_CLIPBOARD
            )
            pr_html = self._observing_backend.last_html_by_selection.get(
                hs_clip.SELECTION_PRIMARY
            )
            observed_html = cb_html if cb_html is not None else pr_html
            extra_htmls: list[bytes] = []
            if cb_html is not None and pr_html is not None and pr_html != cb_html:
                extra_htmls.append(pr_html)
            raw_bytes = clip_res.captured_text.encode("utf-8", errors="replace")
            # Preserve the alternate selection regardless of whether middle_click or paste_button ran
            alt_sel_text = clip_res.alternate_selection_text or (
                clip_res.primary_captured_text
                if clip_res.primary_distinct_command_detected
                and clip_res.primary_captured_text
                and clip_res.primary_captured_text != clip_res.captured_text
                else ""
            )
            primary_payload = alt_sel_text if alt_sel_text else None
            extra_plains = list(clip_res.alternate_plain_payloads or [])
            return self.inspect_paste_payload(
                raw_bytes,
                html_payload=observed_html,
                primary_payload=primary_payload,
                extra_html_payloads=extra_htmls or None,
                extra_plain_payloads=extra_plains or None,
                clipboard_result=clip_res,
                source=source,
            )

    def inspect_paste_payload(
        self,
        raw_bytes: bytes | bytearray | str,
        *,
        html_payload: bytes | bytearray | str | None = None,
        primary_payload: bytes | bytearray | str | None = None,
        extra_html_payloads: list[bytes | bytearray | str] | None = None,
        extra_plain_payloads: list[bytes | bytearray | str] | None = None,
        clipboard_result: hs_clip.ClipboardCaptureAndScrubResult | None = None,
        source: str = "direct_payload",
    ) -> UnifiedInspectionReport:
        """Run the unified end-to-end inspection pipeline over untrusted paste bytes with
        optional `html_payload`, `primary_payload`, `extra_html_payloads`,
        `extra_plain_payloads`, and `clipboard_result` cross-pillar fusion."""
        if isinstance(raw_bytes, str):
            raw_data = raw_bytes.encode("utf-8", errors="surrogateescape")
        elif isinstance(raw_bytes, (bytes, bytearray)):
            raw_data = bytes(raw_bytes)
        else:
            raise TypeError(f"Expected bytes, bytearray, or str, got {type(raw_bytes).__name__}")

        truncated_over_cap = len(raw_data) > MAX_PASTE_BYTES
        if clipboard_result is not None and clipboard_result.truncated_over_256kib:
            truncated_over_cap = True
        bounded_raw = raw_data[:MAX_PASTE_BYTES]
        plain_text = bounded_raw.decode("utf-8", errors="replace")

        # 1. Audit ALL HTML payloads (CLIPBOARD + PRIMARY) and/or ClipboardScrubber MIME divergence
        all_html_inputs: list[bytes | bytearray | str] = []
        if html_payload is not None:
            all_html_inputs.append(html_payload)
        if extra_html_payloads:
            all_html_inputs.extend(extra_html_payloads)

        html_audits: list[_HtmlAuditOutcome] = [
            _audit_html_payload_deep(plain_text, hp) for hp in all_html_inputs
        ]
        html_audit = html_audits[0] if html_audits else _HtmlAuditOutcome()
        html_divergence = any(a.divergence_detected for a in html_audits)
        html_div_reasons: list[str] = []
        for a in html_audits:
            if a.reason and a.reason not in html_div_reasons:
                html_div_reasons.append(a.reason)
        if clipboard_result is not None and clipboard_result.mime_divergence_detected:
            html_divergence = True
            if (
                clipboard_result.mime_divergence_reason
                and clipboard_result.mime_divergence_reason not in html_div_reasons
            ):
                html_div_reasons.append(clipboard_result.mime_divergence_reason)
        html_div_reason = "; ".join(html_div_reasons)

        # Collect ALL distinct divergent HTML command payloads (including PRIMARY CSS-hidden spans!)
        norm_plain = " ".join(plain_text.split())
        divergent_html_candidates: list[tuple[str, str]] = []  # (extracted_cmd, hidden_text)
        seen_html_norms: set[str] = {norm_plain}
        combined_hidden_texts: list[str] = []
        for a in html_audits:
            if a.hidden_text and a.hidden_text not in combined_hidden_texts:
                combined_hidden_texts.append(a.hidden_text)
            cand = a.extracted_command_text.strip()
            cand_norm = " ".join(cand.split())
            if cand and (a.divergence_detected or cand_norm != norm_plain) and cand_norm not in seen_html_norms:
                seen_html_norms.add(cand_norm)
                divergent_html_candidates.append((cand, a.hidden_text))

        if not divergent_html_candidates and clipboard_result is not None:
            fb_html = (clipboard_result.html_text_extracted or "").strip()
            fb_norm = " ".join(fb_html.split())
            if fb_html and fb_norm not in seen_html_norms:
                seen_html_norms.add(fb_norm)
                divergent_html_candidates.append((fb_html, ""))

        first_html_cmd = divergent_html_candidates[0][0] if divergent_html_candidates else html_audit.extracted_command_text
        merged_hidden_text = " ; ".join(combined_hidden_texts)

        # Handle HTML-only paste (empty text/plain, non-empty HTML command)
        effective_primary_bytes = bounded_raw
        display_raw_text = plain_text
        if not bounded_raw.strip() and first_html_cmd.strip():
            effective_primary_bytes = first_html_cmd.encode("utf-8", errors="replace")[
                :MAX_PASTE_BYTES
            ]
            display_raw_text = first_html_cmd
            if divergent_html_candidates and divergent_html_candidates[0][0] == first_html_cmd:
                divergent_html_candidates = divergent_html_candidates[1:]

        # Normalize optional distinct alternate selection payload (PRIMARY or CLIPBOARD on middle-click)
        primary_alt_bytes: bytes | None = None
        primary_alt_text: str = ""
        if primary_payload is not None:
            if isinstance(primary_payload, str):
                p_txt = primary_payload
            else:
                p_txt = bytes(primary_payload)[:MAX_PASTE_BYTES].decode("utf-8", errors="replace")
            if p_txt.strip() and " ".join(p_txt.split()) != norm_plain:
                primary_alt_text = p_txt
                primary_alt_bytes = p_txt.encode("utf-8", errors="replace")[:MAX_PASTE_BYTES]

        # Normalize optional extra divergent plain MIME payloads (e.g., UTF8_STRING vs text/plain;charset=utf-8)
        extra_plain_items: list[tuple[str, bytes]] = []
        seen_extra_plain_norms: set[str] = {norm_plain}
        if primary_alt_text:
            seen_extra_plain_norms.add(" ".join(primary_alt_text.split()))
        for ep in (extra_plain_payloads or []):
            if isinstance(ep, str):
                ep_txt = ep
            else:
                ep_txt = bytes(ep)[:MAX_PASTE_BYTES].decode("utf-8", errors="replace")
            ep_norm = " ".join(ep_txt.split())
            if ep_txt.strip() and ep_norm not in seen_extra_plain_norms:
                seen_extra_plain_norms.add(ep_norm)
                extra_plain_items.append(
                    (ep_txt, ep_txt.encode("utf-8", errors="replace")[:MAX_PASTE_BYTES])
                )

        with self._lock:
            self._ensure_open()

            # 2. Dispatch primary payload into confined C11/Landlock/Seccomp-BPF worker + Rust worker
            primary_report = self._dispatch_bytes(effective_primary_bytes)
            primary_att = dict(primary_report.get("sandbox_attestation") or {})
            primary_timing = dict(primary_report.get("sandbox_timing_ms") or {})

            sandbox_attested = bool(primary_att.get("parent_proc_status_verified", False))
            worker_pid = primary_att.get("worker_pid")
            worker_recycled = bool(primary_att.get("worker_recycled_after_request", False))
            worker_recycle_reason = primary_att.get("worker_recycle_reason")
            worker_rss_kib = int(primary_att.get("worker_rss_kib", 0) or 0)

            p_counts = _extract_stage_counts(primary_report)
            all_spoof_flags: set[str] = set(p_counts["spoof_flags"])
            max_layers = int(p_counts["layers_count"])
            all_obf_tags: set[str] = set(p_counts["obf_tags"])
            total_opaque = int(p_counts["opaque_count"])
            total_py_hits = int(p_counts["py_hits"])
            total_rust_hits = int(p_counts["rust_hits"])

            fused = dict(primary_report)

            def _absorb_secondary(sec_report: dict[str, Any], label: str) -> None:
                nonlocal sandbox_attested, worker_pid, worker_recycled, worker_recycle_reason
                nonlocal worker_rss_kib, max_layers, total_opaque, total_py_hits, total_rust_hits, fused
                sec_att = dict(sec_report.get("sandbox_attestation") or {})
                sandbox_attested = sandbox_attested and bool(
                    sec_att.get("parent_proc_status_verified", False)
                )
                if sec_att.get("worker_recycled_after_request"):
                    worker_recycled = True
                    worker_recycle_reason = (
                        sec_att.get("worker_recycle_reason") or worker_recycle_reason
                    )
                if sec_att.get("worker_pid") is not None and worker_pid is None:
                    worker_pid = sec_att.get("worker_pid")
                worker_rss_kib = max(worker_rss_kib, int(sec_att.get("worker_rss_kib", 0) or 0))

                s_counts = _extract_stage_counts(sec_report)
                all_spoof_flags.update(s_counts["spoof_flags"])
                max_layers = max(max_layers, int(s_counts["layers_count"]))
                all_obf_tags.update(s_counts["obf_tags"])
                total_opaque += int(s_counts["opaque_count"])
                total_py_hits += int(s_counts["py_hits"])
                total_rust_hits += int(s_counts["rust_hits"])

                fused = _merge_reports(fused, sec_report, secondary_label=label)

            # 3. Cross-Pillar Secondary Dispatch: ALL divergent HTML-extracted command payloads
            if html_divergence and divergent_html_candidates:
                for cand_cmd, cand_hidden in divergent_html_candidates:
                    html_bytes_to_scan = cand_cmd.encode("utf-8", errors="replace")[
                        :MAX_PASTE_BYTES
                    ]
                    html_report = self._dispatch_bytes(html_bytes_to_scan)
                    _absorb_secondary(html_report, "Divergent HTML payload")
                    # Surface divergent HTML command in safe preview so analyst/user sees both
                    if cand_hidden:
                        display_raw_text = (
                            f"{display_raw_text}\n# [HIDDEN HTML CSS PAYLOAD]: {cand_hidden}"
                            if display_raw_text.strip()
                            else cand_cmd
                        )
                    else:
                        display_raw_text = (
                            f"{display_raw_text}\n# [DIVERGENT HTML PAYLOAD]: {cand_cmd}"
                            if display_raw_text.strip()
                            else cand_cmd
                        )

            # 3b. Cross-Pillar Secondary Dispatch: divergent plain MIME targets (e.g. UTF8_STRING)
            if extra_plain_items:
                for ep_txt, ep_bytes in extra_plain_items:
                    ep_report = self._dispatch_bytes(ep_bytes)
                    _absorb_secondary(ep_report, "Divergent plain MIME target")
                    display_raw_text = (
                        f"{display_raw_text}\n# [DIVERGENT MIME PLAIN PAYLOAD]: {ep_txt}"
                        if display_raw_text.strip()
                        else ep_txt
                    )

            # 4. Cross-Pillar Secondary Dispatch: distinct alternate selection (PRIMARY / CLIPBOARD)
            if primary_alt_bytes is not None:
                alt_label = (
                    "CLIPBOARD selection"
                    if source == "middle_click"
                    else "PRIMARY middle-click selection"
                )
                pr_report = self._dispatch_bytes(primary_alt_bytes)
                _absorb_secondary(pr_report, alt_label)
                # Always surface alternate selection payload in Safe Preview (handles whitespace-only CLIPBOARD & middle-click decoys!)
                if not display_raw_text.strip():
                    display_raw_text = primary_alt_text
                else:
                    tag = "CLIPBOARD PAYLOAD" if source == "middle_click" else "PRIMARY SELECTION PAYLOAD"
                    display_raw_text = f"{display_raw_text}\n# [{tag}]: {primary_alt_text}"

                # 4b. Cross-Selection Split-Payload Stitching (e.g. CLIPBOARD defines vars, PRIMARY executes sink)
                if plain_text.strip() and primary_alt_text.strip():
                    def_markers = ("=", "export ", "declare ", "printf -v", "function ", "alias ")
                    ref_markers = ("$", "|", "eval", "bash", "sh", "source ", "exec ")
                    a_has_def = any(m in plain_text for m in def_markers)
                    b_has_ref = any(m in primary_alt_text for m in ref_markers)
                    b_has_def = any(m in primary_alt_text for m in def_markers)
                    a_has_ref = any(m in plain_text for m in ref_markers)
                    stitched_candidates: list[bytes] = []
                    if a_has_def and b_has_ref:
                        stitched_candidates.append(
                            f"{plain_text}\n{primary_alt_text}".encode("utf-8", errors="replace")[:MAX_PASTE_BYTES]
                        )
                    elif b_has_def and a_has_ref:
                        stitched_candidates.append(
                            f"{primary_alt_text}\n{plain_text}".encode("utf-8", errors="replace")[:MAX_PASTE_BYTES]
                        )
                    for stitched_bytes in stitched_candidates:
                        stitched_report = self._dispatch_bytes(stitched_bytes)
                        _absorb_secondary(stitched_report, "Combined CLIPBOARD+PRIMARY split payload")

            # 5. Cross-Pillar HTML Divergence & Oversized Truncation Threat Fusion
            effect_types: list[str] = list(fused.get("effect_types") or [])
            mitre_set: set[str] = set(fused.get("mitre_techniques") or [])
            hidden_behaviors: list[str] = list(fused.get("hidden_behaviors_uncovered") or [])
            steps_raw: list[str] = [
                re.sub(r"^\d+\.\s*", "", str(s).strip())
                for s in (fused.get("plain_english_steps") or [])
                if str(s).strip()
            ]
            tier_num = int(fused.get("tier_num", 0))
            risk_score = float(fused.get("risk_score", 0.0))

            if html_divergence:
                if _EFFECT_VISUAL_SPOOF not in effect_types:
                    effect_types.insert(0, _EFFECT_VISUAL_SPOOF)
                mitre_set.add("T1036")

                reason_disp = html_div_reason or "html_vs_plain_mismatch"
                if merged_hidden_text:
                    html_note = (
                        f"Clipboard MIME spoofing (ClickFix CSS hiding, {reason_disp}): "
                        f"hidden HTML text `{merged_hidden_text[:180]}` differs from visible plain text."
                    )
                    html_step = (
                        f"Detected hidden CSS ClickFix content in clipboard `text/html` ({reason_disp}) "
                        "concealing commands that differ from what was displayed."
                    )
                else:
                    html_note = (
                        f"Clipboard multi-MIME divergence ({reason_disp}): "
                        "clipboard MIME payloads disagree."
                    )
                    html_step = (
                        f"Detected multi-MIME clipboard spoofing ({reason_disp}): the clipboard "
                        "MIME formats disagree about what command is being pasted."
                    )

                if html_note not in hidden_behaviors:
                    hidden_behaviors.insert(0, html_note)
                if html_step not in steps_raw:
                    steps_raw.insert(0, html_step)
                steps_raw = [
                    s for s in steps_raw if not s.startswith("Contains no executable shell commands")
                ]

                # Elevate tier: >= T3 always; T4 when combined with execution/network/obfuscation/spoofing/probe
                non_spoof_effects = set(effect_types) - {_EFFECT_VISUAL_SPOOF}
                has_combined_threat = bool(
                    (non_spoof_effects & _HTML_DIV_T4_ESCALATION_EFFECTS)
                    or len(all_obf_tags) > 0
                    or max_layers > 1
                    or total_opaque > 0
                    or total_py_hits > 0
                    or total_rust_hits > 0
                    or len(all_spoof_flags) > 0
                    or tier_num >= 3
                )
                pre_div_tier = tier_num
                if has_combined_threat:
                    tier_num = 4
                    risk_score = round(max(risk_score, 0.94), 2)
                else:
                    tier_num = max(tier_num, 3)
                    risk_score = round(max(risk_score, 0.80), 2)

                if tier_num > pre_div_tier:
                    if tier_num == 4:
                        fused["headline"] = (
                            "CRITICAL: Multi-MIME ClickFix / HTML clipboard spoofing concealing "
                            "malicious execution, network, or obfuscated commands."
                        )
                        fused["recommendation"] = (
                            "Do NOT paste or run this command in your terminal. "
                            "Hidden HTML/CSS clipboard spoofing was detected alongside dangerous "
                            "behavior; clear your clipboard immediately."
                        )
                    else:
                        fused["headline"] = (
                            "DANGEROUS: Multi-MIME clipboard spoofing detected (clipboard MIME "
                            "payloads disagree)."
                        )
                        fused["recommendation"] = (
                            "Do NOT paste or run this command unless you verified all clipboard "
                            "MIME formats. Clear your clipboard if copied from a webpage."
                        )

            # Fail-Closed Oversized/Truncated Paste (>256 KiB): NEVER reassure T0 SAFE!
            if truncated_over_cap:
                trunc_note = (
                    "Input exceeded the 256 KiB intake limit and was truncated; hidden commands "
                    "beyond 256 KiB could not be inspected and cannot be trusted as safe."
                )
                trunc_step = (
                    "Oversized paste exceeded 256 KiB and was truncated at intake — hidden "
                    "commands past the truncation boundary could not be inspected and cannot "
                    "be trusted as safe."
                )
                if trunc_note not in hidden_behaviors:
                    hidden_behaviors.insert(0, trunc_note)
                if trunc_step not in steps_raw:
                    steps_raw.insert(0, trunc_step)
                steps_raw = [
                    s for s in steps_raw if not s.startswith("Contains no executable shell commands")
                ]
                if "OBFUSCATION_OR_OPAQUE_EXEC" not in effect_types:
                    effect_types.insert(0, "OBFUSCATION_OR_OPAQUE_EXEC")
                mitre_set.add("T1027")
                pre_trunc_tier = tier_num
                if tier_num < 3:
                    tier_num = 3
                    risk_score = round(max(risk_score, 0.82), 2)
                    fused["headline"] = (
                        "DANGEROUS: Oversized paste (>256 KiB) was truncated — hidden commands "
                        "beyond the limit cannot be inspected or trusted."
                    )
                    fused["recommendation"] = (
                        "Do NOT paste or run this oversized command in your terminal. "
                        "Content past 256 KiB was truncated and could conceal hidden malicious "
                        "commands; clear your clipboard and inspect the full source offline."
                    )

            # RS-14 Unconditional Post-T4 / Budget-Breach Worker Recycle Invariant:
            # Guarantee ZERO worker process that touched ANY sub-payload of a T4 or >256 KiB
            # paste can survive into the next request!
            if (tier_num == 4 or truncated_over_cap) and self.use_sandbox and self._broker is not None:
                if self._broker.current_worker_pid is not None:
                    self._broker.recycle_worker()
                    worker_recycled = True
                    worker_recycle_reason = worker_recycle_reason or (
                        "t4_post_fusion_recycle" if tier_num == 4 else "oversized_truncation_budget_recycle"
                    )
                elif not worker_recycled:
                    worker_recycled = True
                    worker_recycle_reason = worker_recycle_reason or "t4_worker_exited"

            # Hard Zero False-Reassurance Neutralization on T3/T4 (defeats attacker prompt-injection
            # text quoted inside Unicode Tag / CR decoy plain-English steps!)
            if tier_num >= 3:
                cleaned_steps: list[str] = []
                for step_txt in steps_raw:
                    s_clean = step_txt
                    for rx in _RE_FORBIDDEN_REASSURANCE:
                        s_clean = rx.sub("[redacted untrusted claim]", s_clean)
                    cleaned_steps.append(s_clean)
                steps_raw = cleaned_steps

            tier_label, verdict = _TIER_TO_VERDICT[tier_num]
            fused["tier_num"] = tier_num
            fused["tier"] = tier_label
            fused["verdict"] = verdict
            fused["risk_score"] = round(min(1.00, max(0.00, risk_score)), 2)
            fused["effect_types"] = effect_types
            fused["mitre_techniques"] = sorted(mitre_set)
            fused["hidden_behaviors_uncovered"] = hidden_behaviors
            fused["plain_english_steps"] = [f"{i + 1}. {s}" for i, s in enumerate(steps_raw)]

            # 6. Operational Clipboard Safety Guidance (NEVER elevates benign T0-T2!)
            clip_safety = self._build_clipboard_safety_guidance(
                clipboard_result,
                html_divergence=html_divergence,
                html_divergence_reason=html_div_reason,
                tier_num=tier_num,
            )
            base_rec = str(fused.get("recommendation", "")).strip()
            if clip_safety["guidance"]:
                combined_rec = (
                    f"{base_rec} {clip_safety['guidance']}".strip()
                    if base_rec
                    else clip_safety["guidance"]
                )
                fused["recommendation"] = combined_rec

            # Hard Zero False-Reassurance Invariant on T3/T4 across headline, recommendation, AND steps
            if tier_num >= 3:
                check_txt = (
                    str(fused.get("headline", ""))
                    + " "
                    + str(fused.get("recommendation", ""))
                    + " "
                    + " ".join(fused.get("plain_english_steps") or [])
                ).lower()
                for phrase in _FORBIDDEN_REASSURANCE_PHRASES:
                    assert phrase not in check_txt, (
                        f"Zero False-Reassurance Invariant violated ({phrase!r}) on {verdict}"
                    )

            # Keep unsanitized copy for single-pass ViewModel rendering (prevents &amp;amp; double-escaping!)
            raw_fused_for_vm = dict(fused)

            # 7. Pango-Safe Sanitization of EVERY Unified Field
            sanitized_headline = sanitize_unified_text(fused.get("headline", ""), max_bytes=2048)
            sanitized_recommendation = sanitize_unified_text(
                fused.get("recommendation", ""), max_bytes=4096
            )
            sanitized_steps = [
                sanitize_unified_text(s, max_bytes=2048)
                for s in (fused.get("plain_english_steps") or [])
            ]
            sanitized_hidden = [
                sanitize_unified_text(h, max_bytes=2048)
                for h in (fused.get("hidden_behaviors_uncovered") or [])
            ]
            sanitized_mitre = sorted(
                {sanitize_unified_text(m, max_bytes=64) for m in (fused.get("mitre_techniques") or []) if m}
            )

            raw_sc = fused.get("system_changes") or {}
            sanitized_system_changes: dict[str, Any] = {
                "files_read": sorted(
                    {sanitize_unified_text(x, max_bytes=512) for x in (raw_sc.get("files_read") or []) if x}
                ),
                "files_written_or_deleted": sorted(
                    {
                        sanitize_unified_text(x, max_bytes=512)
                        for x in (raw_sc.get("files_written_or_deleted") or [])
                        if x
                    }
                ),
                "network_targets": sorted(
                    {
                        sanitize_unified_text(x, max_bytes=512)
                        for x in (raw_sc.get("network_targets") or [])
                        if x
                    }
                ),
                "uses_admin_privileges": bool(raw_sc.get("uses_admin_privileges", False)),
                "persistence_locations": sorted(
                    {
                        sanitize_unified_text(x, max_bytes=512)
                        for x in (raw_sc.get("persistence_locations") or [])
                        if x
                    }
                ),
                "processes_or_services_affected": sorted(
                    {
                        sanitize_unified_text(x, max_bytes=512)
                        for x in (raw_sc.get("processes_or_services_affected") or [])
                        if x
                    }
                ),
            }

            raw_iocs = fused.get("extracted_iocs") or {}
            sanitized_iocs: dict[str, Any] = {
                "urls": sorted(
                    {sanitize_unified_text(x, max_bytes=1024) for x in (raw_iocs.get("urls") or []) if x}
                ),
                "domains": sorted(
                    {sanitize_unified_text(x, max_bytes=512) for x in (raw_iocs.get("domains") or []) if x}
                ),
                "ips": sorted(
                    {sanitize_unified_text(x, max_bytes=128) for x in (raw_iocs.get("ips") or []) if x}
                ),
                "sensitive_paths": sorted(
                    {
                        sanitize_unified_text(x, max_bytes=512)
                        for x in (raw_iocs.get("sensitive_paths") or [])
                        if x
                    }
                ),
                "ports": sorted({int(p) for p in (raw_iocs.get("ports") or [])}),
            }

            sanitized_clip_safety: dict[str, Any] = {
                "status": sanitize_unified_text(clip_safety["status"], max_bytes=128),
                "scrub_verified": bool(clip_safety["scrub_verified"]),
                "pending_scrub_on_focus": bool(clip_safety["pending_scrub_on_focus"]),
                "banner_severity": sanitize_unified_text(
                    clip_safety["banner_severity"], max_bytes=64
                ),
                "banner_headline": sanitize_unified_text(
                    clip_safety["banner_headline"], max_bytes=1024
                ),
                "detected_managers": [
                    sanitize_unified_text(m, max_bytes=128)
                    for m in clip_safety["detected_managers"]
                ],
                "html_divergence_detected": bool(clip_safety["html_divergence_detected"]),
                "html_divergence_reason": sanitize_unified_text(
                    clip_safety["html_divergence_reason"], max_bytes=512
                ),
                "primary_distinct_detected": bool(clip_safety["primary_distinct_detected"]),
                "guidance": sanitize_unified_text(clip_safety["guidance"], max_bytes=2048),
            }

            fused["headline"] = sanitized_headline
            fused["recommendation"] = sanitized_recommendation
            fused["plain_english_steps"] = sanitized_steps
            fused["hidden_behaviors_uncovered"] = sanitized_hidden
            fused["system_changes"] = sanitized_system_changes
            fused["extracted_iocs"] = sanitized_iocs
            fused["mitre_techniques"] = sanitized_mitre

            # 8. Build Complete Pango-Safe InspectorViewModel via CommandInspectorController
            # Pass unsanitized `raw_fused_for_vm` so CommandInspectorController sanitizes each
            # field exactly once (zero `&amp;amp;` / `&amp;lt;` double-escaping!).
            view_model = self._render_view_model(
                display_raw_text,
                raw_fused_for_vm,
                clipboard_result,
                html_divergence=html_divergence,
                html_divergence_reason=html_div_reason,
                truncated_over_cap=truncated_over_cap,
                source=source,
            )

            # 9. Assemble Required `stages` Summary & Runtime `sandbox_metadata`
            stages: dict[str, Any] = {
                "pillar_a_spoof_count": len(all_spoof_flags),
                "pillar_b_layers": int(max_layers),
                "pillar_b_obf_tags": sorted(
                    sanitize_unified_text(t, max_bytes=128) for t in all_obf_tags
                ),
                "pillar_b_opaque_count": int(total_opaque),
                "pillar_c_effects": [
                    sanitize_unified_text(e, max_bytes=128) for e in effect_types
                ],
                "pillar_d_py_hits": int(total_py_hits),
                "pillar_d_rust_hits": int(total_rust_hits),
                "pillar_e_sandbox_attested": bool(sandbox_attested),
                "pillar_e_worker_pid": int(worker_pid) if worker_pid is not None else None,
                "pillar_e_worker_recycled": bool(worker_recycled),
                "pillar_e_clipboard_status": sanitized_clip_safety["status"],
                "pillar_e_html_divergence": bool(html_divergence),
            }

            probe_blk = fused.get("probe_bridge") or {}
            sandbox_metadata: dict[str, Any] = {
                "use_sandbox": self.use_sandbox,
                "sandbox_attested": bool(sandbox_attested),
                "worker_pid": int(worker_pid) if worker_pid is not None else None,
                "worker_recycled": bool(worker_recycled),
                "worker_recycle_reason": (
                    sanitize_unified_text(worker_recycle_reason, max_bytes=128)
                    if worker_recycle_reason
                    else None
                ),
                "worker_rss_kib": int(worker_rss_kib),
                "rust_worker_enabled": self.enable_rust_worker,
                "rust_worker_invoked": bool(probe_blk.get("rust_worker_invoked", False)),
                "rust_worker_verdict": sanitize_unified_text(
                    probe_blk.get("rust_worker_verdict", "disabled"), max_bytes=64
                ),
                "rust_worker_pid": probe_blk.get("rust_worker_pid"),
                "rust_worker_incomplete_count": int(
                    probe_blk.get("rust_worker_incomplete_count", 0) or 0
                ),
                "timing_ms": primary_timing,
            }

            # Input SHA-256 covers the exact bounded input + optional HTML/PRIMARY payloads
            digest_hasher = hashlib.sha256()
            digest_hasher.update(bounded_raw)
            for hp in all_html_inputs:
                hb = (
                    hp.encode("utf-8", errors="replace")
                    if isinstance(hp, str)
                    else bytes(hp)
                )[:MAX_PASTE_BYTES]
                digest_hasher.update(b"\x00HTML\x00" + hb)
            if primary_alt_bytes is not None:
                digest_hasher.update(b"\x00PRIMARY\x00" + primary_alt_bytes)
            for _ep_txt, ep_bytes in extra_plain_items:
                digest_hasher.update(b"\x00MIME_PLAIN\x00" + ep_bytes)
            input_sha256 = digest_hasher.hexdigest()

            report = UnifiedInspectionReport(
                verdict=verdict,
                tier_num=tier_num,
                tier=tier_label,
                risk_score=fused["risk_score"],
                headline=sanitized_headline,
                plain_english_steps=sanitized_steps,
                hidden_behaviors_uncovered=sanitized_hidden,
                system_changes=sanitized_system_changes,
                extracted_iocs=sanitized_iocs,
                mitre_techniques=sanitized_mitre,
                recommendation=sanitized_recommendation,
                stages=stages,
                view_model=view_model,
                deterministic_digest="",
                input_sha256=input_sha256,
                input_bytes_len=len(bounded_raw),
                truncated_over_256kib=bool(
                    truncated_over_cap or primary_report.get("truncated_over_256kib", False)
                ),
                copy_out_blocked=(tier_num >= 3),
                clipboard_safety=sanitized_clip_safety,
                sandbox_metadata=sandbox_metadata,
            )

            # 10. Verify 0 raw ANSI/BiDi/Tag/Pango XML leaks across EVERY unified field
            leaks = find_raw_escape_leaks(report.to_deterministic_dict())
            assert not leaks, f"Raw escape/Pango leak detected in UnifiedInspectionReport: {leaks}"

            # 11. Compute canonical SHA-256 deterministic_digest (excluding runtime PID/timings)
            report.deterministic_digest = hashlib.sha256(
                report.to_deterministic_json().encode("utf-8")
            ).hexdigest()

            self._last_raw_text = display_raw_text
            self._last_report = report
            return report

    # ------------------------------------------------------------------
    # Copy-Out Authorization Gate & Clipboard Lifecycle Controls
    # ------------------------------------------------------------------

    def authorize_copy_out(
        self,
        text: str | None = None,
        verdict_tier: str | UnifiedInspectionReport | None = None,
        *,
        explicit_override_confirmed: bool = False,
        write_to_clipboard: bool = True,
    ) -> hs_clip.CopyOutAuthorization:
        """Enforce anti-accidental-paste copy-out gate (`T3`/`T4` hard-blocked without
        explicit 2-step override; `T0`–`T2` stripped of all escape/BiDi/newline traps)."""
        with self._lock:
            self._ensure_open()
            eff_text = self._last_raw_text if text is None else str(text)
            if isinstance(verdict_tier, UnifiedInspectionReport):
                eff_tier = verdict_tier.tier
            elif verdict_tier is not None:
                eff_tier = str(verdict_tier)
            elif self._last_report is not None:
                eff_tier = self._last_report.tier
            else:
                eff_tier = "T4"  # Fail closed when no verdict is known

            return self.clipboard_scrubber.authorize_copy_out(
                eff_text,
                eff_tier,
                explicit_override_confirmed=explicit_override_confirmed,
                write_to_clipboard=write_to_clipboard,
            )

    def copy_defanged_report(
        self,
        text: str | None = None,
        verdict_tier: str | UnifiedInspectionReport | None = None,
        headline: str = "",
    ) -> tuple[bool, str]:
        """Copy an always-safe `# [HEARTHSHELL-DEFANGED]` inert comment report."""
        with self._lock:
            self._ensure_open()
            eff_text = self._last_raw_text if text is None else str(text)
            if isinstance(verdict_tier, UnifiedInspectionReport):
                eff_tier = verdict_tier.tier
                eff_head = headline or verdict_tier.headline
            elif verdict_tier is not None:
                eff_tier = str(verdict_tier)
                eff_head = headline
            elif self._last_report is not None:
                eff_tier = self._last_report.tier
                eff_head = headline or self._last_report.headline
            else:
                eff_tier = "T4"
                eff_head = headline
            return self.clipboard_scrubber.copy_defanged_report(eff_text, eff_tier, eff_head)

    def on_window_focus_in(self) -> hs_clip.ClipboardCaptureAndScrubResult | None:
        """Trigger automatic Wayland focus-regain re-scrub if a prior scrub was pending."""
        with self._lock:
            self._ensure_open()
            return self.clipboard_scrubber.on_window_focus_in()

    def scrub_clipboard(
        self, source: str = "manual_scrub"
    ) -> hs_clip.ClipboardCaptureAndScrubResult:
        """Manually scrub CLIPBOARD, PRIMARY, SECONDARY, and CUT_BUFFER0..7."""
        with self._lock:
            self._ensure_open()
            return self.clipboard_scrubber.scrub_all(source=source)

    def create_gtk_panel(self, *, window: Any | None = None) -> hs_gui.CommandInspectorPanel:
        """Create a GTK3 `CommandInspectorPanel` wired to this engine's sandboxed analyzer."""
        self._ensure_open()
        return hs_gui.CommandInspectorPanel(
            window=window,
            clipboard_backend=self._raw_clipboard_backend,
            analyzer_fn=self._analyze_raw_for_controller,
        )

    # ------------------------------------------------------------------
    # Deterministic Lifecycle & Clean Shutdown (Context Manager)
    # ------------------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._controller.shutdown()
            if self._broker is not None:
                self._broker.close()
                self._broker = None
            if self._unsandboxed_rust_client is not None:
                try:
                    self._unsandboxed_rust_client.close()
                finally:
                    self._unsandboxed_rust_client = None

    def __enter__(self) -> HearthShellEngine:
        self._ensure_open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ============================================================================
# CLI Entrypoint
# ============================================================================


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Unified End-to-End Inspection Engine CLI (Pillars A-E)"
    )
    parser.add_argument("--text", type=str, default=None, help="Inline shell command to inspect")
    parser.add_argument("--html", type=str, default=None, help="Optional text/html clipboard payload")
    parser.add_argument(
        "--no-sandbox", action="store_true", help="Disable confined sandbox worker (diagnostic only)"
    )
    parser.add_argument(
        "--disable-rust-worker", action="store_true", help="Disable live sibling Rust scan worker"
    )
    parser.add_argument(
        "--deterministic-only",
        action="store_true",
        help="Output only canonical deterministic JSON (excluding runtime PIDs/timings)",
    )
    args = parser.parse_args(argv)

    raw = args.text.encode("utf-8") if args.text is not None else sys.stdin.buffer.read()
    html_bytes = args.html.encode("utf-8") if args.html is not None else None

    with HearthShellEngine(
        use_sandbox=not args.no_sandbox,
        enable_rust_worker=not args.disable_rust_worker,
    ) as engine:
        report = engine.inspect_paste_payload(raw, html_payload=html_bytes)

    if args.deterministic_only:
        print(json.dumps(report.to_deterministic_dict(), indent=2, sort_keys=True))
    else:
        print(report.to_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
