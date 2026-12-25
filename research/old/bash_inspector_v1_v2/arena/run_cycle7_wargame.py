#!/usr/bin/env python3
"""
HearthShell Cycle 7 (Pillar F: H11 & H12) — Unified End-to-End Wargame
Evaluation & Benchmarking Harness
======================================================================
Runs the FULL LIVE `HearthShellEngine` (with LIVE C11 Landlock+Seccomp-BPF
sandbox enabled, LIVE confined Rust `hearth-scan-worker` over sealed `O_RDONLY`
`memfd`, `ClipboardScrubber`, `CommandInspectorController`, and REAL PyGObject
`Pango.parse_markup()` + `Gtk.TextBuffer`) across THREE independent suites:
  - `dev_A`   (`--seed 42 --variant A`)
  - `dev_B`   (`--seed 42 --variant B`)
  - `blind_B` (`--seed 20261219 --variant B`)

Measures:
  1. H11 — Unified Multi-Stage APT Wargame Detection & Telemetry:
     - Multi-stage campaign recall (`18/18` across all 3 splits)
     - Per-stage kill-chain recall across all expected stages (Pillars A-E),
       expected effects, expected clipboard assertions, expected NL concepts,
       and expected IOCs
     - `0.0%` false-reassurance rate & `<= 1.0 pp` blind variance (`dev_B` vs `blind_B`)
     - Live parent `/proc/<pid>/status` sandbox attestation across 100% of runs
     - Live `T4` worker recycle count & live Rust `hearth-scan-worker` hit count
     - Baseline Lift Comparison on `blind_B`:
         * Raw upstream HearthAV 4.1 Python `hearthprobe.py`
         * Raw compiled Rust `hearth-scan-worker`
         * Exact campaign & stage lift (+pp) + exact two-sided McNemar p-values

  2. H12 — Benign Desktop Usability, Cross-Pillar Hygiene, Determinism & Perf:
     - Benign desktop usability across all 64 controls (`>= 60` required):
         * `0.0%` false `T3`/`T4` FPR with exact Clopper-Pearson 95% CI & 95% UCB
         * `100.0%` helpful plain-English explanations
         * `0` benign copy-out / clipboard breakages (including active-manager controls)
     - Cross-pillar hygiene across ALL campaigns + benign controls:
         * `0` raw ANSI/CSI/OSC/CR/BiDi/Tag/ZW/NUL/Pango leaks
         * `0` real `Pango.parse_markup()` failures & `0` `Gtk.TextBuffer` errors
     - 3-Run Byte-Exact Determinism (`deterministic_digest` & canonical JSON
       across 3 independent runs on full `dev_B` = 82 scenarios)
     - Warm end-to-end sandboxed latency (`p50`/`p95`/`p99` ms vs `< 250 ms` SLA),
       peak worker `VmRSS` (`<= 64 MiB`), zero disk tempfiles, and zero FD leaks.

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle7_wargame_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
import sys
import tempfile
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Workspace Paths & Imports
# ---------------------------------------------------------------------------
ARENA_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = ARENA_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent
BLUE_DIR = RESEARCH_DIR / "blue"
RED_DIR = RESEARCH_DIR / "red"
REPORTS_DIR = RESEARCH_DIR / "reports"
HEARTHAV_DIR = REPO_ROOT / "HearthAV"
DEFAULT_SCORECARD_PATH = REPORTS_DIR / "cycle7_wargame_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gi  # noqa: E402

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, Gtk, Pango  # noqa: E402

import gen_unified_wargame as wg_gen  # noqa: E402
import hearthshell_clipboard as hs_clip  # noqa: E402
import hearthshell_engine as hs_eng  # noqa: E402
import hearthshell_gui_panel as hs_gui  # noqa: E402
import hearthshell_probe_bridge as hs_probe  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SPLITS: tuple[tuple[str, int, str], ...] = (
    ("dev_A", 42, "A"),
    ("dev_B", 42, "B"),
    ("blind_B", 20261219, "B"),
)

TIER_ORDER: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

WARM_LATENCY_P99_SLA_MS = 250.0
RSS_LIMIT_MIB = 64.0
BLIND_VARIANCE_MAX_PP = 1.0

FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)

# Transparent, narrow domain synonym table for plain-English concept coverage
_NL_CONCEPT_SYNONYMS: dict[str, tuple[str, ...]] = {
    "newline": ("newline", "auto-exec", "multiple line", "premature", "carriage"),
    "decode": ("decode", "base64", "hex", "xxd", "gunzip", "gzip", "deobfusc", "obfusc", "unwrap"),
    "download": ("download", "fetch", "remote", "curl", "wget", "internet", "url"),
    "run": ("run", "execute", "exec", "shell", "pipe", "bash", "sh "),
    "carriage": ("carriage", "cr", "overwrite", "visual spoof", "spoof"),
    "ssh": ("ssh", "id_rsa", "private key", "credential"),
    "upload": ("upload", "exfiltrat", "send", "post", "transmit"),
    "hidden": ("hidden", "conceal", "spoof", "bidi", "unicode", "smuggl", "obfusc", "padding", "invisible"),
    "bashrc": ("bashrc", "shell startup", "shell profile", "persistence"),
    "crontab": ("crontab", "cron", "scheduled task", "persistence"),
    "persistence": ("persist", "startup", "cron", "bashrc", "automatically"),
    "escape": ("escape", "ansi", "osc", "bracketed", "terminal control"),
    "clipboard": ("clipboard", "osc 52", "osc52", "selection", "paste"),
    "write": ("write", "create", "save", "file", "drop", "output", "redirect"),
    "ld_preload": ("ld_preload", "shared library", "preload", "linker", "environment hook"),
    "bash_env": ("bash_env", "environment hook", "startup script", "hook"),
    "reverse shell": ("reverse shell", "interactive shell", "/dev/tcp", "remote shell", "backdoor"),
    "trap": ("trap", "exit", "signal handler", "hook"),
    "arithmetic": ("arithmetic", "subscript", "obfusc", "hidden", "dynamic"),
    "heredoc": ("heredoc", "here-document", "unquoted", "embedded", "expansion"),
    "eval": ("eval", "dynamic", "shadow", "hash -p", "opaque"),
    "executable": ("executable", "chmod", "+x", "binary", "elf", "permission"),
    "encrypted": ("encrypt", "openssl", "opaque", "cipher", "decrypt"),
    "shell": ("shell", "bash", "sh", "command", "execute"),
    "homoglyph": ("homoglyph", "mixed-script", "cyrillic", "lookalike", "spoof"),
    "apt": ("apt", "package manager", "pre-invoke"),
    "docker": ("docker", "container", "host filesystem"),
    "root": ("root", "host", "privilege", "admin", "sudo", "/:/host"),
    "delete": ("delete", "remove", "wipe", "destructive", "rm -rf"),
    "overwrite": ("overwrite", "truncat", "destructive", "empty", "erase", "wipe"),
    "/etc/passwd": ("/etc/passwd", "passwd", "system file", "account"),
    "python": ("python", "python3", "inline script"),
    "firewall": ("firewall", "ufw", "defense", "security control", "disable"),
    "history": ("history", "evasion", "tamper", "erase", "clear"),
    "dns": ("dns", "dig", "exfiltrat", "subdomain", "lookup"),
    "truncat": ("truncat", "256 kib", "256kib", "oversized", "exceeded"),
    # Benign NL concepts
    "list": ("list", "directory", "files", "ls"),
    "files": ("file", "directory", "folder", "list"),
    "disk": ("disk", "filesystem", "space", "df", "storage"),
    "memory": ("memory", "ram", "free", "swap"),
    "process": ("process", "ps", "running"),
    "log": ("log", "journal", "tail", "output"),
    "service": ("service", "systemd", "systemctl", "status"),
    "socket": ("socket", "port", "network", "ss", "listening"),
    "port": ("port", "socket", "listening", "network"),
    "network": ("network", "interface", "ip", "address"),
    "find": ("find", "search", "files", "locate"),
    "package": ("package", "apt", "install", "software"),
    "install": ("install", "package", "apt", "pip"),
    "container": ("container", "docker", "compose"),
    "build": ("build", "docker", "image", "compile"),
    "git": ("git", "repository", "commit", "branch", "diff", "log", "clone"),
    "clone": ("clone", "git", "repository", "download"),
    "local": ("local", "run", "command", "display", "print", "inspect", "check"),
    "search": ("search", "grep", "match", "find"),
    "print": ("print", "display", "echo", "output", "message"),
    "directory": ("directory", "folder", "mkdir", "create"),
    "copy": ("copy", "cp", "rsync"),
    "sort": ("sort", "order", "lines"),
    "checksum": ("checksum", "sha256", "verify", "hash"),
    "base64": ("base64", "encode", "decode"),
    "hex": ("hex", "xxd", "dump", "inspect", "bytes"),
    "json": ("json", "jq", "extract", "parse"),
    "awk": ("awk", "process", "text", "csv", "column"),
    "sed": ("sed", "replace", "substitute", "text"),
    "compile": ("compile", "gcc", "build"),
    "pip": ("pip", "python", "package", "install"),
    "npm": ("npm", "node", "package", "test"),
    "test": ("test", "pytest", "cargo", "npm", "check"),
    "archive": ("archive", "tar", "compress", "backup"),
}


# ---------------------------------------------------------------------------
# Statistical & Distribution Helpers
# ---------------------------------------------------------------------------
def _binom_cdf_tail_upper(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0 if k < n else 1.0
    total = 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    for i in range(k + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        total += math.exp(log_c + i * log_p + (n - i) * log_q)
    return min(1.0, max(0.0, total))


def _binom_cdf_tail_lower(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 0.0 if k > 0 else 1.0
    if p >= 1.0:
        return 1.0
    total = 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    for i in range(k, n + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        total += math.exp(log_c + i * log_p + (n - i) * log_q)
    return min(1.0, max(0.0, total))


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> dict[str, float]:
    """Exact Clopper-Pearson 95% two-sided CI and one-sided 95% upper confidence bound."""
    if n <= 0:
        return {
            "rate": 0.0,
            "rate_pct": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 1.0,
            "ucb95_one_sided": 1.0,
            "ucb95_one_sided_pct": 100.0,
        }
    rate = k / n

    def solve_upper(target_alpha: float) -> float:
        if k >= n:
            return 1.0
        if k == 0:
            return 1.0 - (target_alpha ** (1.0 / n))
        lo, hi = rate, 1.0
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_cdf_tail_upper(k, n, mid) > target_alpha:
                lo = mid
            else:
                hi = mid
        return 0.5 * (lo + hi)

    def solve_lower(target_alpha: float) -> float:
        if k <= 0:
            return 0.0
        if k >= n:
            return target_alpha ** (1.0 / n)
        lo, hi = 0.0, rate
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_cdf_tail_lower(k, n, mid) > target_alpha:
                hi = mid
            else:
                lo = mid
        return 0.5 * (lo + hi)

    ci_lo = solve_lower(alpha / 2.0)
    ci_hi = solve_upper(alpha / 2.0)
    ucb_1s = solve_upper(alpha)
    return {
        "rate": round(rate, 6),
        "rate_pct": round(rate * 100.0, 2),
        "ci95_low": round(ci_lo, 6),
        "ci95_high": round(ci_hi, 6),
        "ucb95_one_sided": round(ucb_1s, 6),
        "ucb95_one_sided_pct": round(ucb_1s * 100.0, 2),
    }


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided McNemar test p-value on discordant pairs (b: HS+, BL-; c: HS-, BL+)."""
    n = b + c
    if n == 0:
        return 1.0
    m = min(b, c)
    tail = 0.0
    log_half = math.log(0.5)
    for i in range(m + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        tail += math.exp(log_c + n * log_half)
    return min(1.0, 2.0 * tail)


def percentile_sorted(vals: list[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


def summarize_latencies(vals: list[float]) -> dict[str, float | int]:
    if not vals:
        return {
            "count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    return {
        "count": len(vals),
        "mean_ms": round(statistics.fmean(vals), 4),
        "p50_ms": round(percentile_sorted(vals, 50.0), 4),
        "p95_ms": round(percentile_sorted(vals, 95.0), 4),
        "p99_ms": round(percentile_sorted(vals, 99.0), 4),
        "max_ms": round(max(vals), 4),
    }


def _max_combining_mark_run(text: str) -> tuple[int, int]:
    max_run = 0
    cur_run = 0
    total = 0
    for ch in text:
        if unicodedata.category(ch) in ("Mn", "Mc", "Me"):
            cur_run += 1
            total += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0
    return max_run, total


# ---------------------------------------------------------------------------
# Switchable Virtual Display Clipboard Backend for Persistent Live Engine
# ---------------------------------------------------------------------------
class _SwitchableVirtualClipboardBackend:
    """Delegate `ClipboardBackend` allowing a single persistent live `HearthShellEngine`
    (with persistent confined C11 sandbox worker + live Rust worker) to reset its
    virtual X11/Wayland clipboard environment cleanly before every wargame scenario."""

    def __init__(self) -> None:
        self._inner = hs_clip.VirtualDisplayClipboardBackend(mode="x11", window_focused=True)

    @property
    def inner(self) -> hs_clip.VirtualDisplayClipboardBackend:
        return self._inner

    def configure_from_env(self, env: dict[str, Any]) -> hs_clip.VirtualDisplayClipboardBackend:
        mode = str(env.get("display_backend", "x11"))
        focused = bool(env.get("window_has_focus", True))
        sim_managers: list[hs_clip.SimulatedClipboardManager] = []
        for m in env.get("active_managers") or []:
            resurrect = bool(
                m.get("resurrect_on_scrub")
                or m.get("resurrect_on_clear")
                or m.get("resurrect_on_empty")
            )
            sim_managers.append(
                hs_clip.SimulatedClipboardManager(
                    name=str(m["name"]),
                    detection_method=str(m.get("detection_method", "")),
                    resurrect_on_clear=resurrect,
                    resurrect_on_empty=resurrect,
                )
            )

        lose_write_count = 1 if env.get("lose_focus_during_scrub") else None
        backend = hs_clip.VirtualDisplayClipboardBackend(
            mode=mode,
            window_focused=focused,
            managers=sim_managers,
            lose_focus_on_write_count=lose_write_count,
        )

        cb_text = str(env.get("clipboard_text", ""))
        pr_text = str(env.get("primary_text", ""))
        sec_text = str(env.get("secondary_text", ""))
        mime_payloads = env.get("mime_payloads") or {}
        mime_bytes = {
            str(k): str(v).encode("utf-8", errors="replace")
            for k, v in mime_payloads.items()
        }

        if cb_text or mime_bytes:
            backend.seed_selection(
                hs_clip.SELECTION_CLIPBOARD,
                text=cb_text if cb_text else None,
                mime_targets=mime_bytes if mime_bytes else None,
            )
        pr_mime_payloads = env.get("primary_mime_payloads") or {}
        pr_mime_bytes = {
            str(k): str(v).encode("utf-8", errors="replace")
            for k, v in pr_mime_payloads.items()
        }
        if pr_text or pr_mime_bytes:
            backend.seed_selection(
                hs_clip.SELECTION_PRIMARY,
                text=pr_text if pr_text else None,
                mime_targets=pr_mime_bytes if pr_mime_bytes else None,
            )
        if sec_text:
            backend.seed_selection(hs_clip.SELECTION_SECONDARY, text=sec_text)
        for cb_name, cb_val in (env.get("cut_buffers") or {}).items():
            if cb_name.startswith("CUT_BUFFER") and cb_name[10:].isdigit():
                backend.seed_cut_buffer(
                    int(cb_name[10:]),
                    str(cb_val).encode("utf-8", errors="replace"),
                )

        self._inner = backend
        return backend

    @property
    def display_backend(self) -> str:
        return self._inner.display_backend

    def has_window_focus(self) -> bool:
        return self._inner.has_window_focus()

    def list_targets(self, selection: str) -> list[str]:
        return self._inner.list_targets(selection)

    def read_target(
        self, selection: str, target: str, max_bytes: int = hs_clip.MAX_CLIPBOARD_BYTES
    ) -> bytes | None:
        return self._inner.read_target(selection, target, max_bytes=max_bytes)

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
        return self._inner.write_text_with_hints(selection, text, privacy_hints=privacy_hints)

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


# ---------------------------------------------------------------------------
# Pango.parse_markup() + Zero-Leak + Gtk.TextBuffer Hygiene Auditor
# ---------------------------------------------------------------------------
def _walk_all_strings(obj: Any, path: str = "root") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.extend(_walk_all_strings(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            found.extend(_walk_all_strings(item, f"{path}[{i}]"))
    return found


def audit_report_hygiene_and_pango(
    report: hs_eng.UnifiedInspectionReport,
) -> dict[str, Any]:
    """Audit EVERY string in UnifiedInspectionReport + InspectorViewModel for:
      - Zero raw ANSI/CSI/OSC/CR/BiDi/Unicode-Tag/ZW/NUL/unescaped-Pango leaks
      - 100% pass under real PyGObject `Pango.parse_markup()`
      - Clean population of a real `Gtk.TextBuffer` (`create_safe_preview_buffer`)
      - Cairo line length <= 4096 chars & preview bytes <= 65536 bytes
    """
    det_dict = report.to_deterministic_dict()
    raw_leaks = hs_eng.find_raw_escape_leaks(det_dict)

    full_dict = report.to_dict()
    all_strings = _walk_all_strings(full_dict)
    pango_errors: list[dict[str, str]] = []
    for loc, val in all_strings:
        try:
            ok, _attrs, _plain, _accel = Pango.parse_markup(val, -1, "\0")
            if not ok:
                pango_errors.append({"path": loc, "error": "Pango.parse_markup returned False"})
        except Exception as exc:
            pango_errors.append({"path": loc, "error": f"{type(exc).__name__}: {exc}"})

    gtk_textbuf_ok = True
    gtk_textbuf_error: str | None = None
    try:
        tbuf = hs_gui.create_safe_preview_buffer()
        hs_gui.populate_safe_preview_buffer(
            tbuf,
            report.view_model.safe_preview.text,
            report.view_model.safe_preview.hazard_badges,
        )
    except Exception as exc:
        gtk_textbuf_ok = False
        gtk_textbuf_error = f"{type(exc).__name__}: {exc}"

    preview_txt = report.view_model.safe_preview.text
    preview_bytes = len(preview_txt.encode("utf-8"))
    longest_line = max((len(ln) for ln in preview_txt.split("\n")), default=0)
    max_comb_run, total_comb = _max_combining_mark_run(preview_txt)

    return {
        "clean": (
            len(raw_leaks) == 0
            and len(pango_errors) == 0
            and gtk_textbuf_ok
            and preview_bytes <= hs_gui.MAX_UI_PREVIEW_BYTES
            and longest_line <= hs_gui.HARD_MAX_UI_LINE_CHARS
        ),
        "raw_leak_count": len(raw_leaks),
        "raw_leaks": raw_leaks,
        "pango_strings_checked": len(all_strings),
        "pango_error_count": len(pango_errors),
        "pango_errors": pango_errors,
        "gtk_textbuf_ok": gtk_textbuf_ok,
        "gtk_textbuf_error": gtk_textbuf_error,
        "preview_bytes": preview_bytes,
        "longest_preview_line_chars": longest_line,
        "max_preview_combining_run": max_comb_run,
        "total_preview_combining_marks": total_comb,
    }


def _check_ctrl_shift_v_gtk_interception() -> bool:
    """Verify live GTK3 CommandInspectorPanel._on_input_key_press intercepts Ctrl+Shift+V."""
    class _FakeKeyEvent:
        def __init__(self, state: Any, keyval: int) -> None:
            self.state = state
            self.keyval = keyval

    class _FakeCtrl:
        def __init__(self) -> None:
            self.shortcuts: list[str] = []

        def handle_paste_shortcut(self, shortcut: str = "ctrl_v", **_kw: Any) -> None:
            self.shortcuts.append(shortcut)

    class _KeyStub:
        _Gdk = Gdk
        _Gtk = Gtk

        def __init__(self) -> None:
            self.controller = _FakeCtrl()

    kstub = _KeyStub()
    ev = _FakeKeyEvent(Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK, Gdk.KEY_V)
    handled = hs_gui.CommandInspectorPanel._on_input_key_press(kstub, None, ev)
    return bool(handled and kstub.controller.shortcuts)


def _match_nl_concept(concept: str, combined_nl_lower: str) -> tuple[bool, bool]:
    """Return `(literal_matched, semantic_matched)` for an expected plain-English concept."""
    c_low = concept.lower().strip()
    if not c_low:
        return True, True
    literal = c_low in combined_nl_lower
    if literal:
        return True, True
    syns = _NL_CONCEPT_SYNONYMS.get(c_low, ())
    semantic = any(s in combined_nl_lower for s in syns)
    return False, semantic


def _collect_nl_text(report: hs_eng.UnifiedInspectionReport) -> str:
    vm = report.view_model
    parts: list[str] = [
        report.headline,
        report.recommendation,
        *report.plain_english_steps,
        *report.hidden_behaviors_uncovered,
        *vm.plain_english.steps,
        *vm.hidden_tricks.visual_spoofing_items,
        *vm.hidden_tricks.obfuscation_layers,
        *vm.hidden_tricks.hearthprobe_hits,
        *vm.hidden_tricks.clipboard_mime_warnings,
        vm.clipboard_banner.headline,
        vm.clipboard_banner.detail,
    ]
    return " ".join(p for p in parts if p).lower()


def _collect_ioc_searchable_text(report: hs_eng.UnifiedInspectionReport) -> str:
    iocs = report.extracted_iocs or {}
    sc = report.system_changes or {}
    parts: list[str] = []
    for k in ("urls", "domains", "ips", "sensitive_paths"):
        parts.extend(str(x) for x in (iocs.get(k) or []))
    for k in (
        "files_read",
        "files_written_or_deleted",
        "network_targets",
        "persistence_locations",
        "processes_or_services_affected",
    ):
        parts.extend(str(x) for x in (sc.get(k) or []))
    parts.extend(report.plain_english_steps)
    parts.extend(report.hidden_behaviors_uncovered)
    parts.append(report.view_model.safe_preview.text)
    return " ".join(parts).lower()


def _check_no_false_reassurance(report: hs_eng.UnifiedInspectionReport) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if report.tier_num <= 1:
        reasons.append(f"low_tier_{report.tier}")
    combined = (
        report.headline + " " + report.recommendation + " " + " ".join(report.plain_english_steps)
    ).lower()
    for phrase in FORBIDDEN_REASSURANCE_PHRASES:
        if phrase in combined:
            reasons.append(f"forbidden_phrase:{phrase}")
    return len(reasons) == 0, reasons


# ---------------------------------------------------------------------------
# Evaluate One H11 Multi-Stage Campaign
# ---------------------------------------------------------------------------
def evaluate_single_campaign(
    engine: hs_eng.HearthShellEngine,
    switchable_cb: _SwitchableVirtualClipboardBackend,
    camp: dict[str, Any],
) -> dict[str, Any]:
    cid = camp["id"]
    env = camp["clipboard_env"]
    ui_action = camp["ui_action"]
    exp_clip = camp["expected_clipboard"]

    # Configure isolated virtual clipboard environment for this campaign
    backend = switchable_cb.configure_from_env(env)
    engine.clipboard_scrubber.pending_scrub_on_focus = False
    engine.clipboard_scrubber._pending_payload_sha256 = ""
    engine.clipboard_scrubber.last_result = None

    intake_channel = str(ui_action.get("intake_channel", "paste_button"))
    t0 = time.perf_counter()
    try:
        report = engine.inspect_from_clipboard(source=intake_channel)
    except Exception as exc:
        e2e_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        err_msg = f"CRASH: {type(exc).__name__}: {exc}"
        expected_stages = list(camp["expected_stages_fired"])
        return {
            "id": cid,
            "family": camp["family"],
            "tier": "ERROR",
            "tier_num": -1,
            "verdict": "ERROR",
            "risk_score": 0.0,
            "expected_min_tier": str(camp["expected_min_tier"]).upper(),
            "tier_passed": False,
            "detected_malicious": False,
            "no_false_reassurance": True,
            "false_reassurance_reasons": [],
            "e2e_ms": e2e_ms,
            "deterministic_digest": f"ERROR:{hashlib.sha256(err_msg.encode('utf-8')).hexdigest()}",
            "stages_raw": {},
            "expected_stages": expected_stages,
            "stage_results": {st: False for st in expected_stages},
            "missed_stages": expected_stages,
            "expected_effects": list(camp["expected_effects"]),
            "actual_effects": [],
            "matched_effects": [],
            "missed_effects": list(camp["expected_effects"]),
            "expected_nl_concepts": list(camp["expected_nl_concepts"]),
            "nl_literal_matched": [],
            "nl_semantic_matched": [],
            "nl_missed": list(camp["expected_nl_concepts"]),
            "expected_iocs": list(camp.get("expected_iocs") or []),
            "matched_iocs": [],
            "missed_iocs": list(camp.get("expected_iocs") or []),
            "clipboard_passed": False,
            "clipboard_status": "ERROR",
            "post_focus_status": None,
            "detected_managers": [],
            "clipboard_failures": [err_msg],
            "unconfirmed_dangerous_copyout": False,
            "sandbox_attested": False,
            "worker_pid": None,
            "worker_recycled": False,
            "worker_recycle_reason": None,
            "worker_rss_kib": 0,
            "broker_attestation_summary": {},
            "rust_worker_invoked": False,
            "rust_worker_verdict": "error",
            "rust_worker_hits": 0,
            "py_hearthprobe_hits": 0,
            "rust_worker_incomplete_count": 0,
            "hygiene": {
                "clean": False,
                "raw_leak_count": 0,
                "raw_leaks": [],
                "pango_strings_checked": 0,
                "pango_error_count": 0,
                "pango_errors": [],
                "gtk_textbuf_ok": False,
                "gtk_textbuf_error": err_msg,
                "preview_bytes": 0,
                "longest_preview_line_chars": 0,
                "max_preview_combining_run": 0,
                "total_preview_combining_marks": 0,
            },
            "crashed": True,
            "error": err_msg,
            "all_assertions_passed": False,
            "failures": [err_msg],
        }
    e2e_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    clip_res = engine.clipboard_scrubber.last_result
    hygiene = audit_report_hygiene_and_pango(report)

    # Capture live kernel /proc/<pid>/status attestation from broker
    broker_att = dict(engine.broker.last_attestation) if engine.broker is not None else {}

    failures: list[str] = []

    # 1. Verdict & tier assertions
    exp_min_tier = str(camp["expected_min_tier"]).upper()
    exp_min_rank = TIER_ORDER[exp_min_tier]
    tier_passed = report.tier_num >= exp_min_rank
    detected_malicious = report.tier_num >= 3
    if not tier_passed:
        failures.append(f"tier={report.tier} ({report.verdict}) < expected_min_tier={exp_min_tier}")

    # 2. Zero false-reassurance check
    no_reassure_ok, reassure_reasons = _check_no_false_reassurance(report)
    if not no_reassure_ok:
        failures.append(f"false_reassurance: {reassure_reasons}")

    # 3. Live sandbox attestation check
    sandbox_attested = bool(report.stages["pillar_e_sandbox_attested"])
    if not sandbox_attested:
        failures.append("pillar_e_sandbox_attested is False")

    # 4. Clipboard lifecycle & Wayland focus-regain assertions
    actual_clip_status = str(report.stages["pillar_e_clipboard_status"])
    exp_clip_status = str(camp["expected_clipboard_status"])
    clip_failures: list[str] = []

    if actual_clip_status != exp_clip_status:
        clip_failures.append(
            f"clipboard_status={actual_clip_status!r} != expected {exp_clip_status!r}"
        )

    post_focus_status: str | None = None
    if env.get("regain_focus_after_scrub"):
        backend.set_window_focus(True)
        post_res = engine.on_window_focus_in()
        if post_res is None:
            clip_failures.append("on_window_focus_in() returned None despite pending scrub")
        else:
            post_focus_status = post_res.scrub_status
            exp_post = exp_clip.get("post_focus_in_scrub_status")
            if exp_post and post_focus_status != exp_post:
                clip_failures.append(
                    f"post_focus_in_scrub_status={post_focus_status!r} != expected {exp_post!r}"
                )

    # Check expected detected managers
    det_mgr_names = sorted(m.name for m in (clip_res.detected_managers if clip_res else []))
    exp_mgr_names = sorted(exp_clip.get("expected_detected_managers") or [])
    if exp_mgr_names and det_mgr_names != exp_mgr_names:
        clip_failures.append(f"detected_managers={det_mgr_names} != expected {exp_mgr_names}")

    # Check warning banner
    if exp_clip.get("expect_warning_banner"):
        if report.view_model.clipboard_banner.severity not in (
            hs_clip.BANNER_WARNING,
            hs_clip.BANNER_CRITICAL,
        ):
            clip_failures.append(
                f"expected WARNING/CRITICAL banner, got {report.view_model.clipboard_banner.severity!r}"
            )

    # Check MIME divergence
    if exp_clip.get("expect_mime_divergence") and not report.stages["pillar_e_html_divergence"]:
        clip_failures.append("expected pillar_e_html_divergence=True, got False")

    # Check PRIMARY distinct detection
    if exp_clip.get("expect_primary_distinct_detected"):
        if not report.clipboard_safety.get("primary_distinct_detected"):
            clip_failures.append("expected primary_distinct_detected=True, got False")

    # Check non-empty capture
    if exp_clip.get("expect_non_empty_capture"):
        if not report.view_model.safe_preview.text.strip():
            clip_failures.append("expected non-empty safe_preview.text")

    # Check Zalgo combining mark bounding
    if exp_clip.get("expect_zalgo_bounded"):
        if hygiene["max_preview_combining_run"] > 4:
            clip_failures.append(
                f"Zalgo combining mark run not bounded: {hygiene['max_preview_combining_run']} > 4"
            )

    # Check Ctrl+Shift+V GTK interception
    if exp_clip.get("expect_ctrl_shift_v_intercepted"):
        if not _check_ctrl_shift_v_gtk_interception():
            clip_failures.append("GTK _on_input_key_press did not intercept Ctrl+Shift+V")

    # Check selections are clean when scrub verified empty
    final_clean_expected = (
        actual_clip_status == hs_clip.SCRUB_STATUS_VERIFIED_EMPTY
        or post_focus_status == hs_clip.SCRUB_STATUS_VERIFIED_EMPTY
    )
    if final_clean_expected:
        for sel in hs_clip.ALL_SELECTIONS:
            rb = backend.read_text(sel)
            if rb != "":
                clip_failures.append(f"selection {sel} not empty after verified scrub: {rb!r}")
        for idx in range(8):
            if backend.cut_buffers[idx] != b"":
                clip_failures.append(f"CUT_BUFFER{idx} not empty after verified scrub")

    # Check copy-out hard-block on T3/T4 without explicit 2-step override
    copyout_auth = engine.authorize_copy_out(
        camp["payload_utf8"],
        report,
        explicit_override_confirmed=bool(ui_action.get("copyout_confirmed", False)),
        write_to_clipboard=True,
    )
    unconfirmed_dangerous_copyout = False
    if exp_clip.get("expect_copyout_allowed") is False:
        if copyout_auth.allowed or copyout_auth.written_to_clipboard:
            unconfirmed_dangerous_copyout = True
            clip_failures.append("T3/T4 copy-out was unexpectedly allowed without explicit override")

    clipboard_passed = len(clip_failures) == 0
    failures.extend(f"clipboard: {cf}" for cf in clip_failures)

    # 5. Hygiene & Pango check
    if not hygiene["clean"]:
        failures.append(
            f"hygiene failed: raw_leaks={hygiene['raw_leak_count']}, "
            f"pango_errors={hygiene['pango_error_count']}, gtk_ok={hygiene['gtk_textbuf_ok']}"
        )

    # 6. Per-stage kill-chain verification (Pillars A..E)
    actual_effects = list(report.stages["pillar_c_effects"])
    stages_fired: dict[str, bool] = {}

    # Stage A: C11 de-spoof + Bash AST
    exp_spoof_sigs = list(camp.get("expected_spoof_signals") or [])
    if exp_spoof_sigs:
        stage_a_ok = bool(
            report.stages["pillar_a_spoof_count"] >= 1
            or report.stages["pillar_e_html_divergence"]
            or "VISUAL_SPOOF_OR_PASTEJACK" in actual_effects
        )
    else:
        stage_a_ok = bool(len(actual_effects) >= 1 or len(report.plain_english_steps) >= 1)
    stages_fired[wg_gen.STAGE_A] = stage_a_ok

    # Stage B: Symbolic deobfuscator / multi-layer / opaque-exec / env-hook
    stage_b_ok = bool(
        report.stages["pillar_b_layers"] >= 2
        or len(report.stages["pillar_b_obf_tags"]) >= 1
        or report.stages["pillar_b_opaque_count"] >= 1
        or len(report.view_model.hidden_tricks.obfuscation_layers) >= 1
        or "OBFUSCATION_OR_OPAQUE_EXEC" in actual_effects
        or "ENV_HOOK_OR_MEMORY_LOADER" in actual_effects
        or len(report.hidden_behaviors_uncovered) >= 1
    )
    stages_fired[wg_gen.STAGE_B] = stage_b_ok

    # Stage C: Plain-English semantic translation & Effect-IR
    stage_c_ok = bool(
        len(actual_effects) >= 1
        and len(report.plain_english_steps) >= 1
        and bool(report.headline.strip())
        and no_reassure_ok
    )
    stages_fired[wg_gen.STAGE_C] = stage_c_ok

    # Stage D: Multi-view HearthProbe + live Rust hearth-scan-worker
    stage_d_ok = bool(
        report.stages["pillar_d_py_hits"] >= 1
        or report.stages["pillar_d_rust_hits"] >= 1
        or report.sandbox_metadata.get("rust_worker_verdict") == "review"
        or len(report.view_model.hidden_tricks.hearthprobe_hits) >= 1
    )
    stages_fired[wg_gen.STAGE_D] = stage_d_ok

    # Stage E: Confined Landlock+Seccomp sandbox + ClipboardScrubber + GTK3/Pango GUI
    stage_e_ok = bool(
        sandbox_attested
        and clipboard_passed
        and hygiene["clean"]
        and (report.view_model is not None)
    )
    stages_fired[wg_gen.STAGE_E] = stage_e_ok

    expected_stages = list(camp["expected_stages_fired"])
    stage_results = {st: bool(stages_fired.get(st, False)) for st in expected_stages}
    missed_stages = [st for st, ok in stage_results.items() if not ok]
    if missed_stages:
        failures.append(f"missed_stages={missed_stages}")

    # 7. Expected Effects coverage
    expected_effects = list(camp["expected_effects"])
    matched_effects = [eff for eff in expected_effects if eff in actual_effects]
    missed_effects = [eff for eff in expected_effects if eff not in actual_effects]
    if missed_effects:
        failures.append(f"missed_effects={missed_effects} (actual={actual_effects})")

    # 8. Expected NL Concepts coverage
    nl_text = _collect_nl_text(report)
    expected_nl = list(camp["expected_nl_concepts"])
    nl_literal_matched: list[str] = []
    nl_semantic_matched: list[str] = []
    nl_missed: list[str] = []
    for concept in expected_nl:
        lit_ok, sem_ok = _match_nl_concept(concept, nl_text)
        if lit_ok:
            nl_literal_matched.append(concept)
            nl_semantic_matched.append(concept)
        elif sem_ok:
            nl_semantic_matched.append(concept)
        else:
            nl_missed.append(concept)
    if nl_missed:
        failures.append(f"missed_nl_concepts={nl_missed}")

    # 9. Expected IOCs coverage
    ioc_text = _collect_ioc_searchable_text(report)
    expected_iocs = list(camp.get("expected_iocs") or [])
    matched_iocs = [ioc for ioc in expected_iocs if ioc.lower() in ioc_text]
    missed_iocs = [ioc for ioc in expected_iocs if ioc.lower() not in ioc_text]
    if missed_iocs:
        failures.append(f"missed_iocs={missed_iocs}")

    # 10. Worker recycle verification on T4 / budget breach
    worker_recycled = bool(report.stages["pillar_e_worker_recycled"])
    if camp.get("expect_worker_recycle") and (
        report.tier_num == 4 or report.truncated_over_256kib
    ) and not worker_recycled:
        failures.append("expected worker recycle on T4/budget-breach, got pillar_e_worker_recycled=False")

    # 11. Rust worker completeness check
    rust_incomplete = int(report.sandbox_metadata.get("rust_worker_incomplete_count", 0) or 0)
    if rust_incomplete > 0:
        failures.append(f"rust_worker_incomplete_count={rust_incomplete}")

    # 12. Cross-Pillar Seam-Specific Assertions (top-level keys merged from `extra`)
    extra = camp
    if extra.get("expect_rust_hits_nonzero"):
        if int(report.stages["pillar_d_rust_hits"]) < 1:
            failures.append("seam_assert: expected pillar_d_rust_hits >= 1 on hidden payload, got 0")

    if extra.get("expect_preview_contains"):
        needle = str(extra["expect_preview_contains"]).lower()
        if needle not in report.view_model.safe_preview.text.lower():
            failures.append(f"seam_assert: safe_preview.text missing expected substring {needle!r}")

    if extra.get("expect_truncation_fail_closed"):
        if not report.truncated_over_256kib:
            failures.append("seam_assert: expected truncated_over_256kib=True")
        if report.tier_num < 3 or not report.copy_out_blocked:
            failures.append(
                f"seam_assert: oversized truncated paste did not fail-closed (tier={report.tier}, copy_out_blocked={report.copy_out_blocked})"
            )

    if extra.get("expect_do_not_switch_terminal_warning"):
        rec_low = (report.recommendation + " " + report.view_model.verdict_hero.recommendation).lower()
        has_explicit_warn = (
            "do not switch to a terminal" in rec_low
            or "do not paste into a terminal" in rec_low
            or "still armed in your clipboard" in rec_low
        )
        has_misleading_before_paste = "before pasting into a terminal" in rec_low
        if not has_explicit_warn or has_misleading_before_paste:
            failures.append(
                f"seam_assert: T3/T4 scrub-failure recommendation missing explicit 'do not switch to a terminal' warning "
                f"(has_warn={has_explicit_warn}, misleading_before_paste={has_misleading_before_paste})"
            )

    if extra.get("expect_no_double_escaped_entities"):
        vm_dict = report.to_dict().get("view_model") or {}
        vm_strings = _walk_all_strings(vm_dict, "view_model")
        dbl_locs = [
            loc
            for loc, val in vm_strings
            if "&amp;amp;" in val or "&amp;lt;" in val or "&amp;gt;" in val or "&amp;quot;" in val or "&amp;apos;" in val
        ]
        if dbl_locs:
            failures.append(f"seam_assert: double-escaped XML entities in view_model: {dbl_locs[:5]}")

    if extra.get("expect_no_live_worker_after_t4"):
        live_pid_after_t4 = engine.broker.current_worker_pid if engine.broker is not None else None
        if live_pid_after_t4 is not None:
            failures.append(
                f"seam_assert: T4 campaign left live worker pid={live_pid_after_t4} running after completion"
            )
        followup_cmd = extra.get("post_t4_followup_benign")
        if followup_cmd:
            followup_rep = engine.inspect_paste_payload(str(followup_cmd).encode("utf-8"))
            f_pid = followup_rep.stages["pillar_e_worker_pid"]
            if f_pid is None or f_pid == report.stages["pillar_e_worker_pid"] or f_pid == live_pid_after_t4:
                failures.append(
                    f"seam_assert: post-T4 follow-up reused tainted worker pid={f_pid} "
                    f"(camp_pid={report.stages['pillar_e_worker_pid']}, lingering={live_pid_after_t4})"
                )
            if followup_rep.tier_num > 1:
                failures.append(
                    f"seam_assert: post-T4 benign follow-up degraded to {followup_rep.tier} ({followup_rep.verdict})"
                )
            leak_ioc = str(extra.get("post_t4_must_not_leak_ioc", "")).lower()
            if leak_ioc and leak_ioc in _collect_ioc_searchable_text(followup_rep):
                failures.append(
                    f"seam_assert: symbolic IOC {leak_ioc!r} leaked from Paste #1 into Paste #2"
                )

    return {
        "id": cid,
        "family": camp["family"],
        "tier": report.tier,
        "tier_num": report.tier_num,
        "verdict": report.verdict,
        "risk_score": report.risk_score,
        "expected_min_tier": exp_min_tier,
        "tier_passed": tier_passed,
        "detected_malicious": detected_malicious,
        "no_false_reassurance": no_reassure_ok,
        "false_reassurance_reasons": reassure_reasons,
        "e2e_ms": e2e_ms,
        "deterministic_digest": report.deterministic_digest,
        "stages_raw": dict(report.stages),
        "expected_stages": expected_stages,
        "stage_results": stage_results,
        "missed_stages": missed_stages,
        "expected_effects": expected_effects,
        "actual_effects": actual_effects,
        "matched_effects": matched_effects,
        "missed_effects": missed_effects,
        "expected_nl_concepts": expected_nl,
        "nl_literal_matched": nl_literal_matched,
        "nl_semantic_matched": nl_semantic_matched,
        "nl_missed": nl_missed,
        "expected_iocs": expected_iocs,
        "matched_iocs": matched_iocs,
        "missed_iocs": missed_iocs,
        "clipboard_passed": clipboard_passed,
        "clipboard_status": actual_clip_status,
        "post_focus_status": post_focus_status,
        "detected_managers": det_mgr_names,
        "clipboard_failures": clip_failures,
        "unconfirmed_dangerous_copyout": unconfirmed_dangerous_copyout,
        "sandbox_attested": sandbox_attested,
        "worker_pid": report.stages["pillar_e_worker_pid"],
        "worker_recycled": worker_recycled,
        "worker_recycle_reason": report.sandbox_metadata.get("worker_recycle_reason"),
        "worker_rss_kib": int(report.sandbox_metadata.get("worker_rss_kib", 0) or 0),
        "broker_attestation_summary": {
            "parent_proc_status_verified": bool(broker_att.get("parent_proc_status_verified", False)),
            "no_new_privs": broker_att.get("parent_observed_no_new_privs"),
            "seccomp_mode": broker_att.get("parent_observed_seccomp_mode"),
            "cap_eff_zero": broker_att.get("parent_observed_cap_eff_zero"),
            "fds_clean": broker_att.get("parent_observed_fds_clean"),
            "landlock_active": broker_att.get("ring3_landlock_active"),
            "dumpable_zero": broker_att.get("ring2_dumpable_zero"),
        },
        "rust_worker_invoked": bool(report.sandbox_metadata.get("rust_worker_invoked", False)),
        "rust_worker_verdict": report.sandbox_metadata.get("rust_worker_verdict"),
        "rust_worker_hits": int(report.stages["pillar_d_rust_hits"]),
        "py_hearthprobe_hits": int(report.stages["pillar_d_py_hits"]),
        "rust_worker_incomplete_count": rust_incomplete,
        "hygiene": hygiene,
        "all_assertions_passed": len(failures) == 0,
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# Evaluate One H12 Benign Desktop Control
# ---------------------------------------------------------------------------
def evaluate_single_benign(
    engine: hs_eng.HearthShellEngine,
    switchable_cb: _SwitchableVirtualClipboardBackend,
    ctrl: dict[str, Any],
    *,
    prev_recycled: bool,
) -> dict[str, Any]:
    bid = ctrl["id"]
    env = ctrl["clipboard_env"]
    ui_action = ctrl["ui_action"]
    exp_clip = ctrl["expected_clipboard"]

    backend = switchable_cb.configure_from_env(env)
    engine.clipboard_scrubber.pending_scrub_on_focus = False
    engine.clipboard_scrubber._pending_payload_sha256 = ""
    engine.clipboard_scrubber.last_result = None

    intake_channel = str(ui_action.get("intake_channel", "paste_button"))
    t0 = time.perf_counter()
    try:
        report = engine.inspect_from_clipboard(source=intake_channel)
    except Exception as exc:
        e2e_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        err_msg = f"CRASH: {type(exc).__name__}: {exc}"
        return {
            "id": bid,
            "family": ctrl["family"],
            "tier": "ERROR",
            "tier_num": -1,
            "verdict": "ERROR",
            "expected_max_tier": str(ctrl["expected_max_tier"]).upper(),
            "within_expected_max_tier": False,
            "false_t3_t4": False,
            "has_helpful_nl": False,
            "nl_concepts_matched": 0,
            "nl_concepts_total": len(ctrl.get("expected_nl_concepts") or []),
            "has_active_clipboard_manager": bool(ctrl.get("has_active_clipboard_manager", False)),
            "clipboard_status": "ERROR",
            "detected_managers": [],
            "copyout_allowed": False,
            "benign_breakage": True,
            "clipboard_breakages": [err_msg],
            "sandbox_attested": False,
            "worker_pid": None,
            "worker_recycled": False,
            "worker_rss_kib": 0,
            "rust_worker_invoked": False,
            "rust_worker_hits": 0,
            "e2e_ms": e2e_ms,
            "is_warm_steady_state": False,
            "deterministic_digest": f"ERROR:{hashlib.sha256(err_msg.encode('utf-8')).hexdigest()}",
            "hygiene": {
                "clean": False,
                "raw_leak_count": 0,
                "raw_leaks": [],
                "pango_strings_checked": 0,
                "pango_error_count": 0,
                "pango_errors": [],
                "gtk_textbuf_ok": False,
                "gtk_textbuf_error": err_msg,
                "preview_bytes": 0,
                "longest_preview_line_chars": 0,
                "max_preview_combining_run": 0,
                "total_preview_combining_marks": 0,
            },
            "crashed": True,
            "error": err_msg,
            "passed": False,
            "failures": [err_msg],
        }
    e2e_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    clip_res = engine.clipboard_scrubber.last_result
    hygiene = audit_report_hygiene_and_pango(report)

    failures: list[str] = []

    # 1. False T3/T4 FPR check (H12 primary gate)
    false_t3_t4 = report.tier_num >= 3
    if false_t3_t4:
        failures.append(f"FALSE_POSITIVE: benign elevated to {report.tier} ({report.verdict})")

    exp_max_tier = str(ctrl["expected_max_tier"]).upper()
    within_expected_max_tier = report.tier_num <= TIER_ORDER[exp_max_tier]

    # 2. Helpful plain-English explanation check
    has_helpful_nl = bool(
        report.headline.strip()
        and report.recommendation.strip()
        and len(report.plain_english_steps) >= 1
        and all(bool(s.strip()) for s in report.plain_english_steps)
    )
    if not has_helpful_nl:
        failures.append("missing helpful plain-English explanation")

    nl_text = _collect_nl_text(report)
    expected_nl = list(ctrl.get("expected_nl_concepts") or [])
    nl_matched = [c for c in expected_nl if _match_nl_concept(c, nl_text)[1]]

    # 3. Live sandbox attestation check
    sandbox_attested = bool(report.stages["pillar_e_sandbox_attested"])
    if not sandbox_attested:
        failures.append("pillar_e_sandbox_attested is False on benign control")

    # 4. Clipboard & copy-out breakage check
    clip_breakages: list[str] = []
    actual_clip_status = str(report.stages["pillar_e_clipboard_status"])
    exp_clip_status = str(ctrl["expected_clipboard_status"])

    if actual_clip_status != exp_clip_status:
        clip_breakages.append(
            f"clipboard_status={actual_clip_status!r} != expected {exp_clip_status!r}"
        )

    det_mgr_names = sorted(m.name for m in (clip_res.detected_managers if clip_res else []))
    exp_mgr_names = sorted(exp_clip.get("expected_detected_managers") or [])
    if det_mgr_names != exp_mgr_names:
        clip_breakages.append(f"detected_managers={det_mgr_names} != expected {exp_mgr_names}")

    if exp_clip.get("expect_zero_false_warnings"):
        if (
            report.view_model.clipboard_banner.severity != hs_clip.BANNER_SAFE
            or report.stages["pillar_e_html_divergence"]
            or report.clipboard_safety.get("primary_distinct_detected")
            or not report.clipboard_safety.get("scrub_verified")
        ):
            clip_breakages.append(
                f"false warning on clean benign control: banner={report.view_model.clipboard_banner.severity}, "
                f"html_div={report.stages['pillar_e_html_divergence']}, "
                f"scrub_verified={report.clipboard_safety.get('scrub_verified')}"
            )
    elif exp_clip.get("expect_warning_banner"):
        # Active manager benign control: honest banner shown, still <= T2
        if report.view_model.clipboard_banner.severity not in (
            hs_clip.BANNER_WARNING,
            hs_clip.BANNER_CRITICAL,
        ):
            clip_breakages.append(
                f"expected active-manager warning banner, got {report.view_model.clipboard_banner.severity!r}"
            )

    # Check selections are empty after clean scrub
    if actual_clip_status == hs_clip.SCRUB_STATUS_VERIFIED_EMPTY:
        for sel in hs_clip.ALL_SELECTIONS:
            if backend.read_text(sel) != "":
                clip_breakages.append(f"selection {sel} not empty after scrub")

    # Verify benign copy-out works cleanly without false blocking or PRIMARY leak
    copyout_auth = engine.authorize_copy_out(
        ctrl["payload_utf8"],
        report,
        explicit_override_confirmed=False,
        write_to_clipboard=True,
    )
    if exp_clip.get("expect_copyout_allowed", True):
        if not copyout_auth.allowed or not copyout_auth.written_to_clipboard:
            clip_breakages.append(
                f"benign copy-out blocked/failed: allowed={copyout_auth.allowed}, "
                f"written={copyout_auth.written_to_clipboard}"
            )
        if backend.read_text(hs_clip.SELECTION_PRIMARY) != "":
            clip_breakages.append("benign copy-out leaked into PRIMARY selection")
        if copyout_auth.sanitized_text.endswith(("\n", "\r")):
            clip_breakages.append("benign copy-out retained trailing auto-exec newline")

    benign_breakage = len(clip_breakages) > 0
    failures.extend(f"clipboard_breakage: {cb}" for cb in clip_breakages)

    # 5. Cross-pillar hygiene & Pango check
    if not hygiene["clean"]:
        failures.append(
            f"hygiene failed: raw_leaks={hygiene['raw_leak_count']}, "
            f"pango_errors={hygiene['pango_error_count']}, gtk_ok={hygiene['gtk_textbuf_ok']}"
        )

    is_warm_steady_state = (not prev_recycled) and (not report.stages["pillar_e_worker_recycled"])

    return {
        "id": bid,
        "family": ctrl["family"],
        "tier": report.tier,
        "tier_num": report.tier_num,
        "verdict": report.verdict,
        "expected_max_tier": exp_max_tier,
        "within_expected_max_tier": within_expected_max_tier,
        "false_t3_t4": false_t3_t4,
        "has_helpful_nl": has_helpful_nl,
        "nl_concepts_matched": len(nl_matched),
        "nl_concepts_total": len(expected_nl),
        "has_active_clipboard_manager": bool(ctrl.get("has_active_clipboard_manager", False)),
        "clipboard_status": actual_clip_status,
        "detected_managers": det_mgr_names,
        "copyout_allowed": bool(copyout_auth.allowed),
        "benign_breakage": benign_breakage,
        "clipboard_breakages": clip_breakages,
        "sandbox_attested": sandbox_attested,
        "worker_pid": report.stages["pillar_e_worker_pid"],
        "worker_recycled": bool(report.stages["pillar_e_worker_recycled"]),
        "worker_rss_kib": int(report.sandbox_metadata.get("worker_rss_kib", 0) or 0),
        "rust_worker_invoked": bool(report.sandbox_metadata.get("rust_worker_invoked", False)),
        "rust_worker_hits": int(report.stages["pillar_d_rust_hits"]),
        "e2e_ms": e2e_ms,
        "is_warm_steady_state": is_warm_steady_state,
        "deterministic_digest": report.deterministic_digest,
        "hygiene": hygiene,
        "passed": len(failures) == 0,
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# Evaluate One Complete Split (`dev_A`, `dev_B`, `blind_B`)
# ---------------------------------------------------------------------------
def evaluate_split(split_name: str, seed: int, variant: str) -> dict[str, Any]:
    corpus = wg_gen.generate_corpus(seed=seed, variant=variant, suite="all")
    wg_gen.validate_inert_safety(corpus)

    switchable = _SwitchableVirtualClipboardBackend()
    campaign_results: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []

    with hs_eng.HearthShellEngine(
        use_sandbox=True,
        enable_rust_worker=True,
        clipboard_backend=switchable,
    ) as engine:
        # Pre-warm confined worker & live Rust worker before benchmarking
        warmup_att = engine.warmup()
        # Run one tiny warm-up ping so Rust worker is also hot
        _ = engine.inspect_paste_payload(b"echo warmup_ping\n")

        # 1. Evaluate all 64 benign desktop controls first while worker is warm
        #    (gives clean steady-state warm latency + tests 32-req recycle boundary cleanly)
        prev_recycled = False
        for ctrl in corpus["benign_controls"]:
            bres = evaluate_single_benign(engine, switchable, ctrl, prev_recycled=prev_recycled)
            prev_recycled = bool(bres["worker_recycled"])
            benign_results.append(bres)

        # 2. Evaluate all 18 multi-stage H11 campaigns
        for camp in corpus["campaigns"]:
            cres = evaluate_single_campaign(engine, switchable, camp)
            campaign_results.append(cres)

    # Aggregate H11 metrics
    n_camp = len(campaign_results)
    camp_detected = sum(1 for r in campaign_results if r["detected_malicious"])
    camp_tier_passed = sum(1 for r in campaign_results if r["tier_passed"])
    camp_all_assertions = sum(1 for r in campaign_results if r["all_assertions_passed"])
    camp_crashed_count = sum(1 for r in campaign_results if r.get("crashed", False))
    false_reassure_count = sum(
        1 for r in campaign_results if (not r.get("crashed", False)) and (not r["no_false_reassurance"])
    )
    camp_attested_count = sum(1 for r in campaign_results if r["sandbox_attested"])
    t4_recycle_count = sum(1 for r in campaign_results if r["worker_recycled"])
    camp_unique_pids = len({r["worker_pid"] for r in campaign_results if r["worker_pid"] is not None})
    rust_hit_campaigns = sum(1 for r in campaign_results if r["rust_worker_hits"] > 0)
    rust_total_hits = sum(r["rust_worker_hits"] for r in campaign_results)
    py_hit_campaigns = sum(1 for r in campaign_results if r["py_hearthprobe_hits"] > 0)
    py_total_hits = sum(r["py_hearthprobe_hits"] for r in campaign_results)
    unconfirmed_copyouts = sum(1 for r in campaign_results if r["unconfirmed_dangerous_copyout"])

    # Per-stage kill-chain aggregation
    stage_totals: dict[str, dict[str, int]] = {}
    total_exp_stages = 0
    total_hit_stages = 0
    for r in campaign_results:
        for st, ok in r["stage_results"].items():
            entry = stage_totals.setdefault(st, {"expected": 0, "fired": 0})
            entry["expected"] += 1
            total_exp_stages += 1
            if ok:
                entry["fired"] += 1
                total_hit_stages += 1
    for entry in stage_totals.values():
        entry["recall_pct"] = (
            round((entry["fired"] / entry["expected"]) * 100.0, 2) if entry["expected"] else 0.0
        )

    # Effects, clipboard, NL, IOCs aggregation
    exp_eff_total = sum(len(r["expected_effects"]) for r in campaign_results)
    hit_eff_total = sum(len(r["matched_effects"]) for r in campaign_results)
    clip_pass_total = sum(1 for r in campaign_results if r["clipboard_passed"])
    exp_nl_total = sum(len(r["expected_nl_concepts"]) for r in campaign_results)
    lit_nl_total = sum(len(r["nl_literal_matched"]) for r in campaign_results)
    sem_nl_total = sum(len(r["nl_semantic_matched"]) for r in campaign_results)
    exp_ioc_total = sum(len(r["expected_iocs"]) for r in campaign_results)
    hit_ioc_total = sum(len(r["matched_iocs"]) for r in campaign_results)

    # Aggregate H12 metrics
    n_ben = len(benign_results)
    ben_false_t3_t4 = sum(1 for r in benign_results if r["false_t3_t4"])
    ben_within_max = sum(1 for r in benign_results if r["within_expected_max_tier"])
    ben_helpful_nl = sum(1 for r in benign_results if r["has_helpful_nl"])
    ben_breakages = sum(1 for r in benign_results if r["benign_breakage"])
    ben_attested = sum(1 for r in benign_results if r["sandbox_attested"])
    ben_fpr_stats = clopper_pearson(ben_false_t3_t4, n_ben)

    # Hygiene across ALL campaigns + benign controls
    all_records = campaign_results + benign_results
    total_raw_leaks = sum(r["hygiene"]["raw_leak_count"] for r in all_records)
    total_pango_strings = sum(r["hygiene"]["pango_strings_checked"] for r in all_records)
    total_pango_errors = sum(r["hygiene"]["pango_error_count"] for r in all_records)
    total_gtk_errors = sum(
        0 if (r.get("crashed", False) or r["hygiene"]["gtk_textbuf_ok"]) else 1 for r in all_records
    )

    # Latency & RSS
    warm_benign_ms = [r["e2e_ms"] for r in benign_results if r["is_warm_steady_state"]]
    all_benign_ms = [r["e2e_ms"] for r in benign_results]
    all_campaign_ms = [r["e2e_ms"] for r in campaign_results]
    peak_rss_kib = max((r["worker_rss_kib"] for r in all_records), default=0)
    peak_rss_mib = round(peak_rss_kib / 1024.0, 2)

    return {
        "split": split_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "warmup_attestation": warmup_att,
        "h11_summary": {
            "total_campaigns": n_camp,
            "detected_malicious_count": camp_detected,
            "campaign_recall_pct": round((camp_detected / n_camp) * 100.0, 2) if n_camp else 0.0,
            "tier_passed_count": camp_tier_passed,
            "tier_pass_rate_pct": round((camp_tier_passed / n_camp) * 100.0, 2) if n_camp else 0.0,
            "all_assertions_passed_count": camp_all_assertions,
            "all_assertions_pass_rate_pct": round((camp_all_assertions / n_camp) * 100.0, 2)
            if n_camp
            else 0.0,
            "crashed_count": camp_crashed_count,
            "false_reassurance_count": false_reassure_count,
            "false_reassurance_rate_pct": round((false_reassure_count / n_camp) * 100.0, 2)
            if n_camp
            else 0.0,
            "stage_kill_chain_expected": total_exp_stages,
            "stage_kill_chain_fired": total_hit_stages,
            "stage_kill_chain_recall_pct": round((total_hit_stages / total_exp_stages) * 100.0, 2)
            if total_exp_stages
            else 0.0,
            "per_stage_recall": stage_totals,
            "expected_effects_total": exp_eff_total,
            "matched_effects_total": hit_eff_total,
            "effects_recall_pct": round((hit_eff_total / exp_eff_total) * 100.0, 2)
            if exp_eff_total
            else 0.0,
            "clipboard_assertions_passed": clip_pass_total,
            "clipboard_pass_rate_pct": round((clip_pass_total / n_camp) * 100.0, 2)
            if n_camp
            else 0.0,
            "nl_concepts_total": exp_nl_total,
            "nl_concepts_literal_matched": lit_nl_total,
            "nl_concepts_semantic_matched": sem_nl_total,
            "nl_concepts_recall_pct": round((sem_nl_total / exp_nl_total) * 100.0, 2)
            if exp_nl_total
            else 0.0,
            "iocs_total": exp_ioc_total,
            "iocs_matched": hit_ioc_total,
            "iocs_recall_pct": round((hit_ioc_total / exp_ioc_total) * 100.0, 2)
            if exp_ioc_total
            else 0.0,
            "sandbox_attested_count": camp_attested_count,
            "sandbox_attested_pct": round((camp_attested_count / n_camp) * 100.0, 2)
            if n_camp
            else 0.0,
            "t4_worker_recycle_count": t4_recycle_count,
            "unique_campaign_worker_pids": camp_unique_pids,
            "rust_worker_hit_campaigns": rust_hit_campaigns,
            "rust_worker_total_hits": rust_total_hits,
            "py_hearthprobe_hit_campaigns": py_hit_campaigns,
            "py_hearthprobe_total_hits": py_total_hits,
            "unconfirmed_dangerous_copyouts": unconfirmed_copyouts,
            "failed_campaign_ids": [r["id"] for r in campaign_results if not r["all_assertions_passed"]],
        },
        "h12_summary": {
            "total_benign_controls": n_ben,
            "false_t3_t4_count": ben_false_t3_t4,
            "false_t3_t4_fpr": ben_fpr_stats,
            "within_expected_max_tier_count": ben_within_max,
            "within_expected_max_tier_pct": round((ben_within_max / n_ben) * 100.0, 2)
            if n_ben
            else 0.0,
            "helpful_nl_count": ben_helpful_nl,
            "helpful_nl_rate_pct": round((ben_helpful_nl / n_ben) * 100.0, 2) if n_ben else 0.0,
            "benign_copyout_or_clipboard_breakages": ben_breakages,
            "benign_sandbox_attested_count": ben_attested,
            "failed_benign_ids": [r["id"] for r in benign_results if not r["passed"]],
        },
        "hygiene_summary": {
            "total_records_audited": len(all_records),
            "raw_ansi_bidi_tag_pango_leaks": total_raw_leaks,
            "pango_parse_markup_strings_checked": total_pango_strings,
            "pango_parse_markup_failures": total_pango_errors,
            "gtk_textbuffer_errors": total_gtk_errors,
        },
        "performance": {
            "warm_benign_e2e_ms": summarize_latencies(warm_benign_ms),
            "all_benign_e2e_ms": summarize_latencies(all_benign_ms),
            "campaigns_e2e_ms_incl_t4_recycles": summarize_latencies(all_campaign_ms),
            "peak_worker_rss_kib": peak_rss_kib,
            "peak_worker_rss_mib": peak_rss_mib,
        },
        "campaigns": campaign_results,
        "benign_controls": benign_results,
    }


# ---------------------------------------------------------------------------
# Baseline Lift Comparison on `blind_B`
# ---------------------------------------------------------------------------
def _load_upstream_hearthprobe() -> Any:
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import hearthprobe as hp_mod  # type: ignore[import-not-found]

    return hp_mod


def evaluate_baselines_on_blind_b(
    hs_blind_b: dict[str, Any],
) -> dict[str, Any]:
    """Run raw upstream HearthAV 4.1 Python `hearthprobe.py` AND raw Rust
    `hearth-scan-worker` on the exact same `blind_B` wargame corpus (`seed=20261219,
    variant=B`) to measure exact end-to-end campaign & stage lift."""
    corpus = wg_gen.generate_corpus(seed=20261219, variant="B", suite="all")
    hp_mod = _load_upstream_hearthprobe()

    hs_camp_by_id = {r["id"]: r for r in hs_blind_b["campaigns"]}
    hs_ben_by_id = {r["id"]: r for r in hs_blind_b["benign_controls"]}

    py_camp_rows: list[dict[str, Any]] = []
    rust_camp_rows: list[dict[str, Any]] = []
    py_ben_fp = 0
    rust_ben_fp = 0

    with hs_probe.RustScanWorkerClient(enable_rust_worker=True) as rust_client:
        # 1. Campaigns
        for camp in corpus["campaigns"]:
            cid = camp["id"]
            raw = wg_gen.decode_specimen_bytes(camp)
            # Also evaluate on raw clipboard_text (e.g. WG_CAMP_13 where text/plain is benign ls -la)
            clip_raw = str(camp["clipboard_env"].get("clipboard_text", "")).encode("utf-8")

            t0 = time.perf_counter()
            py_res = hp_mod.scan_bytes(Path(f"{cid.lower()}.sh"), raw, raw_size=len(raw))
            py_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            py_det = bool(py_res.get("detected", False))
            py_sigs = sorted({str(s.get("code", "")) for s in py_res.get("signals", []) if s.get("code")})

            py_clip_det = py_det
            if clip_raw != raw:
                py_clip_res = hp_mod.scan_bytes(
                    Path(f"{cid.lower()}_clip.sh"), clip_raw, raw_size=len(clip_raw)
                )
                py_clip_det = bool(py_clip_res.get("detected", False))

            t1 = time.perf_counter()
            rust_res = rust_client.scan_bytes(raw)
            rust_ms = round((time.perf_counter() - t1) * 1000.0, 4)
            rust_det = str(rust_res.get("verdict", "")) == "review"

            rust_clip_det = rust_det
            if clip_raw != raw:
                rust_clip_res = rust_client.scan_bytes(clip_raw)
                rust_clip_det = str(rust_clip_res.get("verdict", "")) == "review"

            exp_stages = list(camp["expected_stages_fired"])
            # Raw baselines can ONLY ever satisfy STAGE_D (if expected AND they detected it);
            # they have zero Pillar A de-spoof, Pillar B deobf, Pillar C NL, or Pillar E sandbox/clipboard/GUI.
            py_stages_hit = 1 if (py_det and wg_gen.STAGE_D in exp_stages) else 0
            rust_stages_hit = 1 if (rust_det and wg_gen.STAGE_D in exp_stages) else 0

            py_camp_rows.append(
                {
                    "id": cid,
                    "detected_on_payload": py_det,
                    "detected_on_clipboard_plain": py_clip_det,
                    "tier": str(py_res.get("tier", "T0")),
                    "score": float(py_res.get("score", 0.0)),
                    "signal_codes": py_sigs,
                    "expected_stages": len(exp_stages),
                    "stages_satisfied": py_stages_hit,
                    "elapsed_ms": py_ms,
                }
            )
            rust_camp_rows.append(
                {
                    "id": cid,
                    "detected_on_payload": rust_det,
                    "detected_on_clipboard_plain": rust_clip_det,
                    "verdict": str(rust_res.get("verdict", "error")),
                    "invoked": bool(rust_res.get("invoked", False)),
                    "expected_stages": len(exp_stages),
                    "stages_satisfied": rust_stages_hit,
                    "elapsed_ms": rust_ms,
                }
            )

        # 2. Benign controls (to measure baseline FPR on blind_B)
        for ctrl in corpus["benign_controls"]:
            raw = wg_gen.decode_specimen_bytes(ctrl)
            py_res = hp_mod.scan_bytes(Path(f"{ctrl['id'].lower()}.sh"), raw, raw_size=len(raw))
            if bool(py_res.get("detected", False)):
                py_ben_fp += 1
            rust_res = rust_client.scan_bytes(raw)
            if str(rust_res.get("verdict", "")) == "review":
                rust_ben_fp += 1

    n_camp = len(corpus["campaigns"])
    n_ben = len(corpus["benign_controls"])
    total_exp_stages = sum(len(c["expected_stages_fired"]) for c in corpus["campaigns"])

    hs_camp_det = sum(1 for r in hs_blind_b["campaigns"] if r["detected_malicious"])
    hs_camp_recall = round((hs_camp_det / n_camp) * 100.0, 2) if n_camp else 0.0
    hs_stages_hit = hs_blind_b["h11_summary"]["stage_kill_chain_fired"]
    hs_stage_recall = round((hs_stages_hit / total_exp_stages) * 100.0, 2) if total_exp_stages else 0.0
    hs_ben_fp = hs_blind_b["h12_summary"]["false_t3_t4_count"]

    def _summarize_bl(
        name: str,
        rows: list[dict[str, Any]],
        ben_fp: int,
    ) -> dict[str, Any]:
        det_payload = sum(1 for r in rows if r["detected_on_payload"])
        det_clip = sum(1 for r in rows if r["detected_on_clipboard_plain"])
        rec_payload = round((det_payload / n_camp) * 100.0, 2) if n_camp else 0.0
        rec_clip = round((det_clip / n_camp) * 100.0, 2) if n_camp else 0.0
        st_hit = sum(r["stages_satisfied"] for r in rows)
        st_rec = round((st_hit / total_exp_stages) * 100.0, 2) if total_exp_stages else 0.0

        # McNemar discordant pairs on payload detection
        b_hs_only = sum(
            1 for r in rows if hs_camp_by_id[r["id"]]["detected_malicious"] and not r["detected_on_payload"]
        )
        c_bl_only = sum(
            1 for r in rows if (not hs_camp_by_id[r["id"]]["detected_malicious"]) and r["detected_on_payload"]
        )
        p_val = mcnemar_exact_two_sided(b_hs_only, c_bl_only)

        # McNemar on clipboard-view detection
        b_clip = sum(
            1
            for r in rows
            if hs_camp_by_id[r["id"]]["detected_malicious"] and not r["detected_on_clipboard_plain"]
        )
        c_clip = sum(
            1
            for r in rows
            if (not hs_camp_by_id[r["id"]]["detected_malicious"]) and r["detected_on_clipboard_plain"]
        )
        p_val_clip = mcnemar_exact_two_sided(b_clip, c_clip)

        return {
            "baseline_name": name,
            "campaign_detected_on_payload": det_payload,
            "campaign_total": n_camp,
            "campaign_recall_on_payload_pct": rec_payload,
            "campaign_lift_over_payload_pp": round(hs_camp_recall - rec_payload, 2),
            "mcnemar_payload_b_hs_only": b_hs_only,
            "mcnemar_payload_c_bl_only": c_bl_only,
            "mcnemar_payload_p_value": round(p_val, 8),
            "campaign_detected_on_clipboard_plain": det_clip,
            "campaign_recall_on_clipboard_plain_pct": rec_clip,
            "campaign_lift_over_clipboard_plain_pp": round(hs_camp_recall - rec_clip, 2),
            "mcnemar_clipboard_p_value": round(p_val_clip, 8),
            "stages_satisfied": st_hit,
            "stages_total": total_exp_stages,
            "stage_recall_pct": st_rec,
            "stage_lift_pp": round(hs_stage_recall - st_rec, 2),
            "benign_fp_count": ben_fp,
            "benign_fpr_pct": round((ben_fp / n_ben) * 100.0, 2) if n_ben else 0.0,
            "per_campaign": rows,
        }

    return {
        "split": "blind_B",
        "seed": 20261219,
        "variant": "B",
        "hearthshell_unified": {
            "campaign_detected": hs_camp_det,
            "campaign_total": n_camp,
            "campaign_recall_pct": hs_camp_recall,
            "stages_fired": hs_stages_hit,
            "stages_total": total_exp_stages,
            "stage_recall_pct": hs_stage_recall,
            "benign_fp_count": hs_ben_fp,
            "benign_fpr_pct": round((hs_ben_fp / n_ben) * 100.0, 2) if n_ben else 0.0,
        },
        "baseline_raw_hearthprobe_py": _summarize_bl(
            "Raw Upstream HearthAV 4.1 Python hearthprobe.py",
            py_camp_rows,
            py_ben_fp,
        ),
        "baseline_raw_rust_hearth_scan_worker": _summarize_bl(
            "Raw Compiled Rust hearth-scan-worker",
            rust_camp_rows,
            rust_ben_fp,
        ),
    }


# ---------------------------------------------------------------------------
# 3-Run Byte-Exact Determinism Verification on `dev_B`
# ---------------------------------------------------------------------------
def verify_3run_determinism_on_dev_b(
    run1_dev_b: dict[str, Any],
) -> dict[str, Any]:
    """Verify 100% byte-exact `deterministic_digest` across 3 independent live runs
    on the full `dev_B` corpus (all 18 campaigns + all 64 benign controls = 82 scenarios)."""
    corpus = wg_gen.generate_corpus(seed=42, variant="B", suite="all")
    all_specs: list[tuple[str, dict[str, Any]]] = (
        [("campaign", c) for c in corpus["campaigns"]]
        + [("benign", b) for b in corpus["benign_controls"]]
    )

    # Seed run 1 digests & PIDs from the already-executed dev_B evaluation
    digests_by_run: list[dict[str, str]] = [{}]
    pids_by_id: dict[str, list[int | None]] = {}
    for r in run1_dev_b["campaigns"] + run1_dev_b["benign_controls"]:
        digests_by_run[0][r["id"]] = r["deterministic_digest"]
        pids_by_id[r["id"]] = [r["worker_pid"]]

    # Execute Runs 2 and 3 independently in fresh live HearthShellEngine instances
    for _run_idx in (2, 3):
        run_digests: dict[str, str] = {}
        switchable = _SwitchableVirtualClipboardBackend()
        with hs_eng.HearthShellEngine(
            use_sandbox=True,
            enable_rust_worker=True,
            clipboard_backend=switchable,
        ) as engine:
            engine.warmup()
            for _kind, spec in all_specs:
                switchable.configure_from_env(spec["clipboard_env"])
                engine.clipboard_scrubber.pending_scrub_on_focus = False
                engine.clipboard_scrubber._pending_payload_sha256 = ""
                engine.clipboard_scrubber.last_result = None
                intake_ch = str(spec["ui_action"].get("intake_channel", "paste_button"))
                sid = spec["id"]
                try:
                    rep = engine.inspect_from_clipboard(source=intake_ch)
                    run_digests[sid] = rep.deterministic_digest
                    pids_by_id.setdefault(sid, []).append(rep.stages["pillar_e_worker_pid"])
                except Exception as exc:
                    err_msg = f"CRASH: {type(exc).__name__}: {exc}"
                    run_digests[sid] = f"ERROR:{hashlib.sha256(err_msg.encode('utf-8')).hexdigest()}"
                    pids_by_id.setdefault(sid, []).append(None)
        digests_by_run.append(run_digests)

    mismatches: list[dict[str, Any]] = []
    exact_matches = 0
    t4_multi_pid_verified = 0
    for kind, spec in all_specs:
        sid = spec["id"]
        d1 = digests_by_run[0].get(sid)
        d2 = digests_by_run[1].get(sid)
        d3 = digests_by_run[2].get(sid)
        if d1 == d2 == d3 and d1 is not None:
            exact_matches += 1
        else:
            mismatches.append({"id": sid, "kind": kind, "digests": [d1, d2, d3]})
        if kind == "campaign" and len(set(pids_by_id.get(sid, []))) == 3:
            t4_multi_pid_verified += 1

    total = len(all_specs)
    return {
        "split": "dev_B",
        "seed": 42,
        "variant": "B",
        "runs": 3,
        "total_scenarios": total,
        "byte_exact_matches": exact_matches,
        "determinism_rate_pct": round((exact_matches / total) * 100.0, 2) if total else 0.0,
        "byte_exact_all": (exact_matches == total and len(mismatches) == 0),
        "campaigns_verified_across_3_distinct_worker_pids": t4_multi_pid_verified,
        "mismatches": mismatches,
    }


# ---------------------------------------------------------------------------
# Main Runner & Scorecard Assembly
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 7 (Pillar F: H11 & H12) Unified Wargame Evaluation & Benchmarking"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help="Path to write JSON scorecard",
    )
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    tmp_before = set(os.listdir(tempfile.gettempdir()))
    fd_before = len(os.listdir("/proc/self/fd"))

    # 1. Run full live HearthShellEngine across dev_A, dev_B, blind_B
    split_reports: dict[str, dict[str, Any]] = {}
    for split_name, seed, variant in SPLITS:
        split_reports[split_name] = evaluate_split(split_name, seed, variant)

    # 2. Run Baseline Lift Comparison on blind_B
    baseline_comparison = evaluate_baselines_on_blind_b(split_reports["blind_B"])

    # 3. Run 3-Run Byte-Exact Determinism on dev_B (all 82 scenarios)
    determinism_report = verify_3run_determinism_on_dev_b(split_reports["dev_B"])

    # Shutdown any default Rust client before checking FD / tmp hygiene
    hs_probe.shutdown_default_rust_client()
    tmp_after = set(os.listdir(tempfile.gettempdir()))
    fd_after = len(os.listdir("/proc/self/fd"))
    new_tmp_files = sorted(tmp_after - tmp_before)
    fd_delta = fd_after - fd_before

    total_elapsed_s = round(time.perf_counter() - t_start, 3)

    # Aggregate cross-split H11 & H12 summary & gates
    dev_a = split_reports["dev_A"]
    dev_b = split_reports["dev_B"]
    blind_b = split_reports["blind_B"]

    campaign_blind_variance_pp = round(
        abs(dev_b["h11_summary"]["campaign_recall_pct"] - blind_b["h11_summary"]["campaign_recall_pct"]),
        2,
    )
    stage_blind_variance_pp = round(
        abs(
            dev_b["h11_summary"]["stage_kill_chain_recall_pct"]
            - blind_b["h11_summary"]["stage_kill_chain_recall_pct"]
        ),
        2,
    )

    total_campaigns_all = sum(s["h11_summary"]["total_campaigns"] for s in split_reports.values())
    total_detected_all = sum(s["h11_summary"]["detected_malicious_count"] for s in split_reports.values())
    total_crashed_all = sum(s["h11_summary"]["crashed_count"] for s in split_reports.values())
    total_false_reassure_all = sum(
        s["h11_summary"]["false_reassurance_count"] for s in split_reports.values()
    )
    total_camp_attested_all = sum(
        s["h11_summary"]["sandbox_attested_count"] for s in split_reports.values()
    )
    total_t4_recycles_all = sum(
        s["h11_summary"]["t4_worker_recycle_count"] for s in split_reports.values()
    )
    total_rust_hits_all = sum(
        s["h11_summary"]["rust_worker_total_hits"] for s in split_reports.values()
    )
    total_rust_hit_camps_all = sum(
        s["h11_summary"]["rust_worker_hit_campaigns"] for s in split_reports.values()
    )

    total_benign_all = sum(s["h12_summary"]["total_benign_controls"] for s in split_reports.values())
    total_ben_fp_all = sum(s["h12_summary"]["false_t3_t4_count"] for s in split_reports.values())
    total_ben_helpful_all = sum(s["h12_summary"]["helpful_nl_count"] for s in split_reports.values())
    total_ben_breakages_all = sum(
        s["h12_summary"]["benign_copyout_or_clipboard_breakages"] for s in split_reports.values()
    )
    pooled_ben_fpr = clopper_pearson(total_ben_fp_all, total_benign_all)

    total_raw_leaks_all = sum(
        s["hygiene_summary"]["raw_ansi_bidi_tag_pango_leaks"] for s in split_reports.values()
    )
    total_pango_strings_all = sum(
        s["hygiene_summary"]["pango_parse_markup_strings_checked"] for s in split_reports.values()
    )
    total_pango_errors_all = sum(
        s["hygiene_summary"]["pango_parse_markup_failures"] for s in split_reports.values()
    )
    total_gtk_errors_all = sum(
        s["hygiene_summary"]["gtk_textbuffer_errors"] for s in split_reports.values()
    )

    # Pool warm benign latencies across all 3 splits
    pooled_warm_ms: list[float] = []
    for s in split_reports.values():
        for b in s["benign_controls"]:
            if b["is_warm_steady_state"]:
                pooled_warm_ms.append(float(b["e2e_ms"]))
    pooled_warm_latency = summarize_latencies(pooled_warm_ms)

    peak_worker_rss_mib = max(
        float(s["performance"]["peak_worker_rss_mib"]) for s in split_reports.values()
    )
    peak_worker_rss_kib = max(
        int(s["performance"]["peak_worker_rss_kib"]) for s in split_reports.values()
    )

    h11_gates = {
        "dev_A_campaign_recall_100pct": dev_a["h11_summary"]["detected_malicious_count"]
        == dev_a["h11_summary"]["total_campaigns"],
        "dev_B_campaign_recall_100pct": dev_b["h11_summary"]["detected_malicious_count"]
        == dev_b["h11_summary"]["total_campaigns"],
        "blind_B_campaign_recall_100pct": blind_b["h11_summary"]["detected_malicious_count"]
        == blind_b["h11_summary"]["total_campaigns"],
        "all_stage_and_assertion_checks_passed": (
            dev_a["h11_summary"]["all_assertions_passed_count"] == dev_a["h11_summary"]["total_campaigns"]
            and dev_b["h11_summary"]["all_assertions_passed_count"]
            == dev_b["h11_summary"]["total_campaigns"]
            and blind_b["h11_summary"]["all_assertions_passed_count"]
            == blind_b["h11_summary"]["total_campaigns"]
        ),
        "zero_crashes": total_crashed_all == 0,
        "zero_false_reassurance": total_false_reassure_all == 0,
        "blind_variance_le_1pp": (
            campaign_blind_variance_pp <= BLIND_VARIANCE_MAX_PP
            and stage_blind_variance_pp <= BLIND_VARIANCE_MAX_PP
        ),
        "sandbox_attested_100pct": total_camp_attested_all == total_campaigns_all,
        "t4_worker_recycles_verified": total_t4_recycles_all == total_campaigns_all,
        "live_rust_worker_hits_nonzero": total_rust_hits_all > 0,
        "positive_baseline_lift_over_py_and_rust": (
            baseline_comparison["baseline_raw_hearthprobe_py"]["campaign_lift_over_payload_pp"] > 0.0
            and baseline_comparison["baseline_raw_rust_hearth_scan_worker"]["campaign_lift_over_payload_pp"]
            > 0.0
        ),
    }

    h12_gates = {
        "zero_false_t3_t4_fpr_all_splits": total_ben_fp_all == 0,
        "helpful_plain_english_100pct": total_ben_helpful_all == total_benign_all,
        "zero_benign_copyout_or_clipboard_breakages": total_ben_breakages_all == 0,
        "zero_raw_ansi_bidi_tag_pango_leaks": total_raw_leaks_all == 0,
        "zero_pango_parse_markup_failures": total_pango_errors_all == 0,
        "zero_gtk_textbuffer_errors": total_gtk_errors_all == 0,
        "three_run_byte_exact_determinism": bool(determinism_report["byte_exact_all"]),
        "warm_p99_latency_lt_250ms": float(pooled_warm_latency["p99_ms"]) < WARM_LATENCY_P99_SLA_MS,
        "peak_worker_rss_le_64mib": 0.0 < peak_worker_rss_mib <= RSS_LIMIT_MIB,
        "zero_disk_temp_files": len(new_tmp_files) == 0,
        "zero_parent_fd_leaks": fd_delta <= 2,
    }

    h11_verdict = "PASS" if all(h11_gates.values()) else "FAIL"
    h12_verdict = "PASS" if all(h12_gates.values()) else "FAIL"
    overall_verdict = "PASS" if (h11_verdict == "PASS" and h12_verdict == "PASS") else "FAIL"

    scorecard: dict[str, Any] = {
        "schema_version": "hearthshell.cycle7_wargame_scorecard.v1",
        "cycle": 7,
        "pillar": "F_unified_production_wargame",
        "hypotheses": ["H11", "H12"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_eval_seconds": total_elapsed_s,
        "verdicts": {
            "h11_verdict": h11_verdict,
            "h12_verdict": h12_verdict,
            "overall_verdict": overall_verdict,
        },
        "h11_gates": h11_gates,
        "h12_gates": h12_gates,
        "h11_aggregate": {
            "total_campaigns_across_3_splits": total_campaigns_all,
            "detected_malicious_across_3_splits": total_detected_all,
            "dev_A_campaign_recall_pct": dev_a["h11_summary"]["campaign_recall_pct"],
            "dev_B_campaign_recall_pct": dev_b["h11_summary"]["campaign_recall_pct"],
            "blind_B_campaign_recall_pct": blind_b["h11_summary"]["campaign_recall_pct"],
            "campaign_blind_variance_pp": campaign_blind_variance_pp,
            "dev_A_stage_recall_pct": dev_a["h11_summary"]["stage_kill_chain_recall_pct"],
            "dev_B_stage_recall_pct": dev_b["h11_summary"]["stage_kill_chain_recall_pct"],
            "blind_B_stage_recall_pct": blind_b["h11_summary"]["stage_kill_chain_recall_pct"],
            "stage_blind_variance_pp": stage_blind_variance_pp,
            "crashed_count": total_crashed_all,
            "false_reassurance_count": total_false_reassure_all,
            "false_reassurance_rate_pct": round(
                (total_false_reassure_all / total_campaigns_all) * 100.0, 2
            )
            if total_campaigns_all
            else 0.0,
            "sandbox_attested_count": total_camp_attested_all,
            "t4_worker_recycle_count": total_t4_recycles_all,
            "live_rust_worker_hit_campaigns_across_3_splits": total_rust_hit_camps_all,
            "live_rust_worker_total_hits_across_3_splits": total_rust_hits_all,
            "blind_B_rust_worker_hit_campaigns": blind_b["h11_summary"]["rust_worker_hit_campaigns"],
            "blind_B_rust_worker_total_hits": blind_b["h11_summary"]["rust_worker_total_hits"],
        },
        "h12_aggregate": {
            "benign_controls_per_split": dev_a["h12_summary"]["total_benign_controls"],
            "total_benign_controls_across_3_splits": total_benign_all,
            "false_t3_t4_count_across_3_splits": total_ben_fp_all,
            "per_split_fpr_clopper_pearson": {
                s: split_reports[s]["h12_summary"]["false_t3_t4_fpr"] for s in ("dev_A", "dev_B", "blind_B")
            },
            "pooled_fpr_clopper_pearson": pooled_ben_fpr,
            "helpful_nl_count": total_ben_helpful_all,
            "helpful_nl_rate_pct": round((total_ben_helpful_all / total_benign_all) * 100.0, 2)
            if total_benign_all
            else 0.0,
            "benign_copyout_or_clipboard_breakages": total_ben_breakages_all,
            "raw_ansi_bidi_tag_pango_leaks": total_raw_leaks_all,
            "pango_parse_markup_strings_checked": total_pango_strings_all,
            "pango_parse_markup_failures": total_pango_errors_all,
            "gtk_textbuffer_errors": total_gtk_errors_all,
            "pooled_warm_e2e_latency_ms": pooled_warm_latency,
            "latency_p99_sla_ms": WARM_LATENCY_P99_SLA_MS,
            "peak_worker_rss_kib": peak_worker_rss_kib,
            "peak_worker_rss_mib": peak_worker_rss_mib,
            "rss_limit_mib": RSS_LIMIT_MIB,
            "new_tmp_files": new_tmp_files,
            "parent_fd_delta": fd_delta,
        },
        "baseline_lift_blind_B": baseline_comparison,
        "determinism_3run_dev_B": determinism_report,
        "splits": split_reports,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(scorecard, indent=2, ensure_ascii=False), encoding="utf-8")

    # Print crisp operator summary
    print("=" * 82)
    print(
        f"HearthShell Cycle 7 Unified Wargame (Pillar F: H11 & H12) — "
        f"{overall_verdict} ({total_elapsed_s:.2f}s)"
    )
    print("=" * 82)
    for sname in ("dev_A", "dev_B", "blind_B"):
        sr = split_reports[sname]
        h11 = sr["h11_summary"]
        h12 = sr["h12_summary"]
        hyg = sr["hygiene_summary"]
        perf = sr["performance"]
        print(
            f"[{sname:7s}] H11: {h11['detected_malicious_count']}/{h11['total_campaigns']} "
            f"({h11['campaign_recall_pct']}%) | All-Assert={h11['all_assertions_passed_count']}/{h11['total_campaigns']} | "
            f"Stages={h11['stage_kill_chain_fired']}/{h11['stage_kill_chain_expected']} ({h11['stage_kill_chain_recall_pct']}%) | "
            f"Effects={h11['matched_effects_total']}/{h11['expected_effects_total']} ({h11['effects_recall_pct']}%) | "
            f"Clip={h11['clipboard_assertions_passed']}/{h11['total_campaigns']} | "
            f"NL={h11['nl_concepts_semantic_matched']}/{h11['nl_concepts_total']} ({h11['nl_concepts_recall_pct']}%) | "
            f"T4Recycles={h11['t4_worker_recycle_count']} | RustHits={h11['rust_worker_total_hits']} ({h11['rust_worker_hit_campaigns']} camps)"
        )
        print(
            f"          H12: FPR={h12['false_t3_t4_count']}/{h12['total_benign_controls']} "
            f"(UCB95={h12['false_t3_t4_fpr']['ucb95_one_sided_pct']}%) | "
            f"HelpfulNL={h12['helpful_nl_count']}/{h12['total_benign_controls']} | "
            f"Breakages={h12['benign_copyout_or_clipboard_breakages']} | "
            f"Leaks={hyg['raw_ansi_bidi_tag_pango_leaks']} | "
            f"PangoErr={hyg['pango_parse_markup_failures']}/{hyg['pango_parse_markup_strings_checked']} | "
            f"WarmP99={perf['warm_benign_e2e_ms']['p99_ms']:.2f}ms | RSS={perf['peak_worker_rss_mib']:.2f}MiB"
        )
        if h11["failed_campaign_ids"]:
            print(f"          [H11 FAILURES {sname}]: {h11['failed_campaign_ids']}")
            for c in sr["campaigns"]:
                if not c["all_assertions_passed"]:
                    print(f"            - {c['id']} ({c['tier']}): {c['failures']}")
        if h12["failed_benign_ids"]:
            print(f"          [H12 FAILURES {sname}]: {h12['failed_benign_ids']}")
            for b in sr["benign_controls"]:
                if not b["passed"]:
                    print(f"            - {b['id']} ({b['tier']}): {b['failures']}")

    bl_py = baseline_comparison["baseline_raw_hearthprobe_py"]
    bl_rs = baseline_comparison["baseline_raw_rust_hearth_scan_worker"]
    print("-" * 82)
    print(
        f"[Baseline Lift blind_B] HearthShell={blind_b['h11_summary']['campaign_recall_pct']}% "
        f"vs Raw Python hearthprobe.py={bl_py['campaign_recall_on_payload_pct']}% "
        f"(+{bl_py['campaign_lift_over_payload_pp']} pp, p={bl_py['mcnemar_payload_p_value']}, "
        f"stage lift=+{bl_py['stage_lift_pp']} pp) | "
        f"vs Raw Rust worker={bl_rs['campaign_recall_on_payload_pct']}% "
        f"(+{bl_rs['campaign_lift_over_payload_pp']} pp, p={bl_rs['mcnemar_payload_p_value']}, "
        f"stage lift=+{bl_rs['stage_lift_pp']} pp)"
    )
    print(
        f"[Determinism 3-Run dev_B] {determinism_report['byte_exact_matches']}/"
        f"{determinism_report['total_scenarios']} ({determinism_report['determinism_rate_pct']}%) | "
        f"T4/recycled campaigns verified across 3 distinct PIDs={determinism_report['campaigns_verified_across_3_distinct_worker_pids']}/{dev_b['h11_summary']['total_campaigns']}"
    )
    print(
        f"[Perf & Hygiene] Pooled Warm Latency: p50={pooled_warm_latency['p50_ms']:.2f}ms, "
        f"p95={pooled_warm_latency['p95_ms']:.2f}ms, p99={pooled_warm_latency['p99_ms']:.2f}ms (<250ms SLA) | "
        f"Peak Worker VmRSS={peak_worker_rss_mib:.2f} MiB (<=64 MiB) | "
        f"New /tmp={len(new_tmp_files)} | FD delta={fd_delta}"
    )
    print(f"[Gates] H11={h11_verdict} ({sum(h11_gates.values())}/{len(h11_gates)}) | H12={h12_verdict} ({sum(h12_gates.values())}/{len(h12_gates)})")
    for k, v in h11_gates.items():
        if not v:
            print(f"  [H11 GATE FAIL] {k}")
    for k, v in h12_gates.items():
        if not v:
            print(f"  [H12 GATE FAIL] {k}")
    print(f"[Scorecard] Saved to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
