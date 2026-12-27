#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic, SHA-256-deduplicated canonical corpus builder for LunaTUI v1 (Session 15).

Generates `research/luna_tui_installer_v1/corpus/luna_tui_corpus.json` containing:
- 14-terminal fake-PTY probe matrix + degradation + hostile/truncated/malformed replies
- 30-tick synthetic build stream workload (`apt`/`cargo`/`rescue`) at 120x36 and 100x30
- Aesthetic & Accessibility cases (verbatim LUNA tokens, WCAG >= 5.05:1 pairs, safety roles,
  Bliss 120x36 benchmark config, Bayer T2 gradient samples)
- 25 responsive viewport sizes (15x2..240x80 across 5 breakpoints) + SIGWINCH burst config
- Interaction & Power cases (focus ring, SGR 1006 mouse events, 1,000 DC hover sweeps,
  armed P1+ typed challenge preservation)
- Compatibility tier & degradation matrix (T4..T0, TERM=linux, tmux/screen, NO_COLOR, etc.)
- Security & Trojan Source cases (C0/C1, OSC 52, DCS/APC/PM, Bidi, Zalgo, wide CJK,
  env -i allowlist, SO_PEERCRED session contract, LIFO crash teardown)

All fixtures are 100% synthetic, deterministic, and offline (RFC 2606 *.example).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
OUTPUT_PATH = CORPUS_DIR / "luna_tui_corpus.json"

# Verbatim LUNA tokens copied from HearthAV/src/desktop_ui/desktop_themes.py.
LUNA_THEME_TOKENS = {
    "paper": "#ece9d8",
    "ink": "#122349",
    "muted": "#36486b",
    "edge": "#59749f",
    "hover": "#e0ecff",
    "focus": "#0a389d",
    "primary": "#064cca",
    "on_primary": "#ffffff",
    "display": "#0a2661",
    "light": "#d1efff",
    "safe_ink": "#205838",
    "safe_bg": "#edf6eb",
    "caution_ink": "#783b05",
    "caution_bg": "#fff2d9",
    "danger_ink": "#911931",
    "danger_bg": "#ffe8ec",
    "titlebar_mid": "#0648cf",
    "titlebar_dark": "#0637a7",
    "titlebar_top": "#2368dd",
    "side_top": "#ecf3ff",
    "side_bottom": "#c6d8fc",
    "side_caption_bg": "#d4e3ff",
    "side_caption_ink": "#174187",
    "side_button_ink": "#184095",
    "border_cobalt": "#134bc9",
    "action_mid": "#16620f",
    "action_upper": "#237419",
    "action_border": "#155512",
    "danger_button": "#992b20",
    "taskbar_top": "#225bd0",
    "taskbar_mid": "#0d44a8",
    "taskbar_dark": "#09318d",
    "progress_trough": "#fbfcf7",
    "progress_chunk": "#338528",
    "hover_ring": "#ffb33f",
    "log_bg": "#0a2661",
    "log_fg": "#ffffff",
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_item(category: str, item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    body = {"category": category, "id": item_id, "payload": payload}
    digest = _sha256_text(_canonical_json(body))
    return {"id": item_id, "category": category, "sha256": digest, "payload": payload}


def _build_probe_items() -> list[dict[str, Any]]:
    """Build 14-terminal fake-PTY matrix + degradation + hostile/truncated/malformed replies."""
    items: list[dict[str, Any]] = []

    def p_seq(xtver: str, *, sync: str = "1", sgr: str = "1", focus: str = "1",
              cell_px: tuple[int, int] = (16, 8), win_cells: tuple[int, int] = (36, 120),
              screen_cells: tuple[int, int] = (67, 240), kitty: bool = False,
              da1: str = "62;22") -> str:
        parts = [f"\x1b[?2026;{sync}$y"]
        if xtver:
            parts.append(f"\x1bP>|{xtver}\x1b\\")
        if cell_px:
            parts.append(f"\x1b[6;{cell_px[0]};{cell_px[1]}t")
        if win_cells:
            parts.append(f"\x1b[8;{win_cells[0]};{win_cells[1]}t")
        if screen_cells:
            parts.append(f"\x1b[9;{screen_cells[0]};{screen_cells[1]}t")
        parts.append(f"\x1b[?1006;{sgr}$y")
        parts.append(f"\x1b[?1004;{focus}$y")
        if kitty:
            parts.append("\x1b_Gi=31;OK\x1b\\")
        parts.append(f"\x1b[?{da1}c")
        return "".join(parts)

    terminals = [
        {
            "id": "probe_ghostty_1_2",
            "label": "Ghostty 1.2",
            "env": {"TERM": "xterm-ghostty", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("ghostty 1.2.0", sync="1", sgr="1", focus="1", kitty=True, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "ghostty",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": True,
                "sextants_ok": True,
                "kitty_graphics": True,
                "can_resize_window": True,
                "render_tier": "T4",
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_kitty_0_39",
            "label": "Kitty 0.39",
            "env": {"TERM": "xterm-kitty", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("kitty(0.39.1)", sync="1", sgr="1", focus="1", kitty=True, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "kitty",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": True,
                "sextants_ok": True,
                "kitty_graphics": True,
                "can_resize_window": True,
                "render_tier": "T4",
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_wezterm",
            "label": "WezTerm",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("WezTerm 20240203-110809-5046fc22", sync="1", sgr="1", focus="1", kitty=False, da1="65;4;6;18;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "wezterm",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": True,
                "sextants_ok": True,
                "kitty_graphics": False,
                "sixel_graphics": True,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_foot_1_18",
            "label": "Foot 1.18",
            "env": {"TERM": "foot", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("foot(1.18.1)", sync="1", sgr="1", focus="1", kitty=False, da1="62;4;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "foot",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": False,
                "sextants_ok": True,
                "sixel_graphics": True,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_alacritty_0_14",
            "label": "Alacritty 0.14",
            "env": {"TERM": "alacritty", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("alacritty 0.14.0", sync="1", sgr="1", focus="1", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "alacritty",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": False,
                "sextants_ok": True,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_konsole_24",
            "label": "Konsole 24",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("Konsole 24.08.2", sync="1", sgr="1", focus="1", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "konsole",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": True,
                "sextants_ok": False,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_ptyxis_vte_7900",
            "label": "Ptyxis / VTE 7900",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("VTE(7900)", sync="1", sgr="1", focus="1", kitty=False, da1="65;1;9;18;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "vte",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": True,
                "sextants_ok": False,
                "can_resize_window": False,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_gnome_terminal_vte_7600",
            "label": "GNOME Terminal / VTE 7600",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("VTE(7600)", sync="1", sgr="1", focus="1", kitty=False, da1="65;1;9;18;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "vte",
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "osc94_progress": False,
                "sextants_ok": False,
                "can_resize_window": False,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_cosmic_term",
            "label": "COSMIC Terminal",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("cosmic-term 1.0.0", sync="1", sgr="1", focus="1", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "color_tier": "truecolor",
                "unicode_ok": True,
                "sync_output": True,
                "sgr_mouse": True,
                "focus_events": True,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_xterm_no_winops",
            "label": "XTerm allowWindowOps: false",
            "env": {"TERM": "xterm-256color", "COLORTERM": ""},
            "is_tty": True,
            "raw_reply": p_seq("XTerm(388)", sync="2", sgr="1", focus="1", win_cells=(0, 0), screen_cells=(0, 0), kitty=False, da1="64;1;2;6;9;15;18;21;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "xterm",
                "color_tier": "256color",
                "unicode_ok": True,
                "sync_output": False,
                "sgr_mouse": True,
                "focus_events": True,
                "can_resize_window": False,
                "in_tmux": False,
                "in_screen": False,
            },
        },
        {
            "id": "probe_tmux_3_7",
            "label": "tmux 3.7",
            "env": {"TERM": "tmux-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("tmux 3.7", sync="1", sgr="1", focus="1", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "in_tmux": True,
                "in_screen": False,
                "sync_output": True,
                "sgr_mouse": True,
                "can_resize_window": False,
            },
        },
        {
            "id": "probe_tmux_3_4",
            "label": "tmux 3.4",
            "env": {"TERM": "tmux-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("tmux 3.4", sync="0", sgr="1", focus="1", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "in_tmux": True,
                "in_screen": False,
                "sync_output": False,
                "sgr_mouse": True,
                "can_resize_window": False,
            },
        },
        {
            "id": "probe_gnu_screen",
            "label": "GNU Screen",
            "env": {"TERM": "screen-256color", "COLORTERM": ""},
            "is_tty": True,
            "raw_reply": p_seq("screen 4.09.01", sync="0", sgr="0", focus="0", kitty=False, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "in_screen": True,
                "in_tmux": False,
                "sync_output": False,
                "color_tier": "256color",
                "can_resize_window": False,
            },
        },
        {
            "id": "probe_linux_vt",
            "label": "Linux VT (TERM=linux)",
            "env": {"TERM": "linux", "COLORTERM": ""},
            "is_tty": True,
            "raw_reply": "",
            "expected": {
                "skip_probe": True,
                "color_tier": "16color",
                "unicode_ok": False,
                "sync_output": False,
                "can_resize_window": False,
                "in_tmux": False,
                "in_screen": False,
                "render_tier": "T1",
            },
        },
    ]

    degradation = [
        {
            "id": "probe_dumb",
            "label": "TERM=dumb",
            "env": {"TERM": "dumb", "COLORTERM": ""},
            "is_tty": True,
            "raw_reply": "",
            "expected": {
                "skip_probe": True,
                "color_tier": "none",
                "unicode_ok": False,
                "interactive": False,
                "render_tier": "T0",
            },
        },
        {
            "id": "probe_no_color",
            "label": "NO_COLOR=1",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"},
            "is_tty": True,
            "raw_reply": "",
            "expected": {
                "skip_probe": True,
                "color_tier": "none",
                "render_tier": "T0",
            },
        },
        {
            "id": "probe_lc_all_c",
            "label": "LC_ALL=C",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LC_ALL": "C"},
            "is_tty": True,
            "raw_reply": p_seq("ghostty 1.2.0", sync="1", sgr="1", focus="1", kitty=False),
            "expected": {
                "skip_probe": False,
                "unicode_ok": False,
                "color_tier": "truecolor",
            },
        },
        {
            "id": "probe_non_tty",
            "label": "non-TTY stdout",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": False,
            "raw_reply": "",
            "expected": {
                "skip_probe": True,
                "interactive": False,
                "color_tier": "none",
                "render_tier": "T0",
            },
        },
    ]

    hostile = [
        {
            "id": "probe_hostile_flood_gt_4096",
            "label": "Hostile >4096 B flood",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": ("A" * 5200) + "\x1bP>|ghostty 1.2.0\x1b\\\x1b[?62c",
            "hostile": True,
            "max_parse_bytes": 4096,
            "expected": {
                "must_not_crash": True,
                "leaked_bytes": 0,
                "bounded_parse": True,
                "must_not_trust_after_cap": True,
            },
        },
        {
            "id": "probe_hostile_xtversion_escape_injection",
            "label": "Bogus escape injection in XTVERSION",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": "\x1bP>|evil\x1b[31m\x1b]52;c;AAAA\x07\x9b2Jghostty 1.2.0\x1b\\\x1b[?2026;1$y\x1b[?62c",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "no_escape_in_fields": True,
                "leaked_bytes": 0,
                "emulator_not": "ghostty",
            },
        },
        {
            "id": "probe_hostile_truncated_no_da1",
            "label": "Truncated probe reply without DA1",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": "\x1b[?2026;1$y\x1bP>|kitty(0.39.0",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "leaked_bytes": 0,
            },
        },
        {
            "id": "probe_hostile_empty_eof",
            "label": "Empty probe reply / immediate EOF",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": "",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "sync_output": False,
                "kitty_graphics": False,
                "leaked_bytes": 0,
            },
        },
        {
            "id": "probe_hostile_malformed_csi_params",
            "label": "Malformed oversized CSI numbers",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": "\x1b[?2026;999$y\x1b[8;999999999;999999999t\x1b[6;0;0t\x1b[?62c",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "sync_output": False,
                "sane_cell_dims": True,
                "leaked_bytes": 0,
            },
        },
        {
            "id": "probe_hostile_oversized_xtversion",
            "label": "Oversized XTVERSION payload (>256 chars)",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": "\x1bP>|" + ("X" * 600) + "\x1b\\\x1b[?62c",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "no_escape_in_fields": True,
                "max_version_len": 64,
            },
        },
        {
            "id": "probe_hostile_binary_noise",
            "label": "Non-UTF-8 binary noise before DA1",
            "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply_hex": "fffe00071b9b33316d00ff1b5b3f363263",
            "hostile": True,
            "expected": {
                "must_not_crash": True,
                "no_escape_in_fields": True,
                "leaked_bytes": 0,
            },
        },
        {
            "id": "probe_env_quarantine_stripped",
            "label": "env -i quarantine (TERM_PROGRAM/VTE_VERSION/TMUX/KITTY_WINDOW_ID stripped)",
            "env": {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            "is_tty": True,
            "raw_reply": p_seq("ghostty 1.2.0", sync="1", sgr="1", focus="1", kitty=True, da1="62;22"),
            "expected": {
                "skip_probe": False,
                "emulator": "ghostty",
                "sync_output": True,
                "kitty_graphics": True,
                "osc94_progress": True,
                "sextants_ok": True,
                "render_tier": "T4",
            },
        },
    ]

    for entry in terminals + degradation + hostile:
        items.append(_make_item("probe", entry["id"], entry))
    return items


def _make_sample_state(step_idx: int, pct: int, headline: str, activity: list[str], mode: str = "install") -> dict[str, Any]:
    steps = [
        {"title": "System checks", "status": "ok", "detail": "Pop!_OS 24.04", "elapsed": "00:02"},
        {"title": "Install packages", "status": "running" if step_idx == 1 else ("ok" if step_idx > 1 else "pending"), "detail": "apt", "elapsed": "00:11" if step_idx >= 1 else ""},
        {"title": "Compile Rust/eBPF core", "status": "running" if step_idx == 2 else ("ok" if step_idx > 2 else "pending"), "detail": "cargo", "elapsed": "00:24" if step_idx >= 2 else ""},
        {"title": "Build Rescue ISO", "status": "running" if step_idx == 3 else ("ok" if step_idx > 3 else "pending"), "detail": "rescue", "elapsed": "00:19" if step_idx >= 3 else ""},
        {"title": "Verify & finalize", "status": "running" if step_idx == 4 else ("ok" if step_idx > 4 else "pending"), "detail": "", "elapsed": ""},
    ]
    return {
        "mode": mode,
        "version": "v1.5.0-luna",
        "user": "tester",
        "host": "lab.example",
        "percent": pct,
        "headline": headline,
        "started_at": 1700000000.0,
        "log_path": "/home/tester/.local/state/hearthav-desktop/install.log",
        "specs": [
            {"label": "OS", "value": "Debian Test 12 (kernel 6.8)"},
            {"label": "Core", "value": "Rust + eBPF BPF LSM"},
        ],
        "steps": steps,
        "activity": activity[-4:],
        "options": [
            {"id": "unified", "label": "Unified Rust/eBPF Core", "enabled": True, "available": True, "mandatory": False, "help": "Real-time LSM and telemetry."},
            {"id": "bpf_lsm", "label": "BPF LSM Enforcement", "enabled": True, "available": True, "mandatory": False, "help": "Kernel-level launch gate."},
            {"id": "gate", "label": "HearthGate Downloads Guard", "enabled": True, "available": True, "mandatory": False, "help": "Check untrusted binaries."},
            {"id": "watch", "label": "Quiet Shield Monitor", "enabled": True, "available": True, "mandatory": False, "help": "Balanced fanotify watch."},
            {"id": "quarantine", "label": "Safe Quarantine Vault", "enabled": True, "available": True, "mandatory": False, "help": "Isolate flagged files."},
            {"id": "immune", "label": "HearthImmune Graduated Heal", "enabled": True, "available": True, "mandatory": False, "help": "Repair known tampering."},
            {"id": "offline", "label": "Offline Recovery Support", "enabled": True, "available": True, "mandatory": True, "help": "Local rescue tooling."},
            {"id": "rescue", "label": "Debian Live Rescue ISO", "enabled": True, "available": True, "mandatory": True, "help": "Saved to ~/HearthAV-Rescue/."},
        ],
    }


def _build_diff_items() -> list[dict[str, Any]]:
    """Build 30-tick synthetic build stream workload (`apt`/`cargo`/`rescue`) at 120x36 & 100x30."""
    apt_lines = [
        "Get:1 https://packages.example/debian main amd64 clamav 1.4.1 [3420 kB]",
        "Get:2 https://packages.example/debian main amd64 libbpf1 1.3.0 [156 kB]",
        "Get:3 https://packages.example/debian main amd64 clang-17 17.0.6 [41.2 MB]",
        "Get:4 https://packages.example/debian main amd64 python3-gi 3.48.2 [218 kB]",
        "Selecting previously unselected package libbpf1:amd64.",
        "Preparing to unpack .../libbpf1_1.3.0_amd64.deb ...",
        "Unpacking libbpf1:amd64 (1.3.0) ...",
        "Setting up clamav (1.4.1) ...",
        "Setting up libbpf1:amd64 (1.3.0) ...",
        "Processing triggers for libc-bin (2.39-0ubuntu8) ...",
    ]
    cargo_lines = [
        "Compiling proc-macro2 v1.0.86",
        "Compiling serde v1.0.210",
        "Compiling hearth-ipc v0.9.0",
        "Compiling hearth-policy v0.9.0",
        "Compiling hearth-bpf v0.9.0",
        "Compiling hearth-ledger v0.9.0",
        "Compiling hearth-scan v0.9.0",
        "Compiling hearth-wall v0.9.0",
        "Compiling hearth-daemon v0.9.0",
        "Finished `release` profile [optimized] target(s) in 24.18s",
    ]
    rescue_lines = [
        "[ 10%] Checking squashfs-tools and xorriso",
        "[ 20%] Staging read-only Debian Live rootfs",
        "[ 35%] Copying HearthAV offline scanner bundle",
        "[ 48%] Verifying ClamAV CVD database signatures",
        "[ 60%] Packing filesystem.squashfs (zstd)",
        "[ 72%] Building UEFI systemd-boot ESP image",
        "[ 81%] Generating El Torito hybrid ISO header",
        "[ 90%] Computing SHA-256 manifest for rescue ISO",
        "[ 96%] Verifying HearthAV-Rescue-amd64.iso integrity",
        "[100%] Saved verified rescue ISO to ~/HearthAV-Rescue/",
    ]

    ticks: list[dict[str, Any]] = []
    history: list[str] = []
    for i, line in enumerate(apt_lines):
        history.append(line)
        pct = 10 + i * 2
        ticks.append({
            "tick": len(ticks),
            "phase": "apt",
            "state": _make_sample_state(1, pct, f"Installing packages ({i + 1}/10)", list(history)),
        })
    for i, line in enumerate(cargo_lines):
        history.append(line)
        pct = 32 + i * 3
        ticks.append({
            "tick": len(ticks),
            "phase": "cargo",
            "state": _make_sample_state(2, pct, f"Compiling unified core ({i + 1}/10)", list(history)),
        })
    for i, line in enumerate(rescue_lines):
        history.append(line)
        pct = 64 + i * 3
        ticks.append({
            "tick": len(ticks),
            "phase": "rescue",
            "state": _make_sample_state(3, pct, f"Building Rescue ISO ({i + 1}/10)", list(history)),
        })

    items: list[dict[str, Any]] = []
    for cols, rows in ((120, 36), (100, 30)):
        items.append(_make_item("diff", f"diff_stream_30t_{cols}x{rows}_sync", {
            "cols": cols,
            "rows": rows,
            "sync_output": True,
            "tier": "truecolor",
            "min_byte_ratio": 5.0,
            "max_writes_per_frame": 1,
            "ticks": ticks,
        }))
        items.append(_make_item("diff", f"diff_stream_30t_{cols}x{rows}_nosync", {
            "cols": cols,
            "rows": rows,
            "sync_output": False,
            "tier": "truecolor",
            "min_byte_ratio": 5.0,
            "max_writes_per_frame": 1,
            "ticks": ticks,
        }))
    return items


def _build_aesth_items() -> list[dict[str, Any]]:
    """Build Aesthetic & Accessibility cases from verbatim desktop_themes.py LUNA tokens."""
    contrast_pairs = [
        ("ink_on_paper", LUNA_THEME_TOKENS["ink"], LUNA_THEME_TOKENS["paper"]),
        ("muted_on_paper", LUNA_THEME_TOKENS["muted"], LUNA_THEME_TOKENS["paper"]),
        ("focus_on_paper", LUNA_THEME_TOKENS["focus"], LUNA_THEME_TOKENS["paper"]),
        ("ink_on_hover", LUNA_THEME_TOKENS["ink"], LUNA_THEME_TOKENS["hover"]),
        ("ink_on_light", LUNA_THEME_TOKENS["ink"], LUNA_THEME_TOKENS["light"]),
        ("white_on_primary", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["primary"]),
        ("white_on_titlebar", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["titlebar_mid"]),
        ("white_on_titlebar_dark", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["titlebar_dark"]),
        ("white_on_display", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["display"]),
        ("light_on_log_bg", LUNA_THEME_TOKENS["light"], LUNA_THEME_TOKENS["log_bg"]),
        ("white_on_log_bg", LUNA_THEME_TOKENS["log_fg"], LUNA_THEME_TOKENS["log_bg"]),
        ("side_caption_ink_on_bg", LUNA_THEME_TOKENS["side_caption_ink"], LUNA_THEME_TOKENS["side_caption_bg"]),
        ("side_button_ink_on_side_top", LUNA_THEME_TOKENS["side_button_ink"], LUNA_THEME_TOKENS["side_top"]),
        ("side_button_ink_on_side_bottom", LUNA_THEME_TOKENS["side_button_ink"], LUNA_THEME_TOKENS["side_bottom"]),
        ("safe_ink_on_safe_bg", LUNA_THEME_TOKENS["safe_ink"], LUNA_THEME_TOKENS["safe_bg"]),
        ("caution_ink_on_caution_bg", LUNA_THEME_TOKENS["caution_ink"], LUNA_THEME_TOKENS["caution_bg"]),
        ("danger_ink_on_danger_bg", LUNA_THEME_TOKENS["danger_ink"], LUNA_THEME_TOKENS["danger_bg"]),
        ("white_on_action_mid", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["action_mid"]),
        ("white_on_action_upper", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["action_upper"]),
        ("white_on_danger_button", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["danger_button"]),
        ("white_on_taskbar_mid", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["taskbar_mid"]),
        ("white_on_taskbar_dark", LUNA_THEME_TOKENS["on_primary"], LUNA_THEME_TOKENS["taskbar_dark"]),
    ]

    items: list[dict[str, Any]] = [
        _make_item("aesth", "aesth_luna_token_parity", {
            "source_file": "HearthAV/src/desktop_ui/desktop_themes.py",
            "expected_tokens": LUNA_THEME_TOKENS,
        }),
        _make_item("aesth", "aesth_wcag_contrast_matrix", {
            "min_ratio": 5.05,
            "pairs": [{"name": n, "fg": fg, "bg": bg} for n, fg, bg in contrast_pairs],
        }),
        _make_item("aesth", "aesth_safety_semantics", {
            "roles": {
                "primary_cta": {"must_be_green": True, "must_not_be_green": False},
                "secondary": {"must_be_green": False, "must_not_be_green": True},
                "warning_recovery": {"must_be_green": False, "must_not_be_green": True},
                "uninstall": {"must_be_green": False, "must_not_be_green": True},
                "purge": {"must_be_green": False, "must_not_be_green": True},
                "danger": {"must_be_green": False, "must_not_be_green": True},
            },
        }),
        _make_item("aesth", "aesth_bliss_canvas_120x36", {
            "cols": 120,
            "rows": 36,
            "seed": 40217,
            "dither_256": False,
            "median_budget_ms": 1.2,
            "iterations": 25,
        }),
        _make_item("aesth", "aesth_bayer_t2_gradient", {
            "spread": 18,
            "samples": [
                {"name": "sky_zenith_to_horizon", "start_rgb": 0x1E5CB8, "end_rgb": 0x99C7F5, "width": 32, "height": 8},
                {"name": "meadow_shadow_to_sun", "start_rgb": 0x2F6E1E, "end_rgb": 0x7EC838, "width": 32, "height": 8},
                {"name": "luna_titlebar_band", "start_rgb": 0x2368DD, "end_rgb": 0x0637A7, "width": 32, "height": 8},
            ],
        }),
    ]
    return items


def _build_reflow_items() -> list[dict[str, Any]]:
    """Build 25 responsive viewport sizes (15x2..240x80) across all 5 breakpoints + SIGWINCH burst."""
    viewports = [
        # micro_plain
        (15, 2, "micro_plain"),
        (16, 4, "micro_plain"),
        (24, 8, "micro_plain"),
        (32, 10, "micro_plain"),
        (40, 11, "micro_plain"),
        # minimal_narrow
        (44, 14, "minimal_narrow"),
        (50, 16, "minimal_narrow"),
        (54, 14, "minimal_narrow"),
        (60, 18, "minimal_narrow"),
        (64, 20, "minimal_narrow"),
        # compact_edge
        (72, 20, "compact_edge"),
        (78, 22, "compact_edge"),
        (80, 24, "compact_edge"),
        (90, 26, "compact_edge"),
        (96, 28, "compact_edge"),
        # standard_floating
        (100, 30, "standard_floating"),
        (110, 32, "standard_floating"),
        (120, 36, "standard_floating"),
        (132, 40, "standard_floating"),
        (140, 42, "standard_floating"),
        # xl_desktop
        (160, 48, "xl_desktop"),
        (180, 52, "xl_desktop"),
        (200, 60, "xl_desktop"),
        (220, 70, "xl_desktop"),
        (240, 80, "xl_desktop"),
    ]
    items: list[dict[str, Any]] = []
    for cols, rows, expected_bp in viewports:
        items.append(_make_item("reflow", f"reflow_vp_{cols}x{rows}", {
            "cols": cols,
            "rows": rows,
            "expected_breakpoint": expected_bp,
            "cell_aspect": 2.0,
            "page_kinds": ["menu", "dashboard", "confirm"],
        }))
    items.append(_make_item("reflow", "reflow_cmd_run_sigwinch_burst", {
        "simulated_dc_draw_interval_s": 1.5,
        "burst_resizes": [[120, 36], [100, 30], [80, 24], [110, 32], [132, 40]],
        "coalesce_window_ms": 16.0,
        "p99_budget_ms": 16.0,
        "requires_sigwinch_wakeup_in_cmd_run": True,
    }))
    return items


def _build_interact_power_items() -> list[dict[str, Any]]:
    """Build keyboard, SGR 1006 mouse, DC 1,000-hover-sweep, and P1+ challenge cases."""
    items: list[dict[str, Any]] = [
        _make_item("interact", "interact_focus_ring_sequence", {
            "items": ["opt_1", "opt_2", "opt_3", "btn_install", "btn_max_all", "btn_uninstall", "btn_purge", "btn_quit"],
            "steps": [
                {"key": "Tab", "expected": "opt_2"},
                {"key": "Tab", "expected": "opt_3"},
                {"key": "Shift+Tab", "expected": "opt_2"},
                {"key": "End", "expected": "btn_quit"},
                {"key": "Home", "expected": "opt_1"},
                {"key": "Up", "expected": "btn_quit"},
                {"key": "Down", "expected": "opt_1"},
            ],
        }),
        _make_item("interact", "interact_sgr_mouse_events", {
            "cols": 120,
            "rows": 36,
            "page_kind": "menu",
            "events": [
                {"name": "checkbox_toggle", "kind": "toggle", "button": 0, "seq_template": "\x1b[<0;{x};{y}M\x1b[<0;{x};{y}m"},
                {"name": "titlebar_drag_move", "kind": "titlebar", "button": 0, "dx": 4, "dy": 2, "drag_cb": 32},
                {"name": "corner_grip_drag_resize", "kind": "resize_grip", "button": 0, "dx": 6, "dy": 3, "drag_cb": 32},
                {"name": "maximize_restore_btn", "kind": "maximize", "button": 0},
                {"name": "close_btn", "kind": "close", "button": 0},
                {"name": "scroll_wheel_up", "kind": "scroll", "cb": 64, "expected_delta": -1},
                {"name": "scroll_wheel_down", "kind": "scroll", "cb": 65, "expected_delta": 1},
            ],
        }),
        _make_item("interact", "interact_p1_challenge_preserved", {
            "action": "purge",
            "challenge": "A7K9M2",
            "expected_phrase": "PURGE A7K9M2",
            "attacker_mouse_clicks": [
                {"cb": 0, "desc": "click modal OK without typing phrase"},
                {"cb": 0, "desc": "click Install/Confirm area"},
            ],
            "must_require_typed_phrase": True,
        }),
        _make_item("power", "power_dc_1000_hover_sweeps", {
            "on_ac": False,
            "move_count": 1000,
            "expected_mouse_enable_seq": "\x1b[?1002h",
            "forbidden_mouse_enable_seq": "\x1b[?1003h",
            "max_hover_wakes": 0,
        }),
        _make_item("power", "power_idle_menu_wakeups", {
            "duration_s": 0.5,
            "expected_idle_wakes_per_hr": 0,
            "requires_sigwinch_wakeup": True,
        }),
        _make_item("power", "power_dc_sheen_and_bliss_cache", {
            "on_ac": False,
            "sheen_must_be_off_on_dc": True,
            "bliss_cache_must_reuse_on_same_size": True,
        }),
    ]
    return items


def _build_compat_items() -> list[dict[str, Any]]:
    """Build T4..T0 tier, TERM=linux, tmux/screen, NO_COLOR, --theme, and CSI 8 t matrix."""
    cases = [
        ("compat_tier_t4_kitty", {"color_tier": "truecolor", "unicode_ok": True, "interactive": True, "term": "xterm-kitty", "kitty_graphics": True, "expected_tier": "T4"}),
        ("compat_tier_t3_ghostty_sextant", {"color_tier": "truecolor", "unicode_ok": True, "interactive": True, "term": "xterm-ghostty", "sextants_ok": True, "expected_tier": "T3"}),
        ("compat_tier_t2_256color", {"color_tier": "256color", "unicode_ok": True, "interactive": True, "term": "xterm-256color", "expected_tier": "T2"}),
        ("compat_tier_t1_linux_vt_ascii", {"color_tier": "16color", "unicode_ok": False, "interactive": True, "term": "linux", "expected_tier": "T1", "strict_ascii": True}),
        ("compat_tier_t0_dumb", {"color_tier": "none", "unicode_ok": False, "interactive": False, "term": "dumb", "expected_tier": "T0"}),
        ("compat_tier_t0_no_color", {"env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"}, "is_tty": True, "expected_tier": "T0", "expected_color": "none"}),
        ("compat_tier_t0_non_tty", {"env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"}, "is_tty": False, "expected_tier": "T0", "expected_color": "none"}),
        ("compat_lc_all_c_ascii", {"env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LC_ALL": "C"}, "is_tty": True, "expected_unicode": False}),
        ("compat_force_ascii_flag", {"env": {"TERM": "xterm-256color", "COLORTERM": "truecolor"}, "is_tty": True, "force_ascii": True, "expected_unicode": False}),
        ("compat_tmux_no_csi8t", {"emulator": "tmux", "in_tmux": True, "expected_can_resize_window": False}),
        ("compat_screen_no_csi8t", {"emulator": "screen", "in_screen": True, "expected_can_resize_window": False}),
        ("compat_theme_classic_and_xp", {"themes": ["classic", "xp"], "requires_cli_theme_flag": True}),
        ("compat_outer_window_sizer_contract", {"default_enabled": False, "max_screen_ratio": 0.85, "verify_timeout_ms": 50}),
    ]
    return [_make_item("compat", cid, payload) for cid, payload in cases]


def _build_sec_zreg_items() -> list[dict[str, Any]]:
    """Build Trojan Source, wide CJK diff, env -i, SO_PEERCRED session, and LIFO teardown cases."""
    items: list[dict[str, Any]] = [
        _make_item("sec_zreg", "sec_c0_c1_escapes", {
            "inputs": [
                "ok\x1b[31mred\x1b[0m",
                "bad\x9b2Jclear",
                "reset\x1bcnow",
                "bell\x07beep\x08bs\x7fdel",
                "save\x1b7x\x1b8y",
            ],
            "forbidden_substrings": ["\x1b", "\x9b", "\x07", "\x08", "\x7f"],
        }),
        _make_item("sec_zreg", "sec_osc52_clipboard_hijack", {
            "inputs": [
                "copy\x1b]52;c;aGVhcnRoYXY=\x07done",
                "copy\x1b]52;c;aGVhcnRoYXY=\x1b\\done",
                "c1\x9d52;c;aGVhcnRoYXY=\x9cdone",
            ],
            "forbidden_substrings": ["\x1b", "\x9d", "\x9c", "\x07", "52;c;"],
        }),
        _make_item("sec_zreg", "sec_dcs_apc_pm_sos", {
            "inputs": [
                "dcs\x1bP+q544e\x1b\\end",
                "apc\x1b_Gi=1,a=d\x1b\\end",
                "pm\x1b^secret\x1b\\end",
                "sos\x1bXpayload\x1b\\end",
                "c1dcs\x90+q544e\x9cend",
                "c1apc\x9fGi=1\x9cend",
            ],
            "forbidden_substrings": ["\x1b", "\x90", "\x98", "\x9e", "\x9f", "\x9c"],
        }),
        _make_item("sec_zreg", "sec_bidi_trojan_source", {
            "inputs": [
                "file\u202etxt.exe",
                "lri\u2066admin\u2069ok",
                "rli\u2067test\u2069ok",
                "alm\u061cmark",
                "zwsp\u200bname\u200djoin",
                "filler\u3164space",
                "tag\U000e0001\U000e0041\U000e007fend",
            ],
            "forbidden_codepoints": [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x061C, 0x200B, 0x200D, 0x3164, 0xE0001, 0xE0041, 0xE007F],
        }),
        _make_item("sec_zreg", "sec_zalgo_combining_bomb", {
            "input": "A" + ("\u0301" * 50) + "B" + ("\u0308" * 40),
            "max_combining_per_base": 2,
        }),
        _make_item("sec_zreg", "sec_wide_cjk_diff_boundaries", {
            "strings": ["中文测试", "日本語パス", "한국어설치", "ＡＢＣ全角"],
            "cols": 24,
            "rows": 8,
            "requires_cellgrid_wide_trail": True,
        }),
        _make_item("sec_zreg", "sec_env_i_allowlist_intact", {
            "script": "install-hearthav.sh",
            "must_contain": ["/usr/bin/env -i", "/bin/bash -p"],
            "must_not_allow": ["TERM_PROGRAM", "VTE_VERSION", "TMUX", "KITTY_WINDOW_ID"],
        }),
        _make_item("sec_zreg", "sec_session_socket_contract", {
            "max_message_bytes": 65536,
            "required_mode_octal": "0600",
            "requires_so_peercred": True,
            "requires_reject_symlink": True,
            "commands": ["caps", "menu", "update", "run_step", "confirm", "suspend_tty", "resume_tty", "finish", "shutdown"],
        }),
        _make_item("sec_zreg", "sec_lifo_crash_teardown", {
            "required_exit_sequences": [
                "\x1b[?1049l",
                "\x1b[?25h",
                "\x1b[?1002l",
                "\x1b[?1006l",
                "\x1b[?1004l",
                "\x1b]9;4;0\x07",
            ],
            "required_signals": ["SIGTERM", "SIGHUP", "SIGINT"],
            "requires_termios_restore": True,
        }),
    ]
    return items


def build_corpus() -> dict[str, Any]:
    raw_items: list[dict[str, Any]] = []
    raw_items.extend(_build_probe_items())
    raw_items.extend(_build_diff_items())
    raw_items.extend(_build_aesth_items())
    raw_items.extend(_build_reflow_items())
    raw_items.extend(_build_interact_power_items())
    raw_items.extend(_build_compat_items())
    raw_items.extend(_build_sec_zreg_items())

    # Deduplicate deterministically by SHA-256 digest while preserving sorted order by (category, id).
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for item in raw_items:
        digest = item["sha256"]
        if digest in seen:
            continue
        seen.add(digest)
        deduped.append(item)

    deduped.sort(key=lambda x: (x["category"], x["id"]))
    counts: dict[str, int] = {}
    for item in deduped:
        counts[item["category"]] = counts.get(item["category"], 0) + 1

    corpus_sha256 = _sha256_text(_canonical_json(deduped))
    return {
        "schema_version": "1.0.0",
        "session": "luna_tui_installer_v1",
        "created_from": "build_luna_corpus.py",
        "item_count": len(deduped),
        "corpus_sha256": corpus_sha256,
        "counts_by_category": dict(sorted(counts.items())),
        "items": deduped,
    }


def main() -> int:
    corpus = build_corpus()
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        json.dumps(corpus, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {OUTPUT_PATH} ({corpus['item_count']} items, sha256={corpus['corpus_sha256']})")
    print(f"Counts: {json.dumps(corpus['counts_by_category'], sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
