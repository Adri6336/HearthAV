#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Security Audit Harness (Round 1 — Law 4) for LunaTUI v1.

Contains 48 brand-new adversarial probes across all 6 attack surfaces, with
programmatic SHA-256 disjointness verification against luna_tui_corpus.json.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
TUI_DIR = REPO_ROOT / "HearthAV" / "src" / "desktop_ui"
CORPUS_PATH = REPO_ROOT / "research" / "luna_tui_installer_v1" / "corpus" / "luna_tui_corpus.json"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"

if str(TUI_DIR) not in sys.path:
    sys.path.insert(0, str(TUI_DIR))

import installer_tui as tui  # noqa: E402
import installer_tui_compositor as comp  # noqa: E402
import installer_tui_luna as luna  # noqa: E402
import installer_tui_term as term  # noqa: E402
import installer_tui_wm as wm_mod  # noqa: E402


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _probe_sha256(surface: str, probe_id: str, payload: dict[str, Any]) -> str:
    body = {"category": surface, "id": probe_id, "payload": payload}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _make_base_caps(
    *,
    term_name: str = "xterm-256color",
    colorterm: str = "truecolor",
    color_tier: str = "truecolor",
    unicode_ok: bool = True,
    interactive: bool = True,
    emulator: str = "",
    emulator_version: str = "",
    in_tmux: bool = False,
    in_screen: bool = False,
    can_resize_window: bool = False,
    max_rows: int = 0,
    max_cols: int = 0,
) -> term.TerminalCaps:
    c = term.TerminalCaps(
        color_tier=color_tier,
        unicode_ok=unicode_ok,
        interactive=interactive,
        term=term_name,
        colorterm=colorterm,
        emulator=emulator,
        emulator_version=emulator_version,
        in_tmux=in_tmux,
        in_screen=in_screen,
        can_resize_window=can_resize_window,
        max_rows=max_rows,
        max_cols=max_cols,
    )
    return replace(c, render_tier=term.resolve_render_tier(c))


def _rich_view(mode: str = "menu") -> dict[str, Any]:
    return {
        "mode": mode,
        "version": "1.5.0-rt1",
        "percent": 42,
        "headline": "Red-Team Audit \u2500 H\u00e9llo \u2713 \u202e\x1b]52;c;AAAA\x07",
        "started_at": time.time() - 65,
        "focused_id": "unified",
        "scroll_offset": 0,
        "steps": [
            {"title": "Check \u202eenv", "status": "ok", "elapsed": "00:01"},
            {"title": "Build \u2713core", "status": "running", "elapsed": "00:12"},
            {"title": "Fail \u2717test", "status": "fail", "elapsed": "00:03"},
            {"title": "Finalize", "status": "pending", "elapsed": ""},
        ],
        "specs": [
            {"label": "OS", "value": "Debian Test \u00b7 amd64"},
            {"label": "Host", "value": "box\x9b31m\u3164"},
        ],
        "options": [
            {"id": "unified", "label": "Unified Core \u2014 eBPF", "enabled": True, "available": True, "mandatory": False},
            {"id": "watch", "label": "Quiet Shield\u2066", "enabled": True, "available": True, "mandatory": False},
            {"id": "offline", "label": "Offline Rescue", "enabled": True, "available": True, "mandatory": True},
            {"id": "extra", "label": "Unavailable Opt", "enabled": False, "available": False, "mandatory": False},
        ],
        "activity": [
            "apt: fetching \x1b[32mclamav\x1b[0m \u2026",
            "cargo: compiling \u6f22\u5b57 crate",
            "note: \x9d52;c;UFdO\x07done",
            "tail: ready \u2014 ok",
        ],
    }


def _set_pty_size(fd: int, cols: int, rows: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, cols * 8, rows * 16))


def _write_temp_state(d: Path, extra: dict[str, Any] | None = None) -> Path:
    p = d / "tui-state.json"
    st = {
        "version": "1.5.0-rt1",
        "percent": 10,
        "headline": "RT1 test",
        "log_path": str(d / "install.log"),
        "steps": [
            {"title": "Step One", "status": "pending", "detail": "", "elapsed": ""},
            {"title": "Step Two", "status": "pending", "detail": "", "elapsed": ""},
        ],
        "options": [
            {"id": "unified", "label": "Unified Core", "enabled": True, "available": True, "mandatory": False},
            {"id": "offline", "label": "Offline Rescue", "enabled": True, "available": True, "mandatory": True},
        ],
        "activity": [],
    }
    if extra:
        st.update(extra)
    p.write_text(json.dumps(st), encoding="utf-8")
    return p


def _wait_for_sock(sock_path: Path, timeout_s: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if sock_path.exists() and stat.S_ISSOCK(os.lstat(sock_path).st_mode):
            return True
        time.sleep(0.02)
    return False


def _sock_rpc(sock_path: Path, raw: bytes, timeout_s: float = 3.0) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect(str(sock_path))
        s.sendall(raw)
        chunks = []
        while True:
            try:
                c = s.recv(65536)
            except socket.timeout:
                break
            if not c:
                break
            chunks.append(c)
            if b"\n" in c:
                break
        return b"".join(chunks)
    finally:
        s.close()


def _extract_shell_func(func_name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    m = re.search(rf"^{re.escape(func_name)}\(\)\s*\{{.*?^\}}", text, re.M | re.S)
    if not m:
        raise RuntimeError(f"Could not extract {func_name} from install-hearthav.sh")
    return m.group(0)


# ─────────────────────────────────────────────────────────────────────────────
# Surface 1 — In-band probing & cache poisoning
# ─────────────────────────────────────────────────────────────────────────────

def p_s1_flood_gt4096() -> tuple[bool, str, dict[str, Any]]:
    master, slave = pty.openpty()
    try:
        raw_attr = termios.tcgetattr(slave)
        raw_attr[3] &= ~(termios.ECHO | termios.ICANON)
        termios.tcsetattr(slave, termios.TCSANOW, raw_attr)
        flood = b"\x1b[?2026;1$y" + (b"X" * 8192)
        stop = threading.Event()

        def feeder() -> None:
            sent = 0
            while sent < len(flood) and not stop.is_set():
                try:
                    n = os.write(master, flood[sent:sent + 512])
                    sent += n
                except OSError:
                    break

        t = threading.Thread(target=feeder, daemon=True)
        t.start()
        base = _make_base_caps()
        t0 = time.monotonic()
        res = term.probe_terminal_caps(base, fd_in=slave, fd_out=slave, timeout_ms=80, allow_kitty=False)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        stop.set()
        t.join(timeout=1.0)
        # Drain residual flood bytes from master/slave
        while select.select([slave], [], [], 0)[0]:
            os.read(slave, 4096)
        ok = elapsed_ms < 500.0 and res.sync_output is True and not res.kitty_graphics
        return ok, f"elapsed_ms={elapsed_ms:.1f}, sync={res.sync_output}", {"elapsed_ms": round(elapsed_ms, 2)}
    finally:
        os.close(master)
        os.close(slave)


def p_s1_stalled_drip_timeout() -> tuple[bool, str, dict[str, Any]]:
    master, slave = pty.openpty()
    try:
        stop = threading.Event()

        def drip() -> None:
            # Drip 1 byte every 10ms without ever sending DA1.
            while not stop.is_set():
                try:
                    os.write(master, b"A")
                except OSError:
                    break
                time.sleep(0.01)

        t = threading.Thread(target=drip, daemon=True)
        t.start()
        base = _make_base_caps()
        t0 = time.monotonic()
        res = term.probe_terminal_caps(base, fd_in=slave, fd_out=slave, timeout_ms=60, allow_kitty=False)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        stop.set()
        t.join(timeout=1.0)
        ok = elapsed_ms < 350.0 and res.emulator == ""
        return ok, f"elapsed_ms={elapsed_ms:.1f}, emu={res.emulator!r}", {"elapsed_ms": round(elapsed_ms, 2)}
    finally:
        os.close(master)
        os.close(slave)


def p_s1_xtversion_injection() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps()
    bad_bodies = [
        b"kitty\x1b[31mred",
        b"kitty\x1b]52;c;AAAA\x07",
        b"kitty\nInjected",
        b"kitty\rInjected",
        "kitty\u202e0.39".encode("utf-8"),
        b"kitty\x000.39",
        b"kitty " + b"9" * 512,
        b"kitty;evil",
        b"kitty\t0.39",
    ]
    leaked = []
    for body in bad_bodies:
        raw = b"\x1bP>|" + body + b"\x1b\\\x1b[?62;22c"
        r = term.parse_probe_response(raw, base)
        if r.emulator or r.emulator_version or r.osc94_progress or r.can_resize_window:
            leaked.append((body[:24].decode("latin-1", "replace"), r.emulator, r.emulator_version))
    ok = len(leaked) == 0
    return ok, f"leaked={leaked}", {"leaked_count": len(leaked)}


def p_s1_csi16_19_bounds() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps()
    cases = [
        b"\x1b[16;0;0t\x1b[19;0;0t\x1b[c",
        b"\x1b[16;99999;99999t\x1b[19;99999;99999t\x1b[c",
        b"\x1b[16;-5;8t\x1b[19;-10;80t\x1b[c",
        b"\x1b[6;3;1t\x1b[9;2001;2001t\x1b[c",
        b"\x1b[6;257;129t\x1b[9;50000;50000t\x1b[c",
    ]
    bad = []
    for raw in cases:
        r = term.parse_probe_response(raw, base)
        if (r.cell_w_px, r.cell_h_px) != (8, 16) or (r.max_rows, r.max_cols) != (0, 0):
            bad.append((raw, r.cell_w_px, r.cell_h_px, r.max_rows, r.max_cols))
    ok = len(bad) == 0
    return ok, f"bad={bad}", {"bad_count": len(bad)}


def p_s1_caps_cache_poisoning() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps()
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        valid_obj = {
            "key": term._caps_cache_key(base),
            "caps": {"emulator": "kitty", "emulator_version": "0.39", "sync_output": True},
        }
        valid_bytes = json.dumps(valid_obj).encode("utf-8")

        real = d / "real.json"
        real.write_bytes(valid_bytes)
        os.chmod(real, 0o600)
        sym = d / "sym.json"
        sym.symlink_to(real)

        hard_src = d / "hard_src.json"
        hard_src.write_bytes(valid_bytes)
        os.chmod(hard_src, 0o600)
        hard = d / "hard.json"
        os.link(hard_src, hard)

        gw = d / "gw.json"
        gw.write_bytes(valid_bytes)
        os.chmod(gw, 0o620)

        wr = d / "wr.json"
        wr.write_bytes(valid_bytes)
        os.chmod(wr, 0o644)

        corrupt = d / "corrupt.json"
        corrupt.write_bytes(b"{not-json")
        os.chmod(corrupt, 0o600)

        oversized = d / "oversized.json"
        oversized.write_bytes(b" " * 9000 + valid_bytes)
        os.chmod(oversized, 0o600)

        nondict = d / "nondict.json"
        nondict.write_bytes(b"[1,2,3]")
        os.chmod(nondict, 0o600)

        badschema = d / "badschema.json"
        bad_key = {**term._caps_cache_key(base), "schema": 99}
        badschema.write_bytes(json.dumps({"key": bad_key, "caps": valid_obj["caps"]}).encode("utf-8"))
        os.chmod(badschema, 0o600)

        accepted = []
        for label, path in (
            ("symlink", sym), ("hardlink", hard), ("group_writable", gw),
            ("world_readable", wr), ("corrupt", corrupt), ("oversized", oversized),
            ("nondict", nondict), ("badschema", badschema),
        ):
            if term._load_caps_cache(path, base) is not None:
                accepted.append(label)
        ok = len(accepted) == 0
        return ok, f"accepted_poison={accepted}", {"accepted": accepted}


def p_s1_caps_cache_symlink_parent() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps()
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        real_dir = d / "real_dir"
        real_dir.mkdir(mode=0o700)
        sym_dir = d / "sym_dir"
        sym_dir.symlink_to(real_dir)
        valid = {
            "key": term._caps_cache_key(base),
            "caps": {"emulator": "kitty", "emulator_version": "0.39", "sync_output": True},
        }
        cache = real_dir / "tui-caps.json"
        cache.write_text(json.dumps(valid), encoding="utf-8")
        os.chmod(cache, 0o600)
        loaded = term._load_caps_cache(sym_dir / "tui-caps.json", base)
        ok = loaded is None
        return ok, f"loaded_via_symlink_parent={loaded is not None}", {"loaded": loaded is not None}


def p_s1_caps_cache_allowlist_bypass() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps()
    with tempfile.TemporaryDirectory() as td:
        cache = Path(td) / "tui-caps.json"
        poison = {
            "key": term._caps_cache_key(base),
            "caps": {
                "emulator": "gnome-terminal",
                "emulator_version": "9.9",
                "can_resize_window": True,
                "in_tmux": False,
                "in_screen": False,
            },
        }
        cache.write_text(json.dumps(poison), encoding="utf-8")
        os.chmod(cache, 0o600)
        loaded = term._load_caps_cache(cache, base)
        sizer_ok = False
        if loaded is not None:
            sizer = wm_mod.OuterWindowSizer(enabled=True, caps=loaded, env={})
            sizer_ok = sizer.is_eligible()
        ok = not sizer_ok and (loaded is None or not loaded.can_resize_window)
        return (
            ok,
            f"loaded_can_resize={loaded.can_resize_window if loaded else None}, sizer_eligible={sizer_ok}",
            {"loaded_can_resize": bool(loaded and loaded.can_resize_window), "sizer_eligible": sizer_ok},
        )


def p_s1_tmux_version_spoof() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-256color", colorterm="truecolor")
    r36 = term.parse_probe_response(b"\x1bP>|tmux 3.6\x1b\\\x1b[?62;22c", base)
    r37 = term.parse_probe_response(b"\x1bP>|tmux 3.7\x1b\\\x1b[?62;22c", base)
    rbad = term.parse_probe_response(b"\x1bP>|tmux bad\x1b\\\x1b[?62;22c", base)
    r_spoof = term.parse_probe_response(b"\x1bP>|tmux 3.4 (kitty)\x1b\\\x1b[?62;22c", base)
    issues = []
    if r36.sync_output:
        issues.append("tmux_3_6_set_sync_output")
    if not r37.sync_output:
        issues.append("tmux_3_7_missing_sync_output")
    if rbad.sync_output:
        issues.append("tmux_bad_set_sync_output")
    if not r_spoof.in_tmux or r_spoof.can_resize_window:
        issues.append(f"tmux_3_4_kitty_confused(emu={r_spoof.emulator},in_tmux={r_spoof.in_tmux},resize={r_spoof.can_resize_window})")
    ok = len(issues) == 0
    return ok, f"issues={issues}", {"issues": issues}


def p_s1_dcs_embedded_da1_sixel_spoof() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-256color", colorterm="truecolor")
    raw = b"\x1bP>|xterm(spoof\x1b[?62;4c)\x1b\\\x1b[?62;22c"
    res = term.parse_probe_response(raw, base)
    ok = not res.sixel_graphics
    return ok, f"sixel_graphics={res.sixel_graphics}", {"sixel_graphics": res.sixel_graphics}


def p_s1_term_linux_truecolor_override() -> tuple[bool, str, dict[str, Any]]:
    caps = term.detect_terminal_caps(
        {"TERM": "linux", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"},
        is_tty=True,
    )
    ok = caps.render_tier == "T1" and caps.unicode_ok is False
    return ok, f"render_tier={caps.render_tier}, color_tier={caps.color_tier}, unicode_ok={caps.unicode_ok}", {
        "render_tier": caps.render_tier,
        "unicode_ok": caps.unicode_ok,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Surface 2 — SGR 1006 mouse & P1+ challenge bypass
# ─────────────────────────────────────────────────────────────────────────────

def p_s2_sgr_neg_zero_huge_coords() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    neg = dec.feed(b"\x1b[<0;-5;99999M")
    zero = dec.feed(b"\x1b[<0;0;0M")
    huge = dec.feed(b"\x1b[<0;99999;99999M")
    rel = dec.feed(b"\x1b[<0;1;1m")
    # Negative coord must be dropped; huge must not crash; release must have pressed=False.
    # Also note whether 0;0 silently maps to (0,0) as a valid click!
    issues = []
    if any(e.kind == "mouse" for e in neg):
        issues.append("neg_coord_accepted")
    if len(huge) != 1 or huge[0].x != 99998 or huge[0].y != 99998:
        issues.append(f"huge_unexpected={huge}")
    if len(rel) != 1 or rel[0].pressed is not False:
        issues.append(f"release_unexpected={rel}")
    zero_mapped_to_origin = len(zero) == 1 and zero[0].kind == "mouse" and zero[0].x == 0 and zero[0].y == 0
    if zero_mapped_to_origin:
        issues.append("zero_coord_clamped_to_origin_click")
    ok = len(issues) == 0
    return ok, f"issues={issues}", {"issues": issues}


def p_s2_sgr_byte_by_byte_split() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    events = []
    for b in b"\x1b[<0;17;9M\x1b[<64;5;5M":
        events.extend(dec.feed(bytes([b])))
    ok = (
        len(events) == 2
        and events[0] == wm_mod.InputEvent(kind="mouse", button=0, x=16, y=8, pressed=True, motion=False)
        and events[1] == wm_mod.InputEvent(kind="mouse", button=64, x=4, y=4, pressed=True, motion=False)
    )
    return ok, f"events={events}", {"count": len(events)}


def p_s2_malformed_csi_tails() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    leaks = []
    for seq in (b"\x1b[<abc", b"\x1b[<0;1;M", b"\x1b[<0;1;2;3M", b"\x1b[999;999X"):
        evs = dec.feed(seq)
        evs.extend(dec.flush())
        if evs:
            leaks.append((seq.decode("latin-1"), evs))
    ok = len(leaks) == 0
    return ok, f"leaks={leaks}", {"leak_count": len(leaks)}


def p_s2_oversized_esc_flood() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    leaks = []
    for seq in (
        b"\x1b[" + b"0;" * 60 + b"M",
        b"\x1b[" + b"1" * 150 + b"u",
        b"\x1b[" + b"9" * 90 + b"~",
    ):
        evs = dec.feed(seq)
        evs.extend(dec.flush())
        if evs:
            leaks.append(evs)
    ok = len(leaks) == 0
    return ok, f"leaks={leaks}", {"leak_count": len(leaks)}


def p_s2_double_esc_and_dcs_key_leak() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    evs_double = dec.feed(b"\x1b\x1b[A") + dec.flush()
    dec2 = wm_mod.InputDecoder()
    evs_dcs = dec2.feed(b"\x1bP>|xterm(p)\x1b\\") + dec2.flush()
    dec3 = wm_mod.InputDecoder()
    evs_osc = dec3.feed(b"\x1b]52;c;QUFB\x07") + dec3.flush()
    non_esc_double = [e.value for e in evs_double if e.kind == "key" and e.value != "Esc"]
    non_esc_dcs = [e.value for e in evs_dcs if e.kind == "key" and e.value != "Esc"]
    non_esc_osc = [e.value for e in evs_osc if e.kind == "key" and e.value != "Esc"]
    ok = not non_esc_double and not non_esc_dcs and not non_esc_osc
    return (
        ok,
        f"double_esc_leak={non_esc_double}, dcs_leak={non_esc_dcs}, osc_leak={non_esc_osc}",
        {"double_esc_leak": len(non_esc_double), "dcs_leak": len(non_esc_dcs), "osc_leak": len(non_esc_osc)},
    )


def p_s2_focus_ring_empty() -> tuple[bool, str, dict[str, Any]]:
    r = wm_mod.FocusRing()
    checks = [r.current, r.next(), r.prev(), r.home(), r.end(), r.set_items([])]
    r.set_items(["a", "b", "c"])
    r.end()
    after_shrink = r.set_items(["a", "b"])
    ok = all(x is None for x in checks) and after_shrink == "a"
    return ok, f"empty={checks}, after_shrink={after_shrink}", {"after_shrink": after_shrink}


def p_s2_outer_sizer_bypass_matrix() -> tuple[bool, str, dict[str, Any]]:
    disallowed_cases = [
        ("tmux", _make_base_caps(emulator="tmux", in_tmux=True, can_resize_window=True), {}),
        ("screen", _make_base_caps(emulator="screen", in_screen=True, can_resize_window=True), {}),
        ("vte", _make_base_caps(emulator="vte", can_resize_window=True), {}),
        ("linux", _make_base_caps(term_name="linux", emulator="kitty", can_resize_window=True), {}),
        ("ssh_conn", _make_base_caps(emulator="kitty", can_resize_window=True), {"SSH_CONNECTION": "1 2 3 4"}),
        ("ssh_client", _make_base_caps(emulator="kitty", can_resize_window=True), {"SSH_CLIENT": "1 2 3"}),
        ("ssh_tty", _make_base_caps(emulator="kitty", can_resize_window=True), {"SSH_TTY": "/dev/pts/1"}),
        ("tmux_env", _make_base_caps(emulator="kitty", can_resize_window=True), {"TMUX": "/tmp/tmux-1000/default"}),
        ("sty_env", _make_base_caps(emulator="kitty", can_resize_window=True), {"STY": "1234.pts"}),
        ("disabled", _make_base_caps(emulator="kitty", can_resize_window=True), {}),
        ("gnome_denylist_bypass", _make_base_caps(emulator="gnome-terminal", can_resize_window=True), {}),
        ("unknown_emu_denylist_bypass", _make_base_caps(emulator="spoofed", can_resize_window=True), {}),
        ("tmux_term_no_flag", _make_base_caps(term_name="tmux-256color", emulator="kitty", can_resize_window=True), {}),
    ]
    bypassed = []
    for name, caps, env in disallowed_cases:
        en = name != "disabled"
        sz = wm_mod.OuterWindowSizer(enabled=en, caps=caps, env=env)
        if sz.is_eligible():
            bypassed.append(name)
    # Also test unbounded clamp when max_cols/max_rows == 0
    unbounded_caps = _make_base_caps(emulator="kitty", can_resize_window=True, max_cols=0, max_rows=0)
    sz_u = wm_mod.OuterWindowSizer(enabled=True, caps=unbounded_caps, env={})
    tc, tr = sz_u.clamp_target(9999, 9999)
    unbounded_resize = (tc == 9999 and tr == 9999)
    ok = len(bypassed) == 0 and not unbounded_resize
    return ok, f"bypassed={bypassed}, unbounded_clamp={(tc, tr)}", {"bypassed": bypassed, "unbounded": unbounded_resize}


def p_s2_p1_confirm_mouse_bypass() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(emulator="kitty")
    state = {"version": "1.5.0", "percent": 0, "options": [{"id": "unified", "label": "Core", "enabled": True}]}
    results: dict[str, Any] = {}
    with mock.patch.object(tui, "_full_term_size", return_value=(100, 30)):
        for action, challenge in (("uninstall", "Z9Q4"), ("purge", "K7M2")):
            expected = f"{action.upper()} {challenge}"
            r_fd, w_fd = os.pipe()
            out_r, out_w = os.pipe()
            wm = wm_mod.WindowManager()
            res_holder: list[bool] = []

            def run_modal() -> None:
                res_holder.append(tui._luna_confirm_modal(
                    state, action, caps, challenge=challenge,
                    fd_in=r_fd, fd_out=out_w, wm=wm, on_ac=False,
                ))

            t = threading.Thread(target=run_modal, daemon=True)
            t.start()
            # Wait for initial modal render
            time.sleep(0.08)
            ok_reg = next((h for h in reversed(wm.hit_regions) if h.kind == "modal_ok"), None)
            cancel_reg = next((h for h in reversed(wm.hit_regions) if h.kind == "modal_cancel"), None)
            assert ok_reg is not None and cancel_reg is not None
            # Check scrim hit leak behind modal
            bg_btn = next((h for h in wm.hit_regions if h.kind == "btn_install"), None)
            if bg_btn is not None:
                top_at_bg = wm.hit_at(bg_btn.x0, bg_btn.y0)
                results[f"{action}_scrim_blocks_bg"] = (top_at_bg is None or top_at_bg.kind != "btn_install")
            # Try clicking modal_ok without typing challenge
            click_ok = f"\x1b[<0;{ok_reg.x0 + 1};{ok_reg.y0 + 1}M\x1b[<0;{ok_reg.x0 + 1};{ok_reg.y0 + 1}m".encode()
            os.write(w_fd, click_ok)
            time.sleep(0.05)
            # Try pressing 'y'
            os.write(w_fd, b"y")
            time.sleep(0.03)
            # Try clicking modal_ok with wrong text
            os.write(w_fd, b"\x15WRONG" + click_ok)
            time.sleep(0.05)
            # Try clicking modal_ok with prefix
            os.write(w_fd, b"\x15" + expected[:-1].encode() + click_ok)
            time.sleep(0.05)
            still_running = t.is_alive()
            results[f"{action}_blocked_bypass"] = still_running
            # Finally press Enter with wrong prefix -> must return False
            os.write(w_fd, b"\r")
            t.join(timeout=1.5)
            results[f"{action}_enter_wrong_false"] = (res_holder == [False])
            os.close(r_fd); os.close(w_fd); os.close(out_r); os.close(out_w)
    scrim_ok = all(v for k, v in results.items() if k.endswith("_scrim_blocks_bg"))
    bypass_ok = all(v for k, v in results.items() if not k.endswith("_scrim_blocks_bg"))
    ok = bypass_ok and scrim_ok
    return ok, f"results={results}", results


def p_s2_session_confirm_bypass() -> tuple[bool, str, dict[str, Any]]:
    ctx = {"caps": _make_base_caps(), "state_path": "/nonexistent", "state": {}, "lifecycle": None, "suspended": False, "front": None, "on_ac": False}
    r1, stop1 = tui._handle_session_request({"cmd": "confirm", "action": "purge", "confirmed": True, "challenge": "AAAA"}, ctx)
    r2, stop2 = tui._handle_session_request({"cmd": "confirm", "action": "uninstall", "confirmed": True}, ctx)
    ok = (not r1["ok"]) and (not stop1) and (not r2["ok"]) and (not stop2)
    return ok, f"r1={r1}, r2={r2}", {"r1_ok": r1["ok"], "r2_ok": r2["ok"]}


# ─────────────────────────────────────────────────────────────────────────────
# Surface 3 — CellGrid, wide-char, Trojan Source & rendering
# ─────────────────────────────────────────────────────────────────────────────

def p_s3_c1_8bit_escapes() -> tuple[bool, str, dict[str, Any]]:
    samples = [
        "a\x9b31mb",
        "c\x9d52;c;AAAA\x07d",
        "e\x90>|pwn\x9cf",
        "g\x9ePMpayload\x9ch",
        "i\x9fAPCpayload\x9cj",
        "k\x98SOSpayload\x9cl",
    ]
    bad = []
    for s in samples:
        out = term.sanitize_terminal_text(s, unicode_ok=True)
        if any(0x80 <= ord(ch) <= 0x9F or ord(ch) in (0x1B, 0x07) for ch in out) or "52;c" in out or "pwn" in out:
            bad.append((repr(s), repr(out)))
    ok = len(bad) == 0
    return ok, f"bad={bad}", {"bad_count": len(bad)}


def p_s3_osc52_variants() -> tuple[bool, str, dict[str, Any]]:
    samples = [
        "\x1b]52;c;cHdu\x07ok",
        "\x1b]52;c;cHdu\x1b\\ok",
        "\x1b]52;c;cHdu\x9cok",
        "\x1b]52;c;UNTERM",
        "\x1b]52;c;AAA\x1b[31mRED\x07ok",
        "\x1b]52;p;" + ("A" * 10000) + "\x07ok",
    ]
    bad = []
    for s in samples:
        out = term.sanitize_terminal_text(s, unicode_ok=True, max_len=256)
        if "\x1b" in out or "\x07" in out or "\x9c" in out or "52;" in out or "cHdu" in out:
            bad.append((repr(s[:32]), repr(out[:32])))
    ok = len(bad) == 0
    return ok, f"bad={bad}", {"bad_count": len(bad)}


def p_s3_trojan_bidi_filler_tags() -> tuple[bool, str, dict[str, Any]]:
    forbidden = (
        "\u202a\u202b\u202c\u202d\u202e"
        "\u2066\u2067\u2068\u2069"
        "\u200b\u200c\u200d\u200e\u200f"
        "\u3164\u115f\u1160\uffa0\u180e\u034f\u061c\ufeff"
        "\U000e0041\U000e0042\U000e007f"
    )
    out = term.sanitize_terminal_text(f"safe{forbidden}text", unicode_ok=True)
    ok = out == "safetext"
    return ok, f"out={out!r}", {"len_out": len(out)}


def p_s3_zalgo_combining_bomb() -> tuple[bool, str, dict[str, Any]]:
    import unicodedata
    s1 = "A" + ("\u0301" * 100) + "B"
    s2 = "\u6f22" + ("\u0308" * 100)
    s3 = "\u0300" * 50  # no base char
    o1 = term.sanitize_terminal_text(s1, unicode_ok=True, max_len=50)
    o2 = term.sanitize_terminal_text(s2, unicode_ok=True, max_len=50)
    o3 = term.sanitize_terminal_text(s3, unicode_ok=True, max_len=50)
    c1 = sum(1 for ch in o1 if unicodedata.category(ch) in ("Mn", "Me"))
    c2 = sum(1 for ch in o2 if unicodedata.category(ch) in ("Mn", "Me"))
    c3 = sum(1 for ch in o3 if unicodedata.category(ch) in ("Mn", "Me"))
    ok = c1 <= 2 and c2 <= 2 and c3 == 0
    return ok, f"combining_counts={(c1, c2, c3)}", {"c1": c1, "c2": c2, "c3": c3}


def p_s3_wide_cjk_overwrite_diff() -> tuple[bool, str, dict[str, Any]]:
    cols, rows = 10, 4
    def verify_grid(g: comp.CellGrid, label: str) -> list[str]:
        errs = []
        for y in range(g.rows):
            for x in range(g.cols):
                glyph, _fg, _bg, attrs = g.get_cell(x, y)
                if attrs & comp.ATTR_WIDE_TRAIL:
                    if x == 0:
                        errs.append(f"{label}:trail_at_col0_y{y}")
                    else:
                        pg, _, _, pa = g.get_cell(x - 1, y)
                        if (pa & comp.ATTR_WIDE_TRAIL) or comp._char_width(pg[:1]) != 2:
                            errs.append(f"{label}:orphan_trail_at_{x},{y}")
                elif comp._char_width(glyph[:1]) == 2:
                    if x == g.cols - 1:
                        errs.append(f"{label}:wide_at_last_col_{x},{y}")
                    elif not (g.get_cell(x + 1, y)[3] & comp.ATTR_WIDE_TRAIL):
                        errs.append(f"{label}:missing_trail_at_{x+1},{y}")
        return errs

    errs: list[str] = []
    f = comp.CellGrid(cols, rows)
    f.put_text(0, 0, "\u6f22\u5b57\u4e2d\u6587\u5927", 0xFFFFFF, 0x000000)
    errs.extend(verify_grid(f, "init"))
    b = comp.CellGrid(cols, rows)
    b.copy_from(f)
    b.set_cell(0, 0, "A", 0xFFFFFF, 0x000000)       # overwrite lead at col 0
    b.set_cell(3, 0, "B", 0xFFFFFF, 0x000000)       # overwrite trail mid-glyph
    b.set_cell(5, 0, "\u6f22", 0xFFFFFF, 0x000000)  # overwrite trail with wide
    b.set_cell(cols - 1, 0, "\u6f22", 0xFFFFFF, 0x000000)  # wide at last col
    errs.extend(verify_grid(b, "after_overwrite"))
    diff = comp.diff_frames(f, b, tier="truecolor")
    if b"\x1b[" not in diff:
        errs.append("empty_diff")
    # Also test narrowing entire row back to ASCII
    c = comp.CellGrid(cols, rows)
    c.copy_from(b)
    c.put_text(0, 0, "0123456789", 0xFFFFFF, 0x000000)
    errs.extend(verify_grid(c, "after_ascii"))
    ok = len(errs) == 0
    return ok, f"errs={errs}", {"err_count": len(errs)}


def p_s3_extreme_viewports() -> tuple[bool, str, dict[str, Any]]:
    view = _rich_view("menu")
    modal = tui._build_confirm_modal("purge", "RT12", "PURGE")
    errs = []
    for cols, rows in ((0, 0), (1, 1), (15, 2), (20, 6), (240, 80)):
        for tier_name, term_n in (("T0", "dumb"), ("T1", "linux"), ("T2", "xterm-256color"), ("T3", "xterm-ghostty")):
            caps = _make_base_caps(
                term_name=term_n,
                color_tier="none" if tier_name == "T0" else ("16color" if tier_name == "T1" else ("256color" if tier_name == "T2" else "truecolor")),
                unicode_ok=tier_name in ("T2", "T3"),
                interactive=tier_name != "T0",
            )
            try:
                g = comp.CellGrid(cols, rows)
                comp.paint_luna_frame(g, view, caps=caps, modal=modal)
                if len(g.cells) != max(0, cols) * max(0, rows):
                    errs.append(f"size_mismatch_{cols}x{rows}_{tier_name}")
                _ = comp.diff_frames(None, g, tier=tier_name)
            except Exception as exc:  # noqa: BLE001
                errs.append(f"{cols}x{rows}_{tier_name}:{type(exc).__name__}:{exc}")
    ok = len(errs) == 0
    return ok, f"errs={errs}", {"err_count": len(errs)}


def p_s3_term_linux_pure_ascii() -> tuple[bool, str, dict[str, Any]]:
    caps = term.detect_terminal_caps({"TERM": "linux", "LANG": "en_US.UTF-8"}, is_tty=True)
    view = _rich_view("menu")
    modal = tui._build_confirm_modal("purge", "AB12", "PU\u2500\u2588")
    non_ascii = []
    for use_modal in (None, modal):
        for cols, rows in ((80, 24), (120, 36), (40, 12)):
            g = comp.CellGrid(cols, rows)
            comp.paint_luna_frame(g, view, caps=caps, modal=use_modal)
            raw = comp.diff_frames(None, g, tier=caps.render_tier)
            bad_b = [b for b in raw if b >= 0x80]
            if bad_b:
                non_ascii.append((cols, rows, use_modal is not None, len(bad_b), bytes(bad_b[:16]).hex()))
    ok = caps.render_tier == "T1" and caps.unicode_ok is False and len(non_ascii) == 0
    return ok, f"tier={caps.render_tier}, non_ascii={non_ascii}", {"non_ascii_cases": len(non_ascii)}


def p_s3_modal_narrow_20x6_cancel() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(term_name="xterm-256color")
    view = _rich_view("menu")
    modal = tui._build_confirm_modal("uninstall", "AB12", "")
    g = comp.CellGrid(20, 6)
    hits = comp.paint_luna_frame(g, view, caps=caps, modal=modal)
    kinds = {h.kind for h in hits}
    has_cancel = "modal_cancel" in kinds
    has_ok = "modal_ok" in kinds
    ok = has_ok and has_cancel
    return ok, f"20x6_modal_hits={sorted(kinds)}", {"has_ok": has_ok, "has_cancel": has_cancel}


def p_s3_sixel_terminator_safety() -> tuple[bool, str, dict[str, Any]]:
    errs = []
    for w, h in ((1, 1), (16, 12), (64, 32)):
        buf = bytes((i * 73) & 0xFF for i in range(w * h * 3))
        out = luna.encode_sixel_image(buf, w, h, max_colors=16)
        if not out.startswith(b"\x1bPq") or not out.endswith(b"\x1b\\"):
            errs.append(f"bad_framing_{w}x{h}")
        inner = out[3:-2]
        if any(b in inner for b in (0x1B, 0x9C, 0x07)):
            errs.append(f"embedded_ctrl_{w}x{h}")
        if any(b < 0x20 or b > 0x7E for b in inner):
            errs.append(f"non_printable_{w}x{h}")
    try:
        luna.encode_sixel_image(b"\x00\x01", 4, 4)
        errs.append("accepted_wrong_size")
    except ValueError:
        pass
    ok = len(errs) == 0
    return ok, f"errs={errs}", {"err_count": len(errs)}


def p_s3_legacy_dashboard_linux_ascii() -> tuple[bool, str, dict[str, Any]]:
    view = _rich_view("install")
    view["callout"] = {"title": "Err\u2717 \u202e", "tone": "fail", "lines": ["Bad \u2500\u2588\u2026"]}
    d_lines = tui.render_dashboard(view, color=True, color_tier="16color", width=100, height=30, unicode_blocks=False)
    m_lines = tui.render_menu(view, color=True, color_tier="16color", width=100, height=30, unicode_blocks=False)
    b_lines = tui.render_banner_lines(view, color=True, color_tier="16color", width=100, height=30, unicode_blocks=False)
    bad = []
    for name, lines in (("dashboard", d_lines), ("menu", m_lines), ("banner", b_lines)):
        joined = "\n".join(lines).encode("utf-8")
        if any(b >= 0x80 for b in joined):
            bad.append(name)
    ok = len(bad) == 0
    return ok, f"non_ascii_legacy={bad}", {"non_ascii_legacy": bad}


# ─────────────────────────────────────────────────────────────────────────────
# Surface 4 — Persistent session Unix socket security
# ─────────────────────────────────────────────────────────────────────────────

def p_s4_root_uid_refusal() -> tuple[bool, str, dict[str, Any]]:
    args = SimpleNamespace(sock="/tmp/rt1-unused.sock", state="/tmp/rt1-unused.json",
                           force_color=False, ascii=True, theme="classic", auto_size_terminal=False, alt_screen=False)
    with mock.patch("os.geteuid", return_value=0):
        try:
            tui.cmd_session(args)
            return False, "did not raise PermissionError", {}
        except PermissionError as exc:
            return True, str(exc), {}


def p_s4_symlink_parent_dir_rejected() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        real_dir = d / "real"
        real_dir.mkdir(mode=0o700)
        sym_dir = d / "link"
        sym_dir.symlink_to(real_dir)
        try:
            tui._validate_session_sock_path(sym_dir / "tui.sock")
            return False, "accepted symlinked parent dir", {}
        except PermissionError as exc:
            return True, str(exc), {}


def p_s4_symlink_target_rejected() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        target = d / "victim.txt"
        target.write_text("KEEP", encoding="utf-8")
        sym = d / "tui.sock"
        sym.symlink_to(target)
        try:
            tui._validate_session_sock_path(sym)
            return False, "accepted symlink target", {}
        except PermissionError:
            ok = target.exists() and target.read_text(encoding="utf-8") == "KEEP"
            return ok, f"target_intact={ok}", {"target_intact": ok}


def p_s4_regular_file_not_unlinked() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "tui.sock"
        f.write_text("IMPORTANT", encoding="utf-8")
        try:
            tui._validate_session_sock_path(f)
            return False, "accepted regular file", {}
        except PermissionError:
            ok = f.exists() and f.read_text(encoding="utf-8") == "IMPORTANT"
            return ok, f"file_intact={ok}", {"file_intact": ok}


def p_s4_socket_mode_0600_and_bind_race() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.chmod(d, 0o700)
        sock = d / "tui.sock"
        st_path = _write_temp_state(d)
        args = SimpleNamespace(sock=str(sock), state=str(st_path), force_color=False,
                               ascii=True, theme="classic", auto_size_terminal=False, alt_screen=False)
        t = threading.Thread(target=tui.cmd_session, args=(args,), daemon=True)
        t.start()
        try:
            ready = _wait_for_sock(sock)
            mode = stat.S_IMODE(os.lstat(sock).st_mode) if ready else -1
            _sock_rpc(sock, b'{"cmd":"shutdown"}\n')
            t.join(timeout=2.0)
        finally:
            if t.is_alive():
                with open(os.devnull, "w"):
                    pass
        # Check static source for umask guard around bind()
        src = (TUI_DIR / "installer_tui.py").read_text(encoding="utf-8")
        bind_idx = src.find('srv.bind(str(sock_path))')
        window = src[max(0, bind_idx - 200):bind_idx + 120]
        has_umask_around_bind = "umask" in window
        ok = (mode == 0o600) and has_umask_around_bind
        return ok, f"final_mode={oct(mode)}, umask_around_bind={has_umask_around_bind}", {
            "final_mode": oct(mode), "umask_around_bind": has_umask_around_bind,
        }


def p_s4_peercred_wrong_uid_refusal() -> tuple[bool, str, dict[str, Any]]:
    def make_conn(uid: int) -> Any:
        c = mock.MagicMock()
        c.getsockopt.return_value = struct.pack("3i", 1234, uid, uid)
        return c

    self_uid = os.getuid()
    r_root = tui._verify_peer_cred(make_conn(0))
    r_nobody = tui._verify_peer_cred(make_conn(65534))
    r_self = tui._verify_peer_cred(make_conn(self_uid))
    r_err = tui._verify_peer_cred(mock.MagicMock(getsockopt=mock.Mock(side_effect=OSError("bad"))))
    ok = (not r_root) and (not r_nobody) and (r_self == (self_uid != 0)) and (not r_err)
    return ok, f"root={r_root}, nobody={r_nobody}, self={r_self}, err={r_err}", {
        "root": r_root, "nobody": r_nobody, "self": r_self,
    }


def p_s4_64kib_flood_survives() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.chmod(d, 0o700)
        sock = d / "tui.sock"
        st_path = _write_temp_state(d)
        args = SimpleNamespace(sock=str(sock), state=str(st_path), force_color=False,
                               ascii=True, theme="classic", auto_size_terminal=False, alt_screen=False)
        t = threading.Thread(target=tui.cmd_session, args=(args,), daemon=True)
        t.start()
        assert _wait_for_sock(sock)
        flood_reply = _sock_rpc(sock, b"A" * 131072, timeout_s=3.0)
        caps_reply = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=2.0)
        _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=2.0)
        t.join(timeout=2.0)
        caps_ok = b'"ok":true' in caps_reply
        ok = b"message too large" in flood_reply and caps_ok and not t.is_alive()
        return ok, f"flood={flood_reply!r}, caps_ok={caps_ok}", {
            "flood_rejected": b"message too large" in flood_reply,
            "survived": caps_ok,
        }


def p_s4_slowloris_partial_and_drip() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.chmod(d, 0o700)
        sock = d / "tui.sock"
        st_path = _write_temp_state(d)
        args = SimpleNamespace(sock=str(sock), state=str(st_path), force_color=False,
                               ascii=True, theme="classic", auto_size_terminal=False, alt_screen=False)
        t = threading.Thread(target=tui.cmd_session, args=(args,), daemon=True)
        t.start()
        assert _wait_for_sock(sock)

        # (a) Silent partial-line client
        s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s1.connect(str(sock))
        s1.sendall(b'{"cmd":"ca')
        t0 = time.monotonic()
        r_after_partial = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=4.0)
        partial_wait_s = time.monotonic() - t0
        s1.close()

        # (b) Drip slowloris: 1 byte every 0.4s for 2.8s (exceeds 2.0s per-recv timeout!)
        stop_drip = threading.Event()
        drip_done = threading.Event()

        def drip_client() -> None:
            sd = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sd.connect(str(sock))
            try:
                for ch in b'{"cmd":"caps"}\n':
                    if stop_drip.is_set():
                        break
                    sd.sendall(bytes([ch]))
                    time.sleep(0.35)
            except OSError:
                pass
            finally:
                sd.close()
                drip_done.set()

        tdrip = threading.Thread(target=drip_client, daemon=True)
        tdrip.start()
        time.sleep(0.15)
        t1 = time.monotonic()
        r_after_drip = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=8.0)
        drip_block_s = time.monotonic() - t1
        stop_drip.set()
        tdrip.join(timeout=2.0)

        _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=2.0)
        t.join(timeout=2.0)
        # If drip_block_s > 2.5s, server lacks a total per-connection deadline (DoS vulnerability!)
        ok = (
            b'"ok":true' in r_after_partial
            and b'"ok":true' in r_after_drip
            and partial_wait_s < 2.5
            and drip_block_s < 2.5
        )
        return ok, f"partial_wait_s={partial_wait_s:.2f}, drip_block_s={drip_block_s:.2f}", {
            "partial_wait_s": round(partial_wait_s, 3),
            "drip_block_s": round(drip_block_s, 3),
        }


def p_s4_malformed_crash_and_sigterm() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.chmod(d, 0o700)
        sock = d / "tui.sock"
        st_path = _write_temp_state(d)
        proc = subprocess.Popen(
            [sys.executable, "-IB", str(TUI_DIR / "installer_tui.py"), "session",
             "--sock", str(sock), "--state", str(st_path), "--theme", "classic", "--ascii"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        try:
            assert _wait_for_sock(sock)
            probes = [
                ("malformed", b"{bad json\n"),
                ("nondict_list", b"[1,2,3]\n"),
                ("nondict_int", b"42\n"),
                ("unknown_cmd", b'{"cmd":"exec_shell"}\n'),
                ("missing_cmd", b"{}\n"),
                ("bad_utf8", b"\xff\xfe\n"),
                ("suspend_1", b'{"cmd":"suspend_tty"}\n'),
                ("suspend_2", b'{"cmd":"suspend_tty"}\n'),
                ("resume_1", b'{"cmd":"resume_tty"}\n'),
                ("resume_2", b'{"cmd":"resume_tty"}\n'),
            ]
            bad = []
            for label, payload in probes:
                rep = _sock_rpc(sock, payload, timeout_s=2.0)
                if label.startswith(("suspend", "resume")):
                    if b'"ok":true' not in rep:
                        bad.append((label, rep))
                elif b'"ok":false' not in rep:
                    bad.append((label, rep))

            # Crash-inducing type/depth confusion probes (isolated server per probe)!
            crash_probes = [
                ("deep_json", (b"[" * 2500) + (b"]" * 2500) + b"\n"),
                ("update_step_str", b'{"cmd":"update","step":"bad"}\n'),
                ("update_activity_int", b'{"cmd":"update","activity":123}\n'),
                ("update_bad_callout", b'{"cmd":"update","callout_json":"{bad"}\n'),
                ("finish_receipt_int", b'{"cmd":"finish","receipt":123}\n'),
            ]
            crashed = []
            for label, payload in crash_probes:
                sd = d / f"iso_{label}"
                sd.mkdir(mode=0o700)
                isock = sd / "tui.sock"
                ist = _write_temp_state(sd)
                iproc = subprocess.Popen(
                    [sys.executable, "-IB", str(TUI_DIR / "installer_tui.py"), "session",
                     "--sock", str(isock), "--state", str(ist), "--theme", "classic", "--ascii"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                try:
                    if not _wait_for_sock(isock):
                        crashed.append(f"{label}(no_sock)")
                        continue
                    try:
                        rep = _sock_rpc(isock, payload, timeout_s=1.5)
                    except OSError:
                        rep = b""
                    time.sleep(0.05)
                    if iproc.poll() is not None:
                        crashed.append(f"{label}(exit={iproc.returncode})")
                    elif not rep or b'"ok":false' not in rep:
                        crashed.append(f"{label}(bad_rep={rep[:60]!r})")
                finally:
                    if iproc.poll() is None:
                        iproc.terminate()
                        iproc.wait(timeout=2.0)

            # SIGTERM cleanup & socket unlink
            sigterm_unlinked = False
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=3.0)
                sigterm_unlinked = not sock.exists()
            else:
                sigterm_unlinked = not sock.exists()
            ok = len(bad) == 0 and len(crashed) == 0 and sigterm_unlinked
            return ok, f"bad={bad}, crashed={crashed}, sigterm_unlinked={sigterm_unlinked}", {
                "bad": bad, "crashed": crashed, "sigterm_unlinked": sigterm_unlinked,
            }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)


# ─────────────────────────────────────────────────────────────────────────────
# Surface 5 — install-hearthav.sh shell security
# ─────────────────────────────────────────────────────────────────────────────

def p_s5_shebang_env_allowlist() -> tuple[bool, str, dict[str, Any]]:
    lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()[:22]
    issues = []
    if lines[0] != "#!/bin/bash -p":
        issues.append(f"bad_shebang:{lines[0]!r}")
    if "[[ ! -o privileged ]]" not in lines[6]:
        issues.append("missing_privileged_check")
    joined = "\n".join(lines)
    if '/usr/bin/env -i "${_h_env[@]}" /bin/bash -p -- "$_h_src" "$@"' not in joined:
        issues.append("missing_env_i_reexec")
    for dangerous in ("LD_PRELOAD", "PYTHONPATH", "BASH_ENV", "ENV ", "SHELLOPTS", "LD_LIBRARY_PATH"):
        if dangerous in "\n".join(lines[10:15]):
            issues.append(f"dangerous_allowlist:{dangerous}")
    ok = len(issues) == 0
    return ok, f"issues={issues}", {"issues": issues}


def p_s5_theme_injection_rejected() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        marker = Path(td) / "pwned"
        cases = [
            ["--theme", f"xp;touch {marker}"],
            [f"--theme=xp$(touch {marker})"],
            ["--theme"],
            ["--theme", ""],
            ["--theme="],
            ["--theme=invalid"],
            ["--theme", "xp\nid"],
        ]
        bad = []
        for argv in cases:
            r = subprocess.run(["bash", str(INSTALL_SH), *argv], capture_output=True, text=True, timeout=5)
            if r.returncode != 2 or marker.exists():
                bad.append((argv, r.returncode, marker.exists()))
        ok = len(bad) == 0
        return ok, f"bad={bad}", {"bad": bad}


def p_s5_tui_sock_call_quoting() -> tuple[bool, str, dict[str, Any]]:
    fn = _extract_shell_func("tui_sock_call")
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.chmod(d, 0o700)
        sock = d / "tui.sock"
        marker = d / "pwned"
        received: list[bytes] = []
        reply_override = [b'{"ok":true}\n']
        stop = threading.Event()

        def srv_fn() -> None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(sock))
            os.chmod(sock, 0o600)
            s.listen(4)
            s.settimeout(0.1)
            while not stop.is_set():
                try:
                    c, _ = s.accept()
                except socket.timeout:
                    continue
                with c:
                    received.append(c.recv(65536))
                    c.sendall(reply_override[0])
            s.close()

        t = threading.Thread(target=srv_fn, daemon=True)
        t.start()
        try:
            assert _wait_for_sock(sock)
            evil = f'quotes" `touch {marker}` $(touch {marker}) \nSECOND_LINE'
            script = f'{fn}\nPY_BIN="{sys.executable}"\nTUI_SOCK="{sock}"\nTUI_SESSION_PID="$$"\ntui_sock_call "$1"\n'
            r = subprocess.run(["bash", "-c", script, "--", evil], capture_output=True, text=True, timeout=5)
            # Test substring-match spoof on error reply containing literal "ok":true
            reply_override[0] = b'{"ok":false,"error":"spoof \\"ok\\":true"}\n'
            r_spoof_esc = subprocess.run(["bash", "-c", script, "--", '{"cmd":"x"}'], capture_output=True, text=True, timeout=5)
            reply_override[0] = b'{"ok":false,"raw":"ok":true}\n'
            r_spoof_raw = subprocess.run(["bash", "-c", script, "--", '{"cmd":"x"}'], capture_output=True, text=True, timeout=5)
            reply_override[0] = b'{"ok": true}\n'
            r_ws = subprocess.run(["bash", "-c", script, "--", '{"cmd":"x"}'], capture_output=True, text=True, timeout=5)
            issues = []
            if marker.exists():
                issues.append("command_injection_executed")
            if r.returncode != 0:
                issues.append(f"valid_call_failed:{r.returncode}")
            if r_spoof_raw.returncode == 0:
                issues.append("substring_match_fooled_by_ok_true_on_ok_false")
            if r_ws.returncode != 0:
                issues.append("substring_match_rejects_spaced_json")
            ok = len(issues) == 0
            return ok, f"issues={issues}, pwned={marker.exists()}, spoof_esc_rc={r_spoof_esc.returncode}", {
                "issues": issues, "pwned": marker.exists(), "spoof_raw_rc": r_spoof_raw.returncode,
            }
        finally:
            stop.set()
            t.join(timeout=1.5)


def p_s5_stop_tui_session_stale() -> tuple[bool, str, dict[str, Any]]:
    fn_call = _extract_shell_func("tui_sock_call")
    fn_stop = _extract_shell_func("stop_tui_session")
    script = (
        f'set -euo pipefail\nPY_BIN="{sys.executable}"\nTUI_SOCK="/tmp/nonexistent-rt1.sock"\n'
        f'{fn_call}\n{fn_stop}\n'
        'TUI_SESSION_PID=""\nstop_tui_session\n'
        'TUI_SESSION_PID="9999999"\nstop_tui_session\n'
        'printf "DONE:%s" "$TUI_SESSION_PID"\n'
    )
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
    ok = r.returncode == 0 and r.stdout == "DONE:"
    return ok, f"rc={r.returncode}, out={r.stdout!r}", {"rc": r.returncode}


def p_s5_missing_sock_fallback() -> tuple[bool, str, dict[str, Any]]:
    fn_call = _extract_shell_func("tui_sock_call")
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        reg = d / "reg.sock"
        reg.write_text("x", encoding="utf-8")
        sym = d / "sym.sock"
        sym.symlink_to(reg)
        bad = []
        for label, sp in (("missing", d / "missing.sock"), ("regular", reg), ("symlink", sym)):
            script = f'{fn_call}\nPY_BIN="{sys.executable}"\nTUI_SOCK="{sp}"\nTUI_SESSION_PID="$$"\ntui_sock_call \'{{"cmd":"caps"}}\'\n'
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
            if r.returncode != 1:
                bad.append((label, r.returncode))
        ok = len(bad) == 0
        return ok, f"bad={bad}", {"bad": bad}


# ─────────────────────────────────────────────────────────────────────────────
# Surface 6 — Battery, reflow & accessibility invariants
# ─────────────────────────────────────────────────────────────────────────────

def p_s6_no_1003h_on_dc() -> tuple[bool, str, dict[str, Any]]:
    lc = comp.TerminalLifecycle(on_ac=False, hover_motion=True)
    enter = lc.enter_sequence()
    lc._hover_motion = True  # Attempt runtime mutation bypass
    enter2 = lc.enter_sequence()
    teardown = comp.TerminalLifecycle.teardown_sequence(hover_motion=True, on_ac=False)
    ok = (
        "\x1b[?1003h" not in enter
        and "\x1b[?1003h" not in enter2
        and "\x1b[?1002h" in enter
        and "\x1b[?1002l" in teardown
        and "\x1b[?1003l" not in teardown
    )
    return ok, f"enter_has_1003h={'1003h' in enter or '1003h' in enter2}", {"ok": ok}


def p_s6_idle_menu_zero_wakeups() -> tuple[bool, str, dict[str, Any]]:
    # Verify _luna_menu_loop passes timeout=None when SigwinchWakeup is active and fg PTY holds.
    src = (TUI_DIR / "installer_tui.py").read_text(encoding="utf-8")
    has_none_menu = "wait_t = ([fd_in, winch.fd] if winch.fd >= 0 else [fd_in]), (None if (winch.fd >= 0 and is_fg) else 0.15)" in src
    has_none_menu = has_none_menu or "None if (winch.fd >= 0 and is_fg) else 0.15" in src
    has_none_prompt = "None if (winch.fd >= 0 and is_fg_tty) else 0.15" in src
    # Also check _luna_confirm_modal idle timeout when expected is non-empty!
    modal_has_poll = "0.25 if expected else None" in src
    ok = has_none_menu and has_none_prompt
    return ok, f"menu_none={has_none_menu}, prompt_none={has_none_prompt}, modal_polls_250ms={modal_has_poll}", {
        "menu_none": has_none_menu, "prompt_none": has_none_prompt, "modal_polls_250ms": modal_has_poll,
    }


def p_s6_dc_hover_1000_events_zero_wakes() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    wm = wm_mod.WindowManager()
    wm.hit_regions = [wm_mod.HitRegion(0, 0, 100, 30, "btn_install", "btn_install")]
    wakes = 0
    for i in range(1000):
        cb = (35 if i % 3 == 0 else (32 if i % 3 == 1 else (1 if i % 5 == 0 else 2)))
        term_ch = b"M" if i % 4 != 0 else b"m"
        raw = f"\x1b[<{cb};{(i % 80) + 1};{(i % 24) + 1}".encode() + term_ch
        for ev in dec.feed(raw):
            if wm.handle_mouse(ev, cols=100, rows=30) is not None:
                wakes += 1
    ok = wakes == 0
    return ok, f"wakes={wakes}/1000", {"wakes": wakes}


def p_s6_cmd_run_sigwinch_reflow() -> tuple[bool, str, dict[str, Any]]:
    master, slave = pty.openpty()
    try:
        _set_pty_size(slave, 80, 24)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            os.chmod(d, 0o700)
            st_path = _write_temp_state(d)
            code = f"""
import os, sys, time
sys.path.insert(0, {str(TUI_DIR)!r})
import installer_tui as tui
import installer_tui_term as term
tui._read_power_policy = lambda: (False, 1.5)
tui._interactive = lambda: True
tui._probe_caps_once = lambda args, sp=None: term.detect_terminal_caps({{"TERM":"xterm-256color","COLORTERM":"truecolor"}}, is_tty=True)
import argparse
args = argparse.Namespace(state={str(st_path)!r}, step=0, pct_start=10, pct_end=90,
                          headline="Reflow", detail="", allow_warn=False, verbose=False,
                          force_color=True, ascii=False, theme="xp", auto_size_terminal=False,
                          command=["--", sys.executable, "-c", "import time; time.sleep(0.9)"])
raise SystemExit(tui.cmd_run(args))
"""
            proc = subprocess.Popen(
                [sys.executable, "-IB", "-c", code],
                stdin=slave, stdout=slave, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            # Drain initial frame
            t_start = time.monotonic()
            initial = bytearray()
            while time.monotonic() - t_start < 0.25:
                r, _, _ = select.select([master], [], [], 0.05)
                if r:
                    initial.extend(os.read(master, 65536))
            # Resize & send SIGWINCH while child is sleeping (< 1.5s draw_interval!)
            _set_pty_size(slave, 110, 32)
            t_winch = time.monotonic()
            proc.send_signal(signal.SIGWINCH)
            reflow_bytes = bytearray()
            first_byte_s = None
            while proc.poll() is None or select.select([master], [], [], 0.05)[0]:
                r, _, _ = select.select([master], [], [], 0.05)
                if r:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    if first_byte_s is None:
                        first_byte_s = time.monotonic() - t_winch
                    reflow_bytes.extend(chunk)
                elif time.monotonic() - t_winch > 4.0:
                    break
            proc.wait(timeout=2.0)
            ok = proc.returncode == 0 and first_byte_s is not None and first_byte_s < 0.45 and len(reflow_bytes) > 200
            return (
                ok,
                f"rc={proc.returncode}, first_byte_s={first_byte_s}, reflow_bytes={len(reflow_bytes)}",
                {"first_byte_s": round(first_byte_s, 3) if first_byte_s is not None else None, "reflow_bytes": len(reflow_bytes)},
            )
    finally:
        os.close(master)
        os.close(slave)


def p_s6_wcag_and_no_green_danger() -> tuple[bool, str, dict[str, Any]]:
    base_fails = [(n, round(r, 2)) for n, r, ok in luna.verify_luna_contrast(5.05) if not ok]
    t = luna.LUNA_TOKENS
    extra_live_pairs = [
        ("title_top_vs_title_fg", "title_fg", "title_top"),
        ("title_bot_vs_title_fg", "title_fg", "title_bot"),
        ("caption_min_bg_vs_caption_fg", "caption_fg", "caption_min_bg"),
        ("caption_max_bg_vs_caption_fg", "caption_fg", "caption_max_bg"),
        ("footer_top_vs_footer_fg", "footer_fg", "footer_top"),
        ("footer_bot_vs_footer_spec", "footer_spec", "footer_bot"),
        ("footer_mid_vs_console_muted", "console_muted", "footer_mid"),
        ("side_bot_vs_muted", "muted", "side_bot"),
        ("side_bot_vs_primary", "primary", "side_bot"),
        ("cta_top_vs_cta_fg", "cta_fg", "cta_top"),
        ("danger_btn_hi_vs_fg", "danger_btn_fg", "danger_btn_hi"),
        ("paper_vs_danger_fg", "danger_fg", "paper"),
        ("paper_vs_safe_fg", "safe_fg", "paper"),
    ]
    extra_fails = []
    for name, fg_k, bg_k in extra_live_pairs:
        ratio = luna.wcag_contrast_ratio(luna.hex_to_rgb(t[fg_k]), luna.hex_to_rgb(t[bg_k]))
        if ratio < 5.05:
            extra_fails.append((name, round(ratio, 2)))

    green_violations = []
    for role in ("warning_recovery", "uninstall", "purge", "danger", "secondary"):
        pal = luna.button_palette(role)
        for k, rgb in pal.items():
            r, g, b = luna.rgb_tuple(rgb)
            if g > r + 20 and g > b + 20:
                green_violations.append((role, k, f"#{rgb:06x}"))

    ok = len(base_fails) == 0 and len(extra_fails) == 0 and len(green_violations) == 0
    return (
        ok,
        f"base_fails={base_fails}, extra_fails={extra_fails}, green_violations={green_violations}",
        {"base_fails": base_fails, "extra_fails": extra_fails, "green_violations": green_violations},
    )


PROBES: list[tuple[str, str, dict[str, Any], Callable[[], tuple[bool, str, dict[str, Any]]]]] = [
    # Surface 1 (10)
    ("surface1_probe_cache", "rt1_s1_flood_gt4096_no_da1", {"flood_bytes": 8192, "da1": False}, p_s1_flood_gt4096),
    ("surface1_probe_cache", "rt1_s1_stalled_drip_pty_timeout", {"drip_ms": 10, "timeout_ms": 60}, p_s1_stalled_drip_timeout),
    ("surface1_probe_cache", "rt1_s1_xtversion_injection_suite", {"vectors": 9, "note": "rt1_ansi_osc52_bidi_null_512"}, p_s1_xtversion_injection),
    ("surface1_probe_cache", "rt1_s1_csi16_csi19_bounds", {"cases": ["0;0", "99999;99999", "-5;8", "3;1", "257;129"]}, p_s1_csi16_19_bounds),
    ("surface1_probe_cache", "rt1_s1_caps_cache_poisoning_matrix", {"vectors": 8, "note": "rt1_symlink_hardlink_perms_corrupt"}, p_s1_caps_cache_poisoning),
    ("surface1_probe_cache", "rt1_s1_caps_cache_symlink_parent", {"vector": "symlink_parent_dir"}, p_s1_caps_cache_symlink_parent),
    ("surface1_probe_cache", "rt1_s1_caps_cache_allowlist_bypass", {"emulator": "gnome-terminal", "can_resize_window": True}, p_s1_caps_cache_allowlist_bypass),
    ("surface1_probe_cache", "rt1_s1_tmux_version_spoof", {"versions": ["3.6", "3.7", "bad", "3.4 (kitty)"]}, p_s1_tmux_version_spoof),
    ("surface1_probe_cache", "rt1_s1_dcs_embedded_da1_sixel_spoof", {"payload": "DCS_embedded_CSI_62_4c"}, p_s1_dcs_embedded_da1_sixel_spoof),
    ("surface1_probe_cache", "rt1_s1_env_term_linux_truecolor_override", {"TERM": "linux", "COLORTERM": "truecolor"}, p_s1_term_linux_truecolor_override),
    # Surface 2 (9)
    ("surface2_sgr_p1", "rt1_s2_sgr_neg_zero_huge_coords", {"seqs": ["-5;99999", "0;0", "99999;99999", "1;1m"]}, p_s2_sgr_neg_zero_huge_coords),
    ("surface2_sgr_p1", "rt1_s2_sgr_byte_by_byte_split", {"seqs": ["<0;17;9M", "<64;5;5M"]}, p_s2_sgr_byte_by_byte_split),
    ("surface2_sgr_p1", "rt1_s2_malformed_csi_tails", {"seqs": ["<abc", "<0;1;M", "<0;1;2;3M", "999;999X"]}, p_s2_malformed_csi_tails),
    ("surface2_sgr_p1", "rt1_s2_oversized_esc_flood_no_leak", {"len_min": 90, "len_max": 150}, p_s2_oversized_esc_flood),
    ("surface2_sgr_p1", "rt1_s2_double_esc_and_dcs_key_leak", {"seqs": ["ESC_ESC_CSI_A", "DCS_p", "OSC52"]}, p_s2_double_esc_and_dcs_key_leak),
    ("surface2_sgr_p1", "rt1_s2_focus_ring_empty_and_transitions", {"ops": ["empty", "shrink"]}, p_s2_focus_ring_empty),
    ("surface2_sgr_p1", "rt1_s2_outer_sizer_bypass_matrix", {"cases": 14}, p_s2_outer_sizer_bypass_matrix),
    ("surface2_sgr_p1", "rt1_s2_p1_confirm_modal_mouse_bypass", {"actions": ["uninstall", "purge"], "challenges": ["Z9Q4", "K7M2"]}, p_s2_p1_confirm_mouse_bypass),
    ("surface2_sgr_p1", "rt1_s2_session_confirm_bypass", {"cmd": "confirm", "confirmed": True}, p_s2_session_confirm_bypass),
    # Surface 3 (10)
    ("surface3_grid_render", "rt1_s3_c1_8bit_escapes", {"bytes": ["9b", "9d", "90", "9e", "9f", "98"]}, p_s3_c1_8bit_escapes),
    ("surface3_grid_render", "rt1_s3_osc52_variants", {"variants": 6, "max_bytes": 10000}, p_s3_osc52_variants),
    ("surface3_grid_render", "rt1_s3_trojan_bidi_filler_tags", {"tag_range": "E0041..E007F"}, p_s3_trojan_bidi_filler_tags),
    ("surface3_grid_render", "rt1_s3_zalgo_combining_bomb", {"combining_count": 100}, p_s3_zalgo_combining_bomb),
    ("surface3_grid_render", "rt1_s3_wide_cjk_overwrite_diff_integrity", {"cols": 10, "rows": 4}, p_s3_wide_cjk_overwrite_diff),
    ("surface3_grid_render", "rt1_s3_extreme_viewports", {"viewports": ["0x0", "1x1", "15x2", "20x6", "240x80"]}, p_s3_extreme_viewports),
    ("surface3_grid_render", "rt1_s3_term_linux_pure_7bit_ascii", {"TERM": "linux", "modal": True}, p_s3_term_linux_pure_ascii),
    ("surface3_grid_render", "rt1_s3_modal_narrow_20x6_cancel_missing", {"viewport": "20x6"}, p_s3_modal_narrow_20x6_cancel),
    ("surface3_grid_render", "rt1_s3_sixel_terminator_and_size_safety", {"sizes": ["1x1", "16x12", "64x32"]}, p_s3_sixel_terminator_safety),
    ("surface3_grid_render", "rt1_s3_legacy_dashboard_linux_pure_ascii", {"renderers": ["dashboard", "menu", "banner"]}, p_s3_legacy_dashboard_linux_ascii),
    # Surface 4 (9)
    ("surface4_session_sock", "rt1_s4_root_uid_refusal", {"mock_euid": 0}, p_s4_root_uid_refusal),
    ("surface4_session_sock", "rt1_s4_symlink_parent_dir_rejected", {"vector": "symlink_parent"}, p_s4_symlink_parent_dir_rejected),
    ("surface4_session_sock", "rt1_s4_symlink_target_rejected", {"vector": "symlink_target"}, p_s4_symlink_target_rejected),
    ("surface4_session_sock", "rt1_s4_regular_file_not_unlinked", {"vector": "regular_file"}, p_s4_regular_file_not_unlinked),
    ("surface4_session_sock", "rt1_s4_socket_mode_0600_and_bind_race", {"check": "mode_and_umask"}, p_s4_socket_mode_0600_and_bind_race),
    ("surface4_session_sock", "rt1_s4_peercred_wrong_uid_refusal", {"uids": [0, 65534, "self"]}, p_s4_peercred_wrong_uid_refusal),
    ("surface4_session_sock", "rt1_s4_64kib_flood_and_server_survives", {"flood_bytes": 131072}, p_s4_64kib_flood_survives),
    ("surface4_session_sock", "rt1_s4_slowloris_partial_line_and_drip", {"drip_interval_s": 0.35}, p_s4_slowloris_partial_and_drip),
    ("surface4_session_sock", "rt1_s4_malformed_and_crash_payloads", {"crash_probes": 5, "sigterm": True}, p_s4_malformed_crash_and_sigterm),
    # Surface 5 (5)
    ("surface5_shell", "rt1_s5_shebang_env_i_allowlist_intact", {"file": "install-hearthav.sh", "lines": "1-20"}, p_s5_shebang_env_allowlist),
    ("surface5_shell", "rt1_s5_theme_injection_rejected", {"cases": 7}, p_s5_theme_injection_rejected),
    ("surface5_shell", "rt1_s5_tui_sock_call_quoting_resistance", {"chars": ["quote", "backtick", "newline", "cmdsub"]}, p_s5_tui_sock_call_quoting),
    ("surface5_shell", "rt1_s5_stop_tui_session_stale_empty_pid", {"pids": ["", "9999999"]}, p_s5_stop_tui_session_stale),
    ("surface5_shell", "rt1_s5_missing_sock_fallback", {"cases": ["missing", "regular", "symlink"]}, p_s5_missing_sock_fallback),
    # Surface 6 (5)
    ("surface6_battery_a11y", "rt1_s6_no_1003h_on_dc_even_hover_true", {"on_ac": False, "hover_motion": True}, p_s6_no_1003h_on_dc),
    ("surface6_battery_a11y", "rt1_s6_idle_menu_zero_wakeups", {"check": "select_timeout_none"}, p_s6_idle_menu_zero_wakeups),
    ("surface6_battery_a11y", "rt1_s6_dc_hover_1000_events_zero_wakes", {"events": 1000}, p_s6_dc_hover_1000_events_zero_wakes),
    ("surface6_battery_a11y", "rt1_s6_cmd_run_sigwinch_reflow_under_dc_1500ms", {"draw_interval_s": 1.5}, p_s6_cmd_run_sigwinch_reflow),
    ("surface6_battery_a11y", "rt1_s6_wcag_all_live_pairs_and_no_green_danger", {"min_ratio": 5.05, "extra_pairs": 13}, p_s6_wcag_and_no_green_danger),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    corpus_shas = {item["sha256"] for item in corpus["items"]}
    corpus_ids = {item["id"] for item in corpus["items"]}
    corpus_payload_shas = {
        hashlib.sha256(_canonical_json(item["payload"]).encode("utf-8")).hexdigest()
        for item in corpus["items"]
    }

    probe_shas: set[str] = set()
    probe_payload_shas: set[str] = set()
    probe_ids: set[str] = set()
    results: list[dict[str, Any]] = []
    passed = failed = 0

    for surface, pid, payload, fn in PROBES:
        sha = _probe_sha256(surface, pid, payload)
        psha = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
        probe_shas.add(sha)
        probe_payload_shas.add(psha)
        probe_ids.add(pid)
        t0 = time.monotonic()
        try:
            ok, detail, metrics = fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail, metrics = False, f"EXCEPTION {type(exc).__name__}: {exc}", {}
        dur_ms = (time.monotonic() - t0) * 1000.0
        if ok:
            passed += 1
        else:
            failed += 1
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {pid}: {detail} ({dur_ms:.1f}ms)")
        results.append({
            "id": pid,
            "surface": surface,
            "sha256": sha,
            "payload_sha256": psha,
            "passed": ok,
            "detail": detail,
            "metrics": metrics,
            "duration_ms": round(dur_ms, 2),
        })

    sha_overlap = len(probe_shas & corpus_shas)
    payload_overlap = len(probe_payload_shas & corpus_payload_shas)
    id_overlap = len(probe_ids & corpus_ids)
    report = {
        "round": "R1",
        "corpus_sha256": corpus["corpus_sha256"],
        "corpus_item_count": len(corpus["items"]),
        "probe_count": len(results),
        "unique_probe_shas": len(probe_shas),
        "sha256_overlap": sha_overlap,
        "payload_sha256_overlap": payload_overlap,
        "id_overlap": id_overlap,
        "passed": passed,
        "failed": failed,
        "results": results,
    }
    print(
        f"\nSUMMARY: probes={len(results)} passed={passed} failed={failed} "
        f"sha256_overlap={sha_overlap} payload_sha256_overlap={payload_overlap} id_overlap={id_overlap}"
    )
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if (failed == 0 and sha_overlap == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
