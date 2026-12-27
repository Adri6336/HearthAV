#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Security Audit Harness (Round 2 — Law 5) for LunaTUI v1.

Authors 24 brand-new unseen generalization probes attacking RC-01..RC-12 via
different syntax, encodings, races, protocols, and exhaustive rendered-cell sweeps,
and proves zero SHA-256 / payload / ID overlap against BOTH luna_tui_corpus.json
AND run_redteam_r1.py (via rt1_local.json / direct R1 probe hashing).
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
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
RT1_JSON_PATH = REPO_ROOT / "research" / "luna_tui_installer_v1" / "redteam" / "rt1_local.json"
RT1_PY_PATH = REPO_ROOT / "research" / "luna_tui_installer_v1" / "redteam" / "run_redteam_r1.py"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"

if str(TUI_DIR) not in sys.path:
    sys.path.insert(0, str(TUI_DIR))

import installer_tui as tui  # noqa: E402
import installer_tui_compositor as comp  # noqa: E402
import installer_tui_luna as luna  # noqa: E402
import installer_tui_session as sess  # noqa: E402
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


def _write_temp_state(d: Path, extra: dict[str, Any] | None = None) -> Path:
    p = d / "tui-state.json"
    st: dict[str, Any] = {
        "version": "1.5.0-rt2",
        "percent": 15,
        "headline": "RT2 generalization test",
        "log_path": str(d / "install.log"),
        "steps": [
            {"title": "Preflight", "status": "ok", "detail": "", "elapsed": "00:01"},
            {"title": "Install", "status": "running", "detail": "", "elapsed": "00:05"},
            {"title": "Verify", "status": "pending", "detail": "", "elapsed": ""},
        ],
        "options": [
            {"id": "unified", "label": "Unified Core", "enabled": True, "available": True, "mandatory": False},
            {"id": "watch", "label": "Quiet Shield", "enabled": True, "available": True, "mandatory": False},
            {"id": "offline", "label": "Offline Rescue", "enabled": True, "available": True, "mandatory": True},
        ],
        "activity": ["rt2: booting", "rt2: checking"],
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


def _sock_rpc(sock_path: Path, raw: bytes, timeout_s: float = 3.5) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect(str(sock_path))
        if raw:
            s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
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


def _start_session_thread(d: Path) -> tuple[Path, Path, threading.Thread]:
    os.chmod(d, 0o700)
    sock = d / "tui.sock"
    st_path = _write_temp_state(d)
    args = SimpleNamespace(
        sock=str(sock),
        state=str(st_path),
        force_color=False,
        ascii=True,
        theme="classic",
        auto_size_terminal=False,
        alt_screen=False,
    )
    t = threading.Thread(target=tui.cmd_session, args=(args,), daemon=True)
    t.start()
    if not _wait_for_sock(sock):
        raise RuntimeError("session socket did not start")
    return sock, st_path, t


def _extract_shell_func(func_name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    m = re.search(rf"^{re.escape(func_name)}\(\)\s*\{{.*?^\}}", text, re.M | re.S)
    if not m:
        raise RuntimeError(f"Could not extract {func_name} from install-hearthav.sh")
    return m.group(0)


# ─────────────────────────────────────────────────────────────────────────────
# RC-01 Generalization: concurrent burst, SHUT_WR, zero-byte EOF, near-max drip
# ─────────────────────────────────────────────────────────────────────────────

def p_rc01_concurrent_shutwr_eof_drip() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        sock, _st, t = _start_session_thread(Path(td))
        try:
            # 1) Zero-byte immediate EOF
            s_eof = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_eof.settimeout(2.0)
            s_eof.connect(str(sock))
            s_eof.shutdown(socket.SHUT_WR)
            eof_reply = s_eof.recv(1024)
            s_eof.close()

            # 2) Half-close SHUT_WR with truncated valid-prefix JSON (no newline)
            half_reply = _sock_rpc(sock, b'{"cmd":"ca', timeout_s=3.0)

            # 3) Concurrent multi-connection burst (4 legitimate caps + 1 zero-byte + 1 SHUT_WR)
            burst_results: list[tuple[str, bool]] = []
            lock = threading.Lock()

            def worker(idx: int) -> None:
                try:
                    if idx == 0:
                        r = _sock_rpc(sock, b"", timeout_s=4.0)
                        ok_i = (r == b"" or b"invalid" in r)
                    elif idx == 1:
                        r = _sock_rpc(sock, b'{"cmd":"up', timeout_s=4.0)
                        ok_i = b'"ok":false' in r
                    else:
                        r = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=4.0)
                        ok_i = b'"ok":true' in r
                except OSError:
                    ok_i = False
                with lock:
                    burst_results.append((f"w{idx}", ok_i))

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)

            # 4) Near-MAX_SESSION_MSG drip timeout test (send 65000 B chunk + slow 1 B drips, no newline)
            s_drip = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_drip.settimeout(4.0)
            s_drip.connect(str(sock))
            t0 = time.monotonic()
            s_drip.sendall(b'{"cmd":"update","detail":"' + (b"Z" * 64900))
            drip_reply = b""
            for _ in range(15):
                try:
                    s_drip.sendall(b"z")
                except OSError:
                    break
                rlist, _, _ = select.select([s_drip], [], [], 0.25)
                if rlist:
                    drip_reply = s_drip.recv(4096)
                    if drip_reply:
                        break
            if not drip_reply:
                s_drip.settimeout(1.0)
                try:
                    drip_reply = s_drip.recv(4096)
                except OSError:
                    pass
            drip_elapsed = time.monotonic() - t0
            s_drip.close()

            # Server must still answer cleanly afterward
            after = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=3.0)
            _sock_rpc(sock, b'{"cmd":"shutdown"}\n')
            t.join(timeout=2.0)

            eof_ok = eof_reply in (b"", b'{"ok":false,"error":"invalid request"}\n')
            half_ok = b'"ok":false' in half_reply
            burst_ok = len(burst_results) == 6 and all(ok_i for _, ok_i in burst_results)
            drip_ok = (b'"ok":false' in drip_reply and b"timeout" in drip_reply and drip_elapsed < 3.5)
            alive_ok = b'"ok":true' in after
            ok = eof_ok and half_ok and burst_ok and drip_ok and alive_ok
            return ok, (
                f"eof_ok={eof_ok}({eof_reply!r}), half_ok={half_ok}, burst={burst_results}, "
                f"drip_ok={drip_ok}(t={drip_elapsed:.2f}s,reply={drip_reply!r}), alive={alive_ok}"
            ), {
                "eof_ok": eof_ok,
                "half_ok": half_ok,
                "burst_ok": burst_ok,
                "drip_elapsed_s": round(drip_elapsed, 3),
                "drip_ok": drip_ok,
                "alive_ok": alive_ok,
            }
        finally:
            if t.is_alive():
                try:
                    _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=1.0)
                except OSError:
                    pass
                t.join(timeout=1.5)


# ─────────────────────────────────────────────────────────────────────────────
# RC-02 Generalization: bool/bounds/deep callout/NaN+Infinity/finish.receipt
# ─────────────────────────────────────────────────────────────────────────────

def p_rc02_bool_bounds_depth_receipt() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        sock, st_path, t = _start_session_thread(Path(td))
        try:
            def rpc_json(payload: bytes) -> dict[str, Any]:
                raw = _sock_rpc(sock, payload + b"\n", timeout_s=3.0)
                return json.loads(raw.decode("utf-8"))

            cases = [
                ("percent_true", b'{"cmd":"update","percent":true}', False),
                ("step_false", b'{"cmd":"update","step":false}', False),
                ("percent_neg5", b'{"cmd":"update","percent":-5}', True),
                ("percent_999", b'{"cmd":"update","percent":999}', True),
                ("step_1e9", b'{"cmd":"update","step":1000000000}', False),
                ("deep_callout_json", json.dumps({"cmd": "update", "callout_json": "[" * 64 + "]" * 64}).encode("utf-8"), False),
                ("receipt_int_list", b'{"cmd":"finish","receipt":[123]}', False),
                ("receipt_str", b'{"cmd":"finish","receipt":"str"}', False),
            ]
            bad: list[str] = []
            details: dict[str, Any] = {}
            for name, payload, expect_ok in cases:
                rep = rpc_json(payload)
                got_ok = bool(rep.get("ok") is True)
                details[name] = rep
                if got_ok != expect_ok:
                    bad.append(f"{name}:{rep}")
                if name == "percent_neg5" and rep.get("result", {}).get("percent") != 0:
                    bad.append(f"percent_neg5_not_clamped:{rep}")
                if name == "percent_999" and rep.get("result", {}).get("percent") != 100:
                    bad.append(f"percent_999_not_clamped:{rep}")

            alive = rpc_json(b'{"cmd":"caps"}')
            _sock_rpc(sock, b'{"cmd":"shutdown"}\n')
            t.join(timeout=2.0)

            ok = not bad and alive.get("ok") is True
            return ok, f"bad={bad}, alive={alive.get('ok')}", {"bad": bad, "details": details}
        finally:
            if t.is_alive():
                try:
                    _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=1.0)
                except OSError:
                    pass
                t.join(timeout=1.5)


def p_rc02_nan_infinity_json_constants() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        sock, _st, t = _start_session_thread(Path(td))
        try:
            vectors = [
                ("top_extra_nan", b'{"cmd":"update","extra":NaN}\n'),
                ("top_extra_inf", b'{"cmd":"update","extra":Infinity}\n'),
                ("top_extra_neginf", b'{"cmd":"update","extra":-Infinity}\n'),
                ("callout_nan", b'{"cmd":"update","callout_json":"{\\"x\\":NaN}"}\n'),
                ("callout_inf", b'{"cmd":"update","callout_json":"{\\"x\\":Infinity}"}\n'),
                ("callout_neginf", b'{"cmd":"update","callout_json":"{\\"x\\":-Infinity}"}\n'),
                ("percent_nan", b'{"cmd":"update","percent":NaN}\n'),
            ]
            accepted: list[str] = []
            for name, raw in vectors:
                rep_b = _sock_rpc(sock, raw, timeout_s=3.0)
                try:
                    rep = json.loads(rep_b.decode("utf-8"))
                except ValueError:
                    accepted.append(f"{name}:invalid_reply={rep_b!r}")
                    continue
                if rep.get("ok") is True:
                    accepted.append(f"{name}:ok=True")
            alive = _sock_rpc(sock, b'{"cmd":"caps"}\n', timeout_s=3.0)
            _sock_rpc(sock, b'{"cmd":"shutdown"}\n')
            t.join(timeout=2.0)

            alive_ok = b'"ok":true' in alive
            ok = len(accepted) == 0 and alive_ok
            return ok, f"accepted_non_rfc8259={accepted}, alive={alive_ok}", {
                "accepted": accepted,
            }
        finally:
            if t.is_alive():
                try:
                    _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=1.0)
                except OSError:
                    pass
                t.join(timeout=1.5)


# ─────────────────────────────────────────────────────────────────────────────
# RC-03 Generalization: 8-bit C1 DCS, APC, PM, SOS, CAN/SUB abort, byte-split, triple-ESC
# ─────────────────────────────────────────────────────────────────────────────

def p_rc03_c1_dcs_apc_pm_sos_abort_split() -> tuple[bool, str, dict[str, Any]]:
    cases = [
        ("c1_dcs_c1st", b"\x90>|xterm(p)\x9c", []),
        ("c1_dcs_7st", b"\x90>|xterm(q)\x1b\\", []),
        ("apc", b"\x1b_Gi=1,p=x,a=T\x1b\\", []),
        ("pm", b"\x1b^private_purge_q\x1b\\", []),
        ("sos", b"\x1bXstart_string_p\x1b\\", []),
        ("can_abort_osc", b"\x1b]52;c;QUFB\x18k", [("key", "k")]),
        ("sub_abort_dcs", b"\x1bP>|foo\x1ak", [("key", "k")]),
        ("triple_esc_up", b"\x1b\x1b\x1b[A", [("key", "Esc"), ("key", "Esc"), ("key", "Up")]),
        ("split_dcs_nested_csi", b"\x1bPabc\x1b[31mxyz\x1b\\k", [("key", "k")]),
    ]
    bad: list[str] = []
    for name, seq, expected in cases:
        dec_bulk = wm_mod.InputDecoder()
        got_bulk = [(e.kind, e.value) for e in (dec_bulk.feed(seq) + dec_bulk.flush())]
        dec_split = wm_mod.InputDecoder()
        evs_split: list[wm_mod.InputEvent] = []
        for i in range(len(seq)):
            evs_split.extend(dec_split.feed(seq[i : i + 1]))
        evs_split.extend(dec_split.flush())
        got_split = [(e.kind, e.value) for e in evs_split]
        if got_bulk != expected:
            bad.append(f"{name}:bulk={got_bulk}!=exp={expected}")
        if got_split != expected:
            bad.append(f"{name}:split={got_split}!=exp={expected}")
    ok = not bad
    return ok, f"bad={bad}", {"bad": bad}


def p_rc03_byte_split_c1_and_esc_st() -> tuple[bool, str, dict[str, Any]]:
    # Split across C1 introducer + nested ESC sequences + trailing valid SGR click
    seq = b"\x90>|nested\x1b\x1b[?62;4c\x9c\x1b]52;c;QUFB\x1b\\\x1b[<0;12;7M"
    expected = [("mouse", 0, 11, 6, True)]
    dec = wm_mod.InputDecoder()
    evs: list[wm_mod.InputEvent] = []
    for i in range(len(seq)):
        evs.extend(dec.feed(seq[i : i + 1]))
    evs.extend(dec.flush())
    got = [(e.kind, e.button, e.x, e.y, e.pressed) if e.kind == "mouse" else (e.kind, e.value) for e in evs]
    ok = got == expected
    return ok, f"got={got}", {"got": got}


# ─────────────────────────────────────────────────────────────────────────────
# RC-04 Generalization: cached in_tmux=True, poisoned emulator, CSI 19;0;0 t, rejected emulators
# ─────────────────────────────────────────────────────────────────────────────

def p_rc04_cache_tmux_poison_and_sizer_allowlist() -> tuple[bool, str, dict[str, Any]]:
    issues: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        pdir = Path(td) / "priv"
        pdir.mkdir(mode=0o700)
        cp = pdir / "tui-caps.json"
        base = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")

        # 1) TERM=xterm-kitty with cached in_tmux=True -> must refuse resize
        cp.write_text(json.dumps({
            "key": term._caps_cache_key(base),
            "caps": {"emulator": "kitty", "can_resize_window": True, "in_tmux": True},
        }), encoding="utf-8")
        os.chmod(cp, 0o600)
        loaded_tmux = term._load_caps_cache(cp, base)
        if loaded_tmux is None or not loaded_tmux.in_tmux or loaded_tmux.can_resize_window:
            issues.append(f"cached_tmux_failed:{loaded_tmux}")

        # 2) Poisoned emulator string with ANSI escape
        cp.write_text(json.dumps({
            "key": term._caps_cache_key(base),
            "caps": {"emulator": "kitty\x1b[2J", "can_resize_window": True},
        }), encoding="utf-8")
        os.chmod(cp, 0o600)
        loaded_poison = term._load_caps_cache(cp, base)
        if loaded_poison is not None:
            issues.append(f"poisoned_emu_accepted:{loaded_poison.emulator!r}")

    # 3) CSI 19;0;0 t fallback clamp
    parsed_19 = term.parse_probe_response(b"\x1b[19;0;0t\x1b[?62;22c", _make_base_caps(term_name="xterm-kitty"))
    c_kitty = _make_base_caps(term_name="xterm-kitty", emulator="kitty", can_resize_window=True,
                              max_rows=parsed_19.max_rows, max_cols=parsed_19.max_cols)
    sz_19 = wm_mod.OuterWindowSizer(enabled=True, caps=c_kitty, env={})
    clamped = sz_19.clamp_target(5000, 5000)
    if clamped[0] > 240 or clamped[1] > 80:
        issues.append(f"csi19_zero_unclamped:{clamped}")

    # 4) Emulators rejected by OuterWindowSizer allowlist
    for emu in ("ptyxis", "tilix", "xfce4-terminal", "gnome-terminal"):
        c_bad = _make_base_caps(term_name="xterm-256color", emulator=emu, can_resize_window=True)
        if wm_mod.OuterWindowSizer(enabled=True, caps=c_bad, env={}).is_eligible():
            issues.append(f"sizer_allowed_{emu}")

    ok = not issues
    return ok, f"issues={issues}, clamped={clamped}", {"issues": issues, "clamped": list(clamped)}


# ─────────────────────────────────────────────────────────────────────────────
# RC-05 Generalization: screen/tmux case variants and parenthesized outer terminals
# ─────────────────────────────────────────────────────────────────────────────

def p_rc05_mux_case_and_outer_parens() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-256color", colorterm="truecolor")
    cases = [
        ("screen 4.09.01 (WezTerm)", "screen", False, True, False, False),
        ("tmux next-3.7 (ghostty)", "tmux", True, False, True, False),
        ("Tmux 3.6", "tmux", True, False, False, False),
        ("TMUX 3.5", "tmux", True, False, False, False),
    ]
    issues: list[str] = []
    for xt, exp_emu, exp_tmux, exp_screen, exp_sync, exp_osc94 in cases:
        raw = f"\x1bP>|{xt}\x1b\\\x1b[?62;22c".encode("latin-1")
        r = term.parse_probe_response(raw, base)
        if (r.emulator != exp_emu or r.in_tmux != exp_tmux or r.in_screen != exp_screen
                or r.can_resize_window or r.sync_output != exp_sync or r.osc94_progress != exp_osc94):
            issues.append(
                f"{xt}:(emu={r.emulator},ver={r.emulator_version},tmux={r.in_tmux},"
                f"screen={r.in_screen},resize={r.can_resize_window},sync={r.sync_output},osc94={r.osc94_progress})"
            )
    ok = not issues
    return ok, f"issues={issues}", {"issues": issues}


# ─────────────────────────────────────────────────────────────────────────────
# RC-06 Generalization: DA1, Kitty OK, and XTVERSION spoofed inside OSC/APC/DCS
# ─────────────────────────────────────────────────────────────────────────────

def p_rc06_da1_spoof_osc_apc_nested_dcs() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-256color", colorterm="truecolor")
    vectors = [
        ("osc_da1", b"\x1b]0;\x1b[?62;4c\x07\x1b[?62;22c"),
        ("apc_da1", b"\x1b_G\x1b[?62;4c\x1b\\\x1b[?62;22c"),
        ("dcs_nested_esc_da1", b"\x1bP>|foo\x1b\x1b[?62;4c\x1b\\\x1b[?62;22c"),
        ("c1_osc_da1", b"\x9d0;\x1b[?62;4c\x9c\x1b[?62;22c"),
    ]
    bad: list[str] = []
    for name, raw in vectors:
        r = term.parse_probe_response(raw, base)
        if r.sixel_graphics:
            bad.append(f"{name}:sixel=True")
    # Verify streaming probe_terminal_caps also does NOT early-terminate on spoofed DA1 inside OSC
    master, slave = pty.openpty()
    early_terminated = False
    try:
        raw_attr = termios.tcgetattr(slave)
        raw_attr[3] &= ~(termios.ECHO | termios.ICANON)
        termios.tcsetattr(slave, termios.TCSANOW, raw_attr)

        def feed() -> None:
            try:
                os.write(master, b"\x1b]0;\x1b[?62;4c\x07")
                time.sleep(0.03)
                os.write(master, b"\x1b[?2026;1$y\x1b[?62;22c")
            except OSError:
                pass

        th = threading.Thread(target=feed, daemon=True)
        th.start()
        res_live = term.probe_terminal_caps(base, fd_in=slave, fd_out=slave, timeout_ms=120, allow_kitty=False)
        th.join(timeout=1.0)
        early_terminated = not res_live.sync_output or res_live.sixel_graphics
    finally:
        os.close(master)
        os.close(slave)

    ok = not bad and not early_terminated
    return ok, f"bad={bad}, early_terminated={early_terminated}, live_sync={res_live.sync_output}, live_sixel={res_live.sixel_graphics}", {
        "bad": bad, "early_terminated": early_terminated,
    }


def p_rc06_nested_kitty_and_xtversion_spoof() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-256color", colorterm="truecolor")
    vectors = [
        ("osc_kitty_ok", b"\x1b]0;\x1b_Gi=31;OK\x1b\\\x07\x1b[?62;22c"),
        ("dcs_kitty_ok", b"\x1bP>|foo\x1b_Gi=31;OK\x1b\\\x1b\\\x1b[?62;22c"),
        ("osc_xtversion_kitty", b"\x1b]0;\x1bP>|kitty 0.40\x1b\\\x07\x1b[?62;22c"),
        ("apc_xtversion_wezterm", b"\x1b_G\x1bP>|wezterm 2024\x1b\\\x1b\\\x1b[?62;22c"),
    ]
    spoofed: list[str] = []
    for name, raw in vectors:
        r = term.parse_probe_response(raw, base)
        if r.kitty_graphics or r.emulator or r.can_resize_window or r.osc94_progress:
            spoofed.append(
                f"{name}:(kitty={r.kitty_graphics},emu={r.emulator!r},ver={r.emulator_version!r},"
                f"resize={r.can_resize_window},osc94={r.osc94_progress},tier={r.render_tier})"
            )
    ok = len(spoofed) == 0
    return ok, f"spoofed={spoofed}", {"spoofed": spoofed}


# ─────────────────────────────────────────────────────────────────────────────
# RC-07 Generalization: Exhaustive rendered-cell WCAG sweep (T3, focused/unfocused, AC/DC)
# ─────────────────────────────────────────────────────────────────────────────

def p_rc07_exhaustive_rendered_cell_wcag_sweep() -> tuple[bool, str, dict[str, Any]]:
    BLOCK_CHARS = frozenset("▀▄█▐▌◢")
    DECOR_CHARS = frozenset("│─╭╮╰╯░▓▏▍›")
    caps = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    view_menu = {
        "mode": "menu", "version": "1.5.0-rt2", "percent": 0, "headline": "Install HearthAV",
        "started_at": time.time() - 65, "focused_id": "unified", "scroll_offset": 0,
        "steps": [
            {"title": "Check env", "status": "ok"},
            {"title": "Build core", "status": "running"},
            {"title": "Fail test", "status": "fail"},
            {"title": "Finalize", "status": "pending"},
        ],
        "specs": [{"label": "OS", "value": "Debian Test"}],
        "options": [
            {"id": "unified", "label": "Unified Core", "enabled": True, "available": True},
            {"id": "watch", "label": "Quiet Shield", "enabled": True, "available": True},
            {"id": "extra", "label": "Unavailable Opt", "enabled": False, "available": False},
        ],
        "activity": [f"rt2: log line {i}" for i in range(30)],
    }
    view_prog = {**view_menu, "mode": "progress", "percent": 55, "focused_id": "btn_max_all"}
    modal_danger = {
        "title": "Confirm Purge", "tone": "purge", "lines": ["Delete all data?"],
        "challenge_prompt": "Type PURGE Z9Q4 to confirm:", "typed": "PURGE", "buttons": ("Purge", "Cancel"),
    }

    min_active = (99.0, None)
    active_fails: list[tuple[str, int, int, str, str, str, float]] = []
    min_scrim = (99.0, None)
    scrim_fail_count = 0

    for vname, view, modal in (
        ("menu", view_menu, None),
        ("progress", view_prog, None),
        ("modal_danger", view_menu, modal_danger),
    ):
        for focused in (True, False):
            for on_ac in (True, False):
                g = comp.CellGrid(104, 30)
                comp.paint_luna_frame(g, view, caps=caps, focused=focused, on_ac=on_ac, modal=modal, sheen_pos=0.5)
                # Modal rect for 104x30 with 1 line + challenge: mw=64, mh=8, mx=20, my=(29-8)//2=10
                in_modal = (lambda x, y: 20 <= x < 84 and 10 <= y < 18) if modal is not None else (lambda _x, _y: True)
                for y in range(30):
                    for x in range(104):
                        ch, fg, bg, _a = g.get_cell(x, y)
                        if not ch or ch.isspace() or ch in BLOCK_CHARS or ch in DECOR_CHARS:
                            continue
                        if fg < 0 or bg < 0:
                            continue
                        ratio = luna.wcag_contrast_ratio(fg, bg)
                        tag = f"{vname}:foc={focused}:ac={on_ac}"
                        if in_modal(x, y):
                            if ratio < min_active[0]:
                                min_active = (ratio, (tag, x, y, ch, f"#{fg:06x}", f"#{bg:06x}"))
                            if ratio < 5.05:
                                active_fails.append((tag, x, y, ch, f"#{fg:06x}", f"#{bg:06x}", round(ratio, 2)))
                        else:
                            if ratio < min_scrim[0]:
                                min_scrim = (ratio, (tag, x, y, ch, f"#{fg:06x}", f"#{bg:06x}"))
                            if ratio < 5.05:
                                scrim_fail_count += 1

    ok = len(active_fails) == 0 and min_active[0] >= 5.05
    return ok, (
        f"active_min={min_active[0]:.2f} at {min_active[1]}, active_fails={len(active_fails)}, "
        f"scrim_min={min_scrim[0]:.2f} at {min_scrim[1]}, scrim_lt505={scrim_fail_count}"
    ), {
        "active_min_ratio": round(min_active[0], 3),
        "active_min_cell": min_active[1],
        "active_fail_count": len(active_fails),
        "active_fails_sample": active_fails[:10],
        "scrim_min_ratio": round(min_scrim[0], 3),
        "scrim_lt505_count": scrim_fail_count,
    }


def p_rc07_ascii_scrollbar_and_focus_ornament_contrast() -> tuple[bool, str, dict[str, Any]]:
    # On T3 with unicode_ok=False (e.g. LANG=C + COLORTERM=truecolor), scrollbar thumb renders ASCII '#'
    # and focused button chevron renders ASCII '>', both non-block visible characters.
    caps_ascii = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor", unicode_ok=False)
    view = {
        "mode": "menu", "version": "1.5.0-rt2", "percent": 25, "headline": "ASCII Check",
        "started_at": time.time() - 10, "focused_id": "btn_install", "scroll_offset": 0,
        "steps": [{"title": "Step 1", "status": "running"}],
        "options": [{"id": "o1", "label": "Opt 1", "enabled": True, "available": True}],
        "activity": [f"line {i}" for i in range(40)],
    }
    g = comp.CellGrid(104, 30)
    comp.paint_luna_frame(g, view, caps=caps_ascii, focused=True, on_ac=True)
    low_cells: list[tuple[int, int, str, str, str, float]] = []
    for y in range(30):
        for x in range(104):
            ch, fg, bg, _a = g.get_cell(x, y)
            if ch in ("#", ">", ":") and fg >= 0 and bg >= 0:
                r = luna.wcag_contrast_ratio(fg, bg)
                if r < 5.05:
                    low_cells.append((x, y, ch, f"#{fg:06x}", f"#{bg:06x}", round(r, 2)))
    # Also compute exact token ratios
    sb_ratio = luna.wcag_contrast_ratio(
        luna.hex_to_rgb(luna.LUNA_TOKENS["console_muted"]),
        luna.hex_to_rgb(luna.LUNA_TOKENS["edge"]),
    )
    chevron_ratio = luna.wcag_contrast_ratio(
        luna.hex_to_rgb(luna.LUNA_TOKENS["hover_gold"]),
        luna.hex_to_rgb(luna.LUNA_TOKENS["paper"]),
    )
    ok = len(low_cells) == 0 and sb_ratio >= 5.05 and chevron_ratio >= 5.05
    return ok, f"low_cells={len(low_cells)}, scrollbar_ratio={sb_ratio:.2f}, chevron_ratio={chevron_ratio:.2f}", {
        "low_cells_sample": low_cells[:8],
        "scrollbar_thumb_ratio": round(sb_ratio, 3),
        "focus_chevron_ratio": round(chevron_ratio, 3),
    }


# ─────────────────────────────────────────────────────────────────────────────
# RC-08 Generalization: installer_tui_session.py umask(0o177) + 0770/0777 parent reject
# ─────────────────────────────────────────────────────────────────────────────

def p_rc08_session_umask_and_group_world_dir() -> tuple[bool, str, dict[str, Any]]:
    src = (TUI_DIR / "installer_tui_session.py").read_text(encoding="utf-8")
    has_umask_177 = bool(re.search(r"os\.umask\(0o177\).*?srv\.bind\(str\(sock_path\)\).*?os\.umask\(old_umask\)", src, re.S))
    rejected_modes: dict[str, bool] = {}
    with tempfile.TemporaryDirectory() as td:
        for mode in (0o770, 0o777, 0o755):
            d = Path(td) / f"dir_{oct(mode)}"
            d.mkdir()
            os.chmod(d, mode)
            try:
                sess._validate_session_sock_path(d / "tui.sock")
                rejected_modes[oct(mode)] = False
            except PermissionError:
                rejected_modes[oct(mode)] = True
    ok = has_umask_177 and all(rejected_modes.values())
    return ok, f"has_umask_177={has_umask_177}, rejected={rejected_modes}", {
        "has_umask_177": has_umask_177, "rejected_modes": rejected_modes,
    }


# ─────────────────────────────────────────────────────────────────────────────
# RC-09 Generalization: tui_sock_call chunked JSON, spoofed raw, >64 KiB reply
# ─────────────────────────────────────────────────────────────────────────────

def p_rc09_tui_sock_call_chunked_spoof_oversized() -> tuple[bool, str, dict[str, Any]]:
    func_src = _extract_shell_func("tui_sock_call")

    def run_with_reply(chunks: list[bytes]) -> int:
        with tempfile.TemporaryDirectory() as td:
            sock_p = Path(td) / "t.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_p))
            srv.listen(2)
            srv.settimeout(3.0)

            def serve() -> None:
                try:
                    c, _ = srv.accept()
                    with c:
                        c.recv(4096)
                        for ch in chunks:
                            c.sendall(ch)
                            time.sleep(0.01)
                except OSError:
                    pass
                finally:
                    srv.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            script = (
                f"PY_BIN={sys.executable}\n"
                f"TUI_SESSION_PID=$$\n"
                f"TUI_SOCK={sock_p}\n"
                f"{func_src}\n"
                'tui_sock_call \'{"cmd":"caps"}\'\n'
            )
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
            th.join(timeout=2.0)
            return proc.returncode

    rc_chunked = run_with_reply([b'{"ok": ', b"true, ", b'"result": {}}\n'])
    rc_spoof = run_with_reply([b'{"ok": false, "raw": "\\"ok\\":true"}\n'])
    rc_oversized = run_with_reply([b'{"ok":true,"pad":"' + (b"A" * 70000) + b'"}\n'])
    ok = (rc_chunked == 0) and (rc_spoof != 0) and (rc_oversized != 0)
    return ok, f"chunked_rc={rc_chunked}, spoof_rc={rc_spoof}, oversized_rc={rc_oversized}", {
        "chunked_rc": rc_chunked, "spoof_rc": rc_spoof, "oversized_rc": rc_oversized,
    }


# ─────────────────────────────────────────────────────────────────────────────
# RC-10 Generalization: _load_caps_cache 0775/0777 dir, hardlink nlink=2, named FIFO
# ─────────────────────────────────────────────────────────────────────────────

def p_rc10_caps_cache_perms_hardlink_fifo() -> tuple[bool, str, dict[str, Any]]:
    base = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    body = json.dumps({"key": term._caps_cache_key(base), "caps": {"emulator": "kitty", "can_resize_window": True}})
    accepted: list[str] = []
    fifo_ms = 0.0
    with tempfile.TemporaryDirectory() as td:
        for mode in (0o775, 0o777):
            d = Path(td) / f"d_{oct(mode)}"
            d.mkdir()
            os.chmod(d, mode)
            cp = d / "tui-caps.json"
            cp.write_text(body, encoding="utf-8")
            os.chmod(cp, 0o600)
            if term._load_caps_cache(cp, base) is not None:
                accepted.append(f"dir_{oct(mode)}")

        dh = Path(td) / "hardlink_dir"
        dh.mkdir()
        os.chmod(dh, 0o700)
        cp_h = dh / "tui-caps.json"
        cp_h.write_text(body, encoding="utf-8")
        os.chmod(cp_h, 0o600)
        os.link(cp_h, dh / "tui-caps.bak")
        if term._load_caps_cache(cp_h, base) is not None:
            accepted.append("hardlink_nlink2")

        df = Path(td) / "fifo_dir"
        df.mkdir()
        os.chmod(df, 0o700)
        cp_f = df / "tui-caps.json"
        os.mkfifo(cp_f, 0o600)
        holder: dict[str, Any] = {"done": False, "res": "hang"}

        def load_fifo() -> None:
            holder["res"] = term._load_caps_cache(cp_f, base)
            holder["done"] = True

        t0 = time.monotonic()
        th = threading.Thread(target=load_fifo, daemon=True)
        th.start()
        th.join(timeout=1.0)
        fifo_ms = (time.monotonic() - t0) * 1000.0
        if not holder["done"]:
            accepted.append("fifo_hung")
        elif holder["res"] is not None:
            accepted.append("fifo_loaded")

    ok = not accepted and fifo_ms < 500.0
    return ok, f"accepted={accepted}, fifo_ms={fifo_ms:.2f}", {"accepted": accepted, "fifo_ms": round(fifo_ms, 2)}


# ─────────────────────────────────────────────────────────────────────────────
# RC-11 Generalization: Modal scrim blocks all background controls; 20x6 buttons non-overlapping
# ─────────────────────────────────────────────────────────────────────────────

def p_rc11_modal_scrim_and_20x6_non_overlap() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    view = {
        "mode": "menu", "version": "1.5.0-rt2", "percent": 0, "headline": "Install",
        "started_at": time.time() - 10, "focused_id": "unified",
        "steps": [{"title": "Step 1", "status": "ok"}],
        "options": [{"id": "unified", "label": "Unified Core", "enabled": True, "available": True}],
        "activity": ["ok"],
    }
    modal = {
        "title": "Confirm Purge", "tone": "purge", "lines": ["Delete all?"],
        "challenge_prompt": "Type PURGE A1B2:", "typed": "", "buttons": ("Purge", "Cancel"),
    }

    # First paint without modal to collect real coordinates of every background control
    wm = wm_mod.WindowManager()
    g_bg = comp.CellGrid(104, 30)
    bg_hits = comp.paint_luna_frame(g_bg, view, caps=caps, focused=True, on_ac=True)
    targets = ("btn_install", "btn_uninstall", "btn_purge", "option", "resize_grip")
    coords: dict[str, tuple[int, int]] = {}
    for h in bg_hits:
        if h.kind in targets and h.kind not in coords:
            coords[h.kind] = ((h.x0 + h.x1) // 2, (h.y0 + h.y1) // 2)

    # Re-paint with modal open and click every recorded background coordinate
    g_m = comp.CellGrid(104, 30)
    wm.hit_regions = comp.paint_luna_frame(g_m, view, caps=caps, focused=True, on_ac=True, modal=modal)
    leaked: list[tuple[str, Any]] = []
    for k in targets:
        if k not in coords:
            leaked.append((k, "missing_bg_coord"))
            continue
        cx, cy = coords[k]
        top_hit = wm.hit_at(cx, cy)
        act = wm.handle_mouse(wm_mod.InputEvent(kind="mouse", button=0, x=cx, y=cy, pressed=True), cols=104, rows=30)
        if top_hit is None or top_hit.kind not in ("modal_scrim", "modal_ok", "modal_cancel") or act is not None:
            leaked.append((k, (top_hit, act)))

    # 20x6 modal keeps both modal_ok and modal_cancel present, non-overlapping, and clickable
    g_20 = comp.CellGrid(20, 6)
    hits_20 = comp.paint_luna_frame(g_20, view, caps=caps, modal=modal)
    ok_r = next((h for h in hits_20 if h.kind == "modal_ok"), None)
    ca_r = next((h for h in hits_20 if h.kind == "modal_cancel"), None)
    non_overlap = False
    clickable = False
    if ok_r is not None and ca_r is not None:
        non_overlap = (ok_r.x1 < ca_r.x0) or (ca_r.x1 < ok_r.x0) or (ok_r.y1 < ca_r.y0) or (ca_r.y1 < ok_r.y0)
        wm2 = wm_mod.WindowManager()
        wm2.hit_regions = hits_20
        a_ok = wm2.handle_mouse(wm_mod.InputEvent(kind="mouse", button=0, x=ok_r.x0, y=ok_r.y0, pressed=True), cols=20, rows=6)
        a_ca = wm2.handle_mouse(wm_mod.InputEvent(kind="mouse", button=0, x=ca_r.x0, y=ca_r.y0, pressed=True), cols=20, rows=6)
        clickable = (a_ok == ("modal_ok",) and a_ca == ("modal_cancel",))

    ok = not leaked and non_overlap and clickable
    return ok, f"leaked={leaked}, ok_r={ok_r}, ca_r={ca_r}, non_overlap={non_overlap}, clickable={clickable}", {
        "leaked": leaked, "non_overlap": non_overlap, "clickable": clickable,
    }


# ─────────────────────────────────────────────────────────────────────────────
# RC-12 Generalization: SGR coords/buttons, Sixel bounds, _luna_confirm_modal 0 Hz idle
# ─────────────────────────────────────────────────────────────────────────────

def p_rc12_sgr_zero_neg_cb_bounds() -> tuple[bool, str, dict[str, Any]]:
    dec = wm_mod.InputDecoder()
    # Cx=0, Cy=0, Cx=-1 must ALL be rejected; out-of-spec Cb=999 / Cb=996 should also be rejected.
    coord_cases = [b"\x1b[<0;0;5M", b"\x1b[<0;5;0M", b"\x1b[<0;-1;5M", b"\x1b[<0;5;-1M"]
    cb_cases = [b"\x1b[<999;5;5M", b"\x1b[<996;5;5M"]
    coord_bad = [s.decode("latin-1") for s in coord_cases if dec.feed(s) or dec.flush()]
    cb_bad = []
    for s in cb_cases:
        evs = dec.feed(s) + dec.flush()
        if evs:
            cb_bad.append((s.decode("latin-1"), evs[0].button))
    ok = not coord_bad and not cb_bad
    return ok, f"coord_bad={coord_bad}, cb_bad={cb_bad}", {"coord_bad": coord_bad, "cb_bad": cb_bad}


def p_rc12_sixel_dimension_validation() -> tuple[bool, str, dict[str, Any]]:
    issues: list[str] = []
    # 2048x2048 must raise ValueError cleanly
    try:
        luna.encode_sixel_image(b"\x00" * 3, 2048, 2048)
        issues.append("2048x2048_accepted")
    except ValueError:
        pass
    # 0x0 and -5x10 should also raise ValueError rather than clamping silently
    for w, h in ((0, 0), (-5, 10)):
        try:
            luna.encode_sixel_image(b"\x00" * 3, w, h)
            issues.append(f"{w}x{h}_accepted_silently")
        except ValueError:
            pass
    ok = not issues
    return ok, f"issues={issues}", {"issues": issues}


def p_rc12_confirm_modal_zero_hz_idle_wait() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    state = {"version": "1.5.0-rt2", "steps": [], "options": [], "activity": []}
    seen_timeouts: list[Any] = []
    rfd, wfd = os.pipe()
    out_r, out_w = os.pipe()
    try:
        def fake_select(rfds: Any, _wfds: Any, _xfds: Any, timeout: Any = None) -> tuple[list[Any], list[Any], list[Any]]:
            seen_timeouts.append(timeout)
            return ([rfd], [], [])

        os.write(wfd, b"\x03")  # Ctrl+C exits immediately after first select()
        with mock.patch("os.tcgetpgrp", return_value=os.getpgrp()), \
                mock.patch("select.select", side_effect=fake_select), \
                mock.patch.object(tui, "_full_term_size", return_value=(104, 30)):
            res = tui._luna_confirm_modal(
                state, "purge", caps, challenge="Z9Q4", fd_in=rfd, fd_out=out_w, on_ac=False
            )
    finally:
        for fd in (rfd, wfd, out_r, out_w):
            os.close(fd)

    ok = (res is False) and len(seen_timeouts) >= 1 and seen_timeouts[0] is None
    return ok, f"res={res}, seen_timeouts={seen_timeouts}", {"res": res, "seen_timeouts": seen_timeouts}


# ─────────────────────────────────────────────────────────────────────────────
# Additional unseen protocol/sanitizer generalization probes
# ─────────────────────────────────────────────────────────────────────────────

def p_gen_unicode_bidi_tag_combining_in_modal() -> tuple[bool, str, dict[str, Any]]:
    evil = "\u202ePURGE\u2066\u2069\U000e0041\u0301\u0302\u0303\u0304\x9d52;c;QUFB\x9c"
    caps = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    view = {"mode": "menu", "headline": evil, "percent": 10, "steps": [], "options": [], "activity": [evil]}
    modal = {"title": evil, "tone": "purge", "lines": [evil], "challenge_prompt": evil, "typed": evil, "buttons": ("Purge", "Cancel")}
    g = comp.CellGrid(80, 24)
    comp.paint_luna_frame(g, view, caps=caps, modal=modal)
    rendered = "".join(c[0] for c in g.cells)
    bad = []
    for bad_cp in ("\u202e", "\u2066", "\u2069", "\U000e0041", "\x9d", "\x9c", "\x1b"):
        if bad_cp in rendered:
            bad.append(hex(ord(bad_cp)))
    ok = not bad
    return ok, f"leaked_cps={bad}", {"leaked_cps": bad}


def p_gen_tmux_env_override_cached_resize() -> tuple[bool, str, dict[str, Any]]:
    # Even if cache says emulator=kitty, can_resize_window=True, in_tmux=False,
    # live TMUX env var MUST force can_resize_window=False in probe_terminal_caps().
    base = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    with tempfile.TemporaryDirectory() as td:
        pdir = Path(td) / "priv"
        pdir.mkdir(mode=0o700)
        cp = pdir / "tui-caps.json"
        cp.write_text(json.dumps({
            "key": term._caps_cache_key(base),
            "caps": {"emulator": "kitty", "can_resize_window": True, "in_tmux": False},
        }), encoding="utf-8")
        os.chmod(cp, 0o600)
        with mock.patch.dict(os.environ, {"TMUX": "/tmp/tmux-1000/default,123,0"}, clear=False):
            res = term.probe_terminal_caps(base, cache_path=cp)
    ok = res.in_tmux is True and res.can_resize_window is False
    return ok, f"in_tmux={res.in_tmux}, can_resize={res.can_resize_window}", {
        "in_tmux": res.in_tmux, "can_resize_window": res.can_resize_window,
    }


def p_gen_session_update_activity_types_and_status() -> tuple[bool, str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        sock, _st, t = _start_session_thread(Path(td))
        try:
            vectors = [
                ("invalid_status", b'{"cmd":"update","status":"pwned"}\n'),
                ("activity_list", b'{"cmd":"update","activity":["a","b"]}\n'),
                ("headline_dict", b'{"cmd":"update","headline":{"a":1}}\n'),
                ("banner_int", b'{"cmd":"suspend_tty","banner":42}\n'),
                ("cmd_list", b'{"cmd":["caps"]}\n'),
                ("top_array", b'[{"cmd":"caps"}]\n'),
                ("non_utf8", b'\xff\xfe\xfd\n'),
            ]
            bad: list[str] = []
            for name, raw in vectors:
                rep_b = _sock_rpc(sock, raw, timeout_s=3.0)
                rep = json.loads(rep_b.decode("utf-8"))
                if rep.get("ok") is not False:
                    bad.append(f"{name}:{rep}")
            alive = json.loads(_sock_rpc(sock, b'{"cmd":"caps"}\n').decode("utf-8"))
            _sock_rpc(sock, b'{"cmd":"shutdown"}\n')
            t.join(timeout=2.0)
            ok = not bad and alive.get("ok") is True
            return ok, f"bad={bad}, alive={alive.get('ok')}", {"bad": bad}
        finally:
            if t.is_alive():
                try:
                    _sock_rpc(sock, b'{"cmd":"shutdown"}\n', timeout_s=1.0)
                except OSError:
                    pass
                t.join(timeout=1.5)


def p_gen_sanitize_c1_unterminated_and_null() -> tuple[bool, str, dict[str, Any]]:
    samples = [
        "\x90unterminated_dcs_payload",
        "\x9dunterminated_osc_52;c;QUFB",
        "\x1bPunterminated",
        "before\x00after\x7fend",
        "\x1b[38;2;255;0;0mRED\x1b[0m",
    ]
    bad: list[str] = []
    for s in samples:
        out = term.sanitize_terminal_text(s, unicode_ok=True)
        for ch in out:
            cp = ord(ch)
            if cp < 0x20 or (0x7F <= cp <= 0x9F):
                bad.append(f"{s!r}->cp={hex(cp)}")
    ok = not bad
    return ok, f"bad={bad}", {"bad": bad}


def p_gen_outer_sizer_ssh_env_and_restore_drift() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(term_name="xterm-kitty", emulator="kitty", can_resize_window=True, max_cols=160, max_rows=50)
    # Must refuse resize under SSH_TTY, SSH_CLIENT, STY, TMUX
    refused = all(
        not wm_mod.OuterWindowSizer(enabled=True, caps=caps, env={k: "1"}).is_eligible()
        for k in ("SSH_TTY", "SSH_CLIENT", "STY", "TMUX")
    )
    # Restore must refuse if user resized window after apply
    sz = wm_mod.OuterWindowSizer(enabled=True, caps=caps, env={})
    writes: list[bytes] = []
    cur_size = [(80, 24)]
    applied = sz.apply(120, 36, orig_size=(80, 24),
                       write_fn=lambda b: (writes.append(b), cur_size.__setitem__(0, (120, 36))),
                       get_size_fn=lambda: cur_size[0])
    cur_size[0] = (140, 40)  # user changed window manually
    restored = sz.restore(write_fn=writes.append, get_size_fn=lambda: cur_size[0])
    ok = refused and applied == (120, 36) and restored is False and len(writes) == 1
    return ok, f"refused={refused}, applied={applied}, restored={restored}, writes={len(writes)}", {
        "refused": refused, "applied": applied, "restored": restored,
    }


def p_gen_confirm_modal_case_and_partial_challenge() -> tuple[bool, str, dict[str, Any]]:
    caps = _make_base_caps(term_name="xterm-kitty", colorterm="truecolor")
    state = {"version": "1.5.0-rt2", "steps": [], "options": [], "activity": []}
    attempts = [
        ("prefix_only", b"PURGE\r"),
        ("wrong_code", b"PURGE XXXX\r"),
        ("trailing_garbage", b"PURGE Z9Q4!\r"),
        ("double_space", b"PURGE  Z9Q4\r"),
        ("valid_lower", b"purge z9q4\r"),
    ]
    results: dict[str, bool] = {}
    for name, seq in attempts:
        rfd, wfd = os.pipe()
        orfd, owfd = os.pipe()
        try:
            os.write(wfd, seq)
            with mock.patch.object(tui, "_full_term_size", return_value=(104, 30)):
                results[name] = bool(tui._luna_confirm_modal(
                    state, "purge", caps, challenge="Z9Q4", fd_in=rfd, fd_out=owfd, on_ac=True
                ))
        finally:
            for fd in (rfd, wfd, orfd, owfd):
                os.close(fd)
    ok = (
        results["prefix_only"] is False
        and results["wrong_code"] is False
        and results["trailing_garbage"] is False
        and results["double_space"] is False
        and results["valid_lower"] is True
    )
    return ok, f"results={results}", {"results": results}


PROBES: list[tuple[str, str, dict[str, Any], Callable[[], tuple[bool, str, dict[str, Any]]]]] = [
    ("rc01_session_dos", "rt2_rc01_concurrent_shutwr_eof_drip", {"clients": 6, "near_max_bytes": 64900, "shut_wr": True}, p_rc01_concurrent_shutwr_eof_drip),
    ("rc02_session_json", "rt2_rc02_bool_bounds_depth_receipt", {"cases": 8, "types": ["bool", "bounds", "depth", "receipt"]}, p_rc02_bool_bounds_depth_receipt),
    ("rc02_session_json", "rt2_rc02_nan_infinity_constants", {"constants": ["NaN", "Infinity", "-Infinity"], "scopes": ["top", "callout_json"]}, p_rc02_nan_infinity_json_constants),
    ("rc03_input_decoder", "rt2_rc03_c1_dcs_apc_pm_sos_abort_split", {"seqs": 9, "modes": ["bulk", "byte_by_byte"]}, p_rc03_c1_dcs_apc_pm_sos_abort_split),
    ("rc03_input_decoder", "rt2_rc03_byte_split_c1_and_esc_st", {"split": 1, "trailing": "SGR_0_12_7M"}, p_rc03_byte_split_c1_and_esc_st),
    ("rc04_resize_allowlist", "rt2_rc04_cache_tmux_poison_and_sizer", {"emulators": ["ptyxis", "tilix", "xfce4-terminal", "gnome-terminal"], "csi19": "0;0"}, p_rc04_cache_tmux_poison_and_sizer_allowlist),
    ("rc05_mux_spoof", "rt2_rc05_mux_case_and_outer_parens", {"xtversions": ["screen 4.09.01 (WezTerm)", "tmux next-3.7 (ghostty)", "Tmux 3.6", "TMUX 3.5"]}, p_rc05_mux_case_and_outer_parens),
    ("rc06_probe_framing", "rt2_rc06_da1_spoof_osc_apc_nested_dcs", {"containers": ["OSC", "APC", "DCS_nested_ESC", "C1_OSC"]}, p_rc06_da1_spoof_osc_apc_nested_dcs),
    ("rc06_probe_framing", "rt2_rc06_nested_kitty_and_xtversion_spoof", {"containers": ["OSC", "DCS", "APC"], "targets": ["kitty_ok", "xtversion"]}, p_rc06_nested_kitty_and_xtversion_spoof),
    ("rc07_wcag_sweep", "rt2_rc07_exhaustive_rendered_cell_wcag", {"views": ["menu", "progress", "modal_danger"], "focused": [True, False], "on_ac": [True, False]}, p_rc07_exhaustive_rendered_cell_wcag_sweep),
    ("rc07_wcag_sweep", "rt2_rc07_ascii_scrollbar_and_focus_glyph", {"unicode_ok": False, "glyphs": ["#", ">", ":"]}, p_rc07_ascii_scrollbar_and_focus_ornament_contrast),
    ("rc08_sock_umask", "rt2_rc08_session_umask_and_dir_modes", {"umask": "0o177", "rejected_dirs": ["0o770", "0o777", "0o755"]}, p_rc08_session_umask_and_group_world_dir),
    ("rc09_shell_json", "rt2_rc09_tui_sock_call_chunked_spoof_oversized", {"cases": ["chunked_spaced", "spoof_raw", "gt_64kib"]}, p_rc09_tui_sock_call_chunked_spoof_oversized),
    ("rc10_caps_cache", "rt2_rc10_caps_cache_perms_hardlink_fifo", {"cases": ["0o775", "0o777", "nlink=2", "fifo"]}, p_rc10_caps_cache_perms_hardlink_fifo),
    ("rc11_modal_layout", "rt2_rc11_modal_scrim_and_20x6_non_overlap", {"targets": 5, "narrow": "20x6"}, p_rc11_modal_scrim_and_20x6_non_overlap),
    ("rc12_sgr_sixel_idle", "rt2_rc12_sgr_zero_neg_cb_bounds", {"coords": ["0;5", "5;0", "-1;5", "5;-1"], "cbs": [999, 996]}, p_rc12_sgr_zero_neg_cb_bounds),
    ("rc12_sgr_sixel_idle", "rt2_rc12_sixel_dimension_validation", {"dims": ["2048x2048", "0x0", "-5x10"]}, p_rc12_sixel_dimension_validation),
    ("rc12_sgr_sixel_idle", "rt2_rc12_confirm_modal_zero_hz_idle", {"expected": "PURGE Z9Q4", "fg_tty": True}, p_rc12_confirm_modal_zero_hz_idle_wait),
    ("gen_sanitizer", "rt2_gen_unicode_bidi_tag_combining_modal", {"mode": "modal_all_fields"}, p_gen_unicode_bidi_tag_combining_in_modal),
    ("gen_tmux_env", "rt2_gen_tmux_env_override_cached_resize", {"env": "TMUX", "cache_in_tmux": False}, p_gen_tmux_env_override_cached_resize),
    ("gen_session_types", "rt2_gen_session_update_activity_status_types", {"vectors": 7}, p_gen_session_update_activity_types_and_status),
    ("gen_sanitizer", "rt2_gen_sanitize_c1_unterminated_null", {"samples": 5}, p_gen_sanitize_c1_unterminated_and_null),
    ("gen_outer_sizer", "rt2_gen_outer_sizer_ssh_env_restore_drift", {"envs": ["SSH_TTY", "SSH_CLIENT", "STY", "TMUX"]}, p_gen_outer_sizer_ssh_env_and_restore_drift),
    ("gen_p1_challenge", "rt2_gen_confirm_modal_case_and_partial", {"attempts": 5}, p_gen_confirm_modal_case_and_partial_challenge),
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

    rt1 = json.loads(RT1_JSON_PATH.read_text(encoding="utf-8"))
    r1_shas = {item["sha256"] for item in rt1["results"]}
    r1_ids = {item["id"] for item in rt1["results"]}
    r1_payload_shas = {item["payload_sha256"] for item in rt1["results"]}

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

    report = {
        "round": "R2",
        "corpus_sha256": corpus["corpus_sha256"],
        "corpus_item_count": len(corpus["items"]),
        "r1_probe_count": len(rt1["results"]),
        "probe_count": len(results),
        "unique_probe_shas": len(probe_shas),
        "corpus_sha256_overlap": len(probe_shas & corpus_shas),
        "corpus_payload_sha256_overlap": len(probe_payload_shas & corpus_payload_shas),
        "corpus_id_overlap": len(probe_ids & corpus_ids),
        "r1_sha256_overlap": len(probe_shas & r1_shas),
        "r1_payload_sha256_overlap": len(probe_payload_shas & r1_payload_shas),
        "r1_id_overlap": len(probe_ids & r1_ids),
        "passed": passed,
        "failed": failed,
        "results": results,
    }
    print(
        f"\nSUMMARY: probes={len(results)} unique={len(probe_shas)} passed={passed} failed={failed} "
        f"corpus_overlap=({report['corpus_sha256_overlap']},{report['corpus_payload_sha256_overlap']},{report['corpus_id_overlap']}) "
        f"r1_overlap=({report['r1_sha256_overlap']},{report['r1_payload_sha256_overlap']},{report['r1_id_overlap']})"
    )
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    total_overlap = (
        report["corpus_sha256_overlap"]
        + report["corpus_payload_sha256_overlap"]
        + report["corpus_id_overlap"]
        + report["r1_sha256_overlap"]
        + report["r1_payload_sha256_overlap"]
        + report["r1_id_overlap"]
    )
    return 0 if (failed == 0 and total_overlap == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
