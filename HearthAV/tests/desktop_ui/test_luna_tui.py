# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive unit & integration tests for LunaTUI v1 (Session 15)."""
from __future__ import annotations

import argparse
import inspect
import json
import os
from pathlib import Path
import pty
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop_themes  # noqa: E402
import installer_tui as tui  # noqa: E402
import installer_tui_compositor as comp  # noqa: E402
import installer_tui_luna as luna  # noqa: E402
import installer_tui_session as session_mod  # noqa: E402
import installer_tui_term as term  # noqa: E402
import installer_tui_wm as wm_mod  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[3]


def _sample_state(log_path: str = "/tmp/hearthav-test.log") -> dict:
    return {
        "mode": "menu",
        "version": "1.0",
        "headline": "Choose your protection",
        "percent": 42,
        "installed": False,
        "specs": [{"label": "OS", "value": "Pop!_OS 24.04"}],
        "steps": [
            {"title": "Packages", "status": "ok"},
            {"title": "Build Core", "status": "running"},
            {"title": "Desktop", "status": "pending"},
        ],
        "options": [
            {"id": "unified", "label": "Unified Core", "enabled": True, "available": True},
            {"id": "watch", "label": "Live Watch", "enabled": True, "available": True},
            {"id": "rescue", "label": "Offline Rescue", "enabled": False, "available": True},
        ],
        "activity": ["Checking signatures...", "Ready."],
        "log_path": log_path,
    }


def _is_green_dominant(rgb: int) -> bool:
    r, g, b = (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF
    return g > r + 20 and g > b + 20


class LunaPaletteAndMediaTests(unittest.TestCase):
    def test_token_parity_with_desktop_themes(self):
        colors = desktop_themes.LUNA.colors
        for key in ("paper", "ink", "muted", "edge", "hover", "focus", "primary", "on_primary", "display", "light"):
            self.assertEqual(luna.LUNA_TOKENS[key].lower(), getattr(colors, key).lower(), f"token mismatch: {key}")

    def test_wcag_contrast_and_safety_semantics(self):
        results = luna.verify_luna_contrast(5.05)
        self.assertTrue(results)
        for name, ratio, ok in results:
            self.assertTrue(ok, f"WCAG pair {name} failed: {ratio:.2f} < 5.05")
        self.assertTrue(_is_green_dominant(luna.button_palette("primary_cta")["bg"]))
        for role in ("secondary", "warning_recovery", "uninstall", "purge", "danger"):
            bg = luna.button_palette(role)["bg"]
            self.assertFalse(_is_green_dominant(bg), f"role {role} must not use green ({hex(bg)})")

    def test_bliss_canvas_cache_and_dither_determinism(self):
        luna.clear_bliss_cache()
        t0 = time.perf_counter()
        c1 = luna.render_bliss_canvas(120, 36, seed=40217, dither_256=False)
        cold_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(len(c1), 120 * 36)
        self.assertLess(cold_ms, 50.0)
        c2 = luna.render_bliss_canvas(120, 36, seed=40217, dither_256=False)
        self.assertIs(c1, c2)
        d1 = luna.bayer4_dither_rgb(0x4080C0, 3, 5, spread=18)
        d2 = luna.bayer4_dither_rgb(0x4080C0, 3, 5, spread=18)
        self.assertEqual(d1, d2)
        self.assertEqual(luna.blend_src_over(0xFFFFFF, 0x000000, 0.0), 0x000000)
        self.assertEqual(luna.blend_src_over(0xFFFFFF, 0x000000, 1.0), 0xFFFFFF)


class TerminalProbeTests(unittest.TestCase):
    def test_da1_probe_roundtrip_and_render_tiers(self):
        base = term.detect_terminal_caps(env={"TERM": "xterm-ghostty", "COLORTERM": "truecolor"}, is_tty=True)
        reply = (
            b"\x1b[?2026;2$y\x1bP>|ghostty 1.2.0\x1b\\\x1b[6;16;8t\x1b[9;50;160t"
            b"\x1b[?1006;2$y\x1b[?1004;2$y\x1b_Gi=31;OK\x1b\\\x1b[?62;4;22c"
        )
        master, slave = pty.openpty()
        stop = threading.Event()

        def responder():
            r, _, _ = select.select([master], [], [], 0.3)
            if r and not stop.is_set():
                _ = os.read(master, 4096)
                os.write(master, reply)

        thr = threading.Thread(target=responder, daemon=True)
        thr.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cache = Path(tmp) / "tui-caps.json"
                caps = term.probe_terminal_caps(base, fd_in=slave, fd_out=slave, cache_path=cache, timeout_ms=100)
                self.assertEqual(caps.emulator, "ghostty")
                self.assertTrue(caps.sync_output)
                self.assertTrue(caps.kitty_graphics)
                self.assertTrue(caps.osc94_progress)
                self.assertEqual(term.resolve_render_tier(caps), "T4")
                self.assertEqual(stat.S_IMODE(cache.lstat().st_mode), 0o600)
                # Cached reload hits private 0600 file without re-probing.
                cached = term.probe_terminal_caps(base, fd_in=slave, fd_out=slave, cache_path=cache, timeout_ms=5)
                self.assertEqual(cached.emulator, "ghostty")
        finally:
            stop.set()
            thr.join(timeout=0.3)
            os.close(master)
            os.close(slave)

    def test_t4_requires_raster_gfx_not_sextants_only(self):
        sextant_only = term.TerminalCaps(
            color_tier="truecolor", unicode_ok=True, interactive=True,
            term="xterm-256color", colorterm="truecolor", sextants_ok=True,
            kitty_graphics=False, sixel_graphics=False,
        )
        self.assertEqual(term.resolve_render_tier(sextant_only), "T3")
        with_sixel = term.TerminalCaps(
            color_tier="truecolor", unicode_ok=True, interactive=True,
            term="xterm-256color", colorterm="truecolor", sixel_graphics=True,
        )
        self.assertEqual(term.resolve_render_tier(with_sixel), "T4")

    def test_probe_4096_cap_xtversion_escape_rejection_and_symlink_cache(self):
        base = term.detect_terminal_caps(env={"TERM": "xterm-256color", "COLORTERM": "truecolor"}, is_tty=True)
        oversized = b" " * 4100 + b"\x1bP>|ghostty 1.2.0\x1b\\\x1b[?62c"
        parsed = term.parse_probe_response(oversized, base)
        self.assertNotEqual(parsed.emulator, "ghostty")
        hostile_xt = b"\x1bP>|ghostty\x1b]52;c;evil\x07\x1b\\\x1b[?62c"
        parsed_h = term.parse_probe_response(hostile_xt, base)
        self.assertEqual(parsed_h.emulator, "")
        self.assertNotIn("\x1b", parsed_h.emulator_version)
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text('{"key":{},"caps":{}}', encoding="utf-8")
            link = Path(tmp) / "tui-caps.json"
            link.symlink_to(real)
            self.assertIsNone(term._load_caps_cache(link, base))


class CompositorAndWMTests(unittest.TestCase):
    def test_cellgrid_wide_cjk_trojan_source_diff_and_single_write(self):
        grid = comp.CellGrid(40, 6)
        grid.put_text(1, 0, "漢字test\u202eEVIL\x1b]52;c;abc\x07", 0xFFFFFF, 0x000000)
        self.assertTrue(grid.get_cell(2, 0)[3] & comp.ATTR_WIDE_TRAIL)
        row_text = "".join(grid.get_cell(x, 0)[0] for x in range(40))
        self.assertNotIn("\u202e", row_text)
        self.assertNotIn("\x1b", row_text)
        for ch in row_text:
            self.assertNotIn(unicodedata.category(ch), ("Cc", "Cf"))

        caps = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                 term="xterm-ghostty", colorterm="truecolor", sync_output=True)
        st = _sample_state()
        g1 = comp.CellGrid(100, 30)
        g2 = comp.CellGrid(100, 30)
        comp.paint_luna_frame(g1, st, caps=caps, spin_idx=0)
        st2 = {**st, "percent": 43}
        comp.paint_luna_frame(g2, st2, caps=caps, spin_idx=1)
        full_b = comp.diff_frames(None, g2, tier="truecolor", sync_output=True)
        diff_b = comp.diff_frames(g1, g2, tier="truecolor", sync_output=True)
        self.assertTrue(diff_b.startswith(b"\x1b[?2026h") and diff_b.endswith(b"\x1b[?2026l"))
        self.assertGreaterEqual(len(full_b) / max(1, len(diff_b)), 5.0)
        rfd, wfd = os.pipe()
        try:
            self.assertEqual(comp.write_frame(wfd, diff_b), 1)
        finally:
            os.close(rfd)
            os.close(wfd)

    def test_paint_luna_frame_extreme_viewports_and_tiers(self):
        st = _sample_state()
        for tier, term_name, uni in (
            ("truecolor", "xterm-ghostty", True),
            ("256color", "xterm-256color", True),
            ("16color", "linux", False),
            ("mono", "vt100", False),
            ("none", "dumb", False),
        ):
            caps = term.TerminalCaps(color_tier=tier, unicode_ok=uni, interactive=(term_name != "dumb"),
                                     term=term_name, colorterm="truecolor" if tier == "truecolor" else "")
            for cols, rows in ((15, 2), (40, 12), (80, 24), (120, 36), (240, 80)):
                grid = comp.CellGrid(cols, rows)
                hits = comp.paint_luna_frame(grid, st, caps=caps, modal={"title": "Confirm", "lines": ["OK?"]})
                self.assertIsInstance(hits, list)
                if term_name == "linux":
                    for g, _fg, _bg, _a in grid.cells:
                        self.assertTrue(g.isascii(), f"non-ASCII glyph {g!r} leaked on TERM=linux")

    def test_wm_lifecycle_dc_1002h_and_mouse_p1_challenge(self):
        lc = comp.TerminalLifecycle(on_ac=False, hover_motion=True)
        self.assertIn("\x1b[?1002h", lc.enter_sequence())
        self.assertNotIn("\x1b[?1003h", lc.enter_sequence())
        self.assertFalse(wm_mod.OuterWindowSizer().is_eligible())
        ring = wm_mod.FocusRing(["a", "b", "c"])
        self.assertEqual(ring.next(), "b")
        self.assertEqual(ring.prev(), "a")
        self.assertEqual(ring.end(), "c")
        self.assertEqual(ring.home(), "a")

        # Mouse click on [Confirm] MUST NOT bypass typed P1+ challenge.
        caps = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                 term="xterm-ghostty", colorterm="truecolor")
        wm = wm_mod.WindowManager()
        rfd, wfd = os.pipe()
        out_r, out_w = os.pipe()
        try:
            # Prime modal hit regions first to know exact modal_ok coordinates.
            probe_grid = comp.CellGrid(100, 30)
            probe_hits = comp.paint_luna_frame(
                probe_grid, _sample_state(), caps=caps,
                modal=tui._build_confirm_modal("purge", "HEARTH-ABCD", ""),
            )
            ok_hit = next(h for h in probe_hits if h.kind == "modal_ok")
            # Click modal_ok with empty challenge, then press Esc to cancel safely.
            os.write(wfd, f"\x1b[<0;{ok_hit.x0 + 1};{ok_hit.y0 + 1}M\x1b[<0;{ok_hit.x0 + 1};{ok_hit.y0 + 1}m\x1b".encode())
            with patch.object(tui, "_full_term_size", return_value=(100, 30)):
                confirmed = tui._luna_confirm_modal(
                    _sample_state(), "purge", caps, challenge="HEARTH-ABCD",
                    fd_in=rfd, fd_out=out_w, wm=wm,
                )
            self.assertFalse(confirmed)
        finally:
            for fd in (rfd, wfd, out_r, out_w):
                os.close(fd)


class CmdRunSigwinchAndCLITests(unittest.TestCase):
    def test_cmd_run_sigwinch_immediate_reflow_under_dc_interval(self):
        src = inspect.getsource(tui.cmd_run)
        self.assertIn("SigwinchWakeup", src)
        self.assertIn("winch.fd", src)
        self.assertIn("sel.register", src)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "state.json"
            state_file.write_text(json.dumps(_sample_state(str(root / "run.log"))), encoding="utf-8")
            args = argparse.Namespace(
                state=str(state_file), step=1, pct_start=10, pct_end=90,
                headline="Test", detail="", allow_warn=False, verbose=False,
                force_color=False, ascii=True, theme="classic", auto_size_terminal=False,
                command=[sys.executable, "-c", "import time; time.sleep(0.65)"],
            )
            redraw_times: list[float] = []
            real_draw = tui._draw_run_frame

            def spy_draw(*a, **kw):
                redraw_times.append(time.monotonic())
                return real_draw(*a, **kw)

            def fire_winch():
                time.sleep(0.10)
                os.kill(os.getpid(), signal.SIGWINCH)

            t = threading.Thread(target=fire_winch, daemon=True)
            t0 = time.monotonic()
            t.start()
            with patch.object(tui, "_interactive", return_value=True), \
                    patch.object(tui, "_read_power_policy", return_value=(False, 1.5)), \
                    patch.object(tui, "_draw_run_frame", side_effect=spy_draw), \
                    patch.object(sys.stdout, "write", return_value=0), \
                    patch.object(sys.stdout, "flush", return_value=None):
                rc = tui.cmd_run(args)
            t.join(timeout=1.0)
            self.assertEqual(rc, 0)
            # First draw must fire right after the 0.10s SIGWINCH (+16ms coalesce), well before 0.65s exit or 1.5s DC interval.
            self.assertGreaterEqual(len(redraw_times), 2)
            self.assertLess(redraw_times[0] - t0, 0.35)

    def test_cli_theme_flags_and_shell_quarantine_intact(self):
        main_src = inspect.getsource(tui.main)
        self.assertIn("--theme", main_src)
        self.assertIn("--auto-size-terminal", main_src)
        script = REPO_ROOT / "install-hearthav.sh"
        head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:20])
        self.assertTrue(head.startswith("#!/bin/bash -p"))
        self.assertIn("/usr/bin/env -i", head)
        self.assertIn("[[ ! -o privileged ]]", head)
        self.assertNotIn("LD_PRELOAD", head)
        for p in _paths.installer_script_paths(REPO_ROOT):
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{p}: {res.stderr}")


class SessionServerTests(unittest.TestCase):
    def _send(self, sock_path: Path, raw: bytes) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(str(sock_path))
            s.sendall(raw)
            data = s.recv(65536)
            return json.loads(data.decode("utf-8").strip())
        finally:
            s.close()

    def test_session_refuses_root_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            st_file = Path(tmp) / "state.json"
            st_file.write_text(json.dumps(_sample_state()), encoding="utf-8")
            args = argparse.Namespace(sock=str(Path(tmp) / "s.sock"), state=str(st_file),
                                      theme="xp", auto_size_terminal=False, alt_screen=False,
                                      force_color=False, ascii=True)
            with patch("os.geteuid", return_value=0):
                with self.assertRaises(PermissionError):
                    tui.cmd_session(args)
            target = Path(tmp) / "real"
            target.write_text("x", encoding="utf-8")
            link = Path(tmp) / "link.sock"
            link.symlink_to(target)
            args.sock = str(link)
            with self.assertRaises(PermissionError):
                tui.cmd_session(args)

    def test_session_socket_perms_commands_oversize_and_unlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            st_file = Path(tmp) / "state.json"
            st_file.write_text(json.dumps(_sample_state(str(Path(tmp) / "s.log"))), encoding="utf-8")
            sock_path = Path(tmp) / "tui.sock"
            args = argparse.Namespace(sock=str(sock_path), state=str(st_file),
                                      theme="classic", auto_size_terminal=False, alt_screen=False,
                                      force_color=False, ascii=True)
            err: list[BaseException] = []

            def run_srv():
                try:
                    tui.cmd_session(args)
                except BaseException as exc:
                    err.append(exc)

            thr = threading.Thread(target=run_srv, daemon=True)
            thr.start()
            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(sock_path.exists())
                self.assertEqual(stat.S_IMODE(sock_path.lstat().st_mode), 0o600)

                r_caps = self._send(sock_path, b'{"cmd":"caps"}\n')
                self.assertTrue(r_caps["ok"])
                self.assertIn("render_tier", r_caps["result"])

                r_upd = self._send(sock_path, b'{"cmd":"update","percent":77,"headline":"Almost done"}\n')
                self.assertTrue(r_upd["ok"])
                self.assertEqual(r_upd["result"]["percent"], 77)

                r_sus = self._send(sock_path, b'{"cmd":"suspend_tty"}\n')
                self.assertTrue(r_sus["ok"])
                r_res = self._send(sock_path, b'{"cmd":"resume_tty"}\n')
                self.assertTrue(r_res["ok"])

                r_big = self._send(sock_path, b"A" * (tui.MAX_SESSION_MSG + 16) + b"\n")
                self.assertFalse(r_big["ok"])
                self.assertIn("too large", r_big["error"])

                r_shut = self._send(sock_path, b'{"cmd":"shutdown"}\n')
                self.assertTrue(r_shut["ok"])
            finally:
                thr.join(timeout=3.0)
            self.assertEqual(err, [])
            self.assertFalse(sock_path.exists())


class BlueHardeningRegressionTests(unittest.TestCase):
    """Permanent regression tests covering Round 1 Red-Team findings RC-01..RC-12 and polish notes."""

    def _start_session(self, tmp: Path):
        os.chmod(tmp, 0o700)
        st_file = tmp / "state.json"
        st_file.write_text(json.dumps(_sample_state(str(tmp / "s.log"))), encoding="utf-8")
        sock_path = tmp / "tui.sock"
        args = argparse.Namespace(sock=str(sock_path), state=str(st_file),
                                  theme="classic", auto_size_terminal=False, alt_screen=False,
                                  force_color=False, ascii=True)
        thr = threading.Thread(target=tui.cmd_session, args=(args,), daemon=True)
        thr.start()
        deadline = time.monotonic() + 3.0
        while not sock_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(sock_path.exists())
        return sock_path, st_file, thr

    def _rpc(self, sock_path: Path, raw: bytes, timeout_s: float = 4.0) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout_s)
        try:
            s.connect(str(sock_path))
            s.sendall(raw)
            buf = bytearray()
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
            return json.loads(buf.decode("utf-8").strip())
        finally:
            s.close()

    def test_rc01_slowloris_drip_deadline(self):
        with tempfile.TemporaryDirectory() as td:
            sock, _st, thr = self._start_session(Path(td))
            try:
                stop = threading.Event()

                def drip():
                    sd = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sd.connect(str(sock))
                    try:
                        for b in b'{"cmd":"caps"}\n':
                            if stop.is_set():
                                break
                            sd.sendall(bytes([b]))
                            time.sleep(0.35)
                    except OSError:
                        pass
                    finally:
                        sd.close()

                tdrip = threading.Thread(target=drip, daemon=True)
                tdrip.start()
                time.sleep(0.1)
                t0 = time.monotonic()
                rep = self._rpc(sock, b'{"cmd":"caps"}\n', timeout_s=6.0)
                waited = time.monotonic() - t0
                stop.set()
                tdrip.join(timeout=2.0)
                self.assertTrue(rep["ok"])
                self.assertLess(waited, 2.5)
                self._rpc(sock, b'{"cmd":"shutdown"}\n')
            finally:
                thr.join(timeout=3.0)

    def test_rc02_malformed_depth_and_type_payloads(self):
        with tempfile.TemporaryDirectory() as td:
            sock, st_file, thr = self._start_session(Path(td))
            try:
                bad_payloads = [
                    (b"[" * 2500) + (b"]" * 2500) + b"\n",
                    b'{"cmd":"update","step":"bad"}\n',
                    b'{"cmd":"update","step":true}\n',
                    b'{"cmd":"update","step":99}\n',
                    b'{"cmd":"update","percent":"oops"}\n',
                    b'{"cmd":"update","percent":true}\n',
                    b'{"cmd":"update","activity":123}\n',
                    b'{"cmd":"update","callout_json":"{bad"}\n',
                    b'{"cmd":"finish","receipt":123}\n',
                ]
                for payload in bad_payloads:
                    rep = self._rpc(sock, payload)
                    self.assertFalse(rep["ok"], f"expected failure for {payload[:40]!r}")
                saved = json.loads(st_file.read_text(encoding="utf-8"))
                self.assertIsInstance(saved["percent"], int)
                self.assertEqual(saved["percent"], 42)
                self.assertTrue(self._rpc(sock, b'{"cmd":"caps"}\n')["ok"])
                self._rpc(sock, b'{"cmd":"shutdown"}\n')
            finally:
                thr.join(timeout=3.0)

    def test_rc03_and_rc12_input_decoder_hardening(self):
        dec = wm_mod.InputDecoder()
        evs = dec.feed(b"\x1b\x1b[A") + dec.flush()
        self.assertEqual([(e.kind, e.value) for e in evs], [("key", "Esc"), ("key", "Up")])
        for seq in (b"\x1bP>|xterm(p)\x1b\\", b"\x1b]52;c;QUFB\x07", b"\x9d52;c;QUFB\x9c", b"\x9fAPCp\x9c"):
            self.assertEqual(wm_mod.InputDecoder().feed(seq) + wm_mod.InputDecoder().flush(), [])
        self.assertEqual(wm_mod.InputDecoder().feed(b"\x1b[<0;0;0M"), [])

    def test_rc04_rc05_rc06_rc10_term_and_sizer_hardening(self):
        base = term.detect_terminal_caps(env={"TERM": "xterm-256color", "COLORTERM": "truecolor"}, is_tty=True)
        # RC-05: tmux 3.4 (kitty) must be tmux, not kitty.
        spoof = term.parse_probe_response(b"\x1bP>|tmux 3.4 (kitty)\x1b\\\x1b[?62;22c", base)
        self.assertEqual(spoof.emulator, "tmux")
        self.assertTrue(spoof.in_tmux)
        self.assertFalse(spoof.can_resize_window)
        self.assertFalse(spoof.osc94_progress)
        # RC-06: embedded DA1 inside DCS must not set sixel_graphics.
        dcs_da = term.parse_probe_response(b"\x1bP>|xterm(spoof\x1b[?62;4c)\x1b\\\x1b[?62;22c", base)
        self.assertFalse(dcs_da.sixel_graphics)
        # RC-04: allowlist & default ceiling on OuterWindowSizer.
        for bad_emu, tname in (("gnome-terminal", "xterm-256color"), ("spoofed", "xterm-256color"), ("kitty", "tmux-256color")):
            c = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                  term=tname, colorterm="truecolor", emulator=bad_emu, can_resize_window=True)
            self.assertFalse(wm_mod.OuterWindowSizer(enabled=True, caps=c, env={}).is_eligible())
        ok_c = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                 term="xterm-256color", colorterm="truecolor", emulator="kitty", can_resize_window=True)
        self.assertEqual(wm_mod.OuterWindowSizer(enabled=True, caps=ok_c, env={}).clamp_target(9999, 9999), (240, 80))
        # RC-04 & RC-10: caps cache re-validates allowlist and rejects symlinked parent.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            real = d / "real"
            real.mkdir(mode=0o700)
            link = d / "link"
            link.symlink_to(real)
            cache = real / "tui-caps.json"
            cache.write_text(json.dumps({
                "key": term._caps_cache_key(base),
                "caps": {"emulator": "gnome-terminal", "can_resize_window": True},
            }), encoding="utf-8")
            os.chmod(cache, 0o600)
            self.assertIsNone(term._load_caps_cache(link / "tui-caps.json", base))
            loaded = term._load_caps_cache(cache, base)
            self.assertIsNotNone(loaded)
            self.assertFalse(loaded.can_resize_window)

    def test_rc07_wcag_all_live_pairs_and_sixel_cap(self):
        checked = {name: (ratio, ok) for name, ratio, ok in luna.verify_luna_contrast(5.05)}
        for req in ("caption_min", "caption_max", "danger_button_hi", "footer_spec"):
            self.assertIn(req, checked)
            self.assertTrue(checked[req][1], f"{req} contrast {checked[req][0]:.2f} < 5.05")
        with self.assertRaises(ValueError):
            luna.encode_sixel_image(b"", 2048, 2048)

    def test_rc08_umask_bind_and_private_parent_check(self):
        src = inspect.getsource(session_mod.run_session)
        bind_idx = src.find("srv.bind(str(sock_path))")
        self.assertGreater(bind_idx, 0)
        self.assertIn("os.umask(0o177)", src[max(0, bind_idx - 200):bind_idx + 120])
        with tempfile.TemporaryDirectory() as td:
            pub = Path(td) / "pub"
            pub.mkdir(mode=0o755)
            os.chmod(pub, 0o755)
            with self.assertRaises(PermissionError):
                session_mod._validate_session_sock_path(pub / "tui.sock")

    def test_rc09_shell_tui_sock_call_json_parse(self):
        import re
        text = _paths.read_installer_lib("lib_tui.sh", REPO_ROOT)
        m = re.search(r"^tui_sock_call\(\)\s*\{.*?^\}", text, re.M | re.S)
        self.assertIsNotNone(m)
        fn = m.group(0)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            os.chmod(d, 0o700)
            sock = d / "tui.sock"
            reply_box = [b'{"ok":false,"raw":"ok":true}\n']
            stop = threading.Event()

            def srv():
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
                        c.recv(4096)
                        c.sendall(reply_box[0])
                s.close()

            t = threading.Thread(target=srv, daemon=True)
            t.start()
            try:
                script = f'{fn}\nPY_BIN="{sys.executable}"\nTUI_SOCK="{sock}"\nTUI_SESSION_PID="$$"\ntui_sock_call \'{{"cmd":"x"}}\'\n'
                r_spoof = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
                self.assertEqual(r_spoof.returncode, 1)
                reply_box[0] = b'{"ok": true}\n'
                r_ws = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
                self.assertEqual(r_ws.returncode, 0)
            finally:
                stop.set()
                t.join(timeout=1.5)

    def test_rc11_modal_scrim_and_compact_20x6_buttons(self):
        caps = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                 term="xterm-256color", colorterm="truecolor")
        wm = wm_mod.WindowManager()
        g = comp.CellGrid(100, 30)
        hits = comp.paint_luna_frame(g, _sample_state(), caps=caps,
                                     modal=tui._build_confirm_modal("purge", "ABCD", ""))
        wm.hit_regions = hits
        bg = next(h for h in hits if h.kind == "btn_install")
        self.assertEqual(wm.hit_at(bg.x0, bg.y0).kind, "modal_scrim")
        g_narrow = comp.CellGrid(20, 6)
        narrow_hits = comp.paint_luna_frame(g_narrow, _sample_state(), caps=caps,
                                            modal=tui._build_confirm_modal("uninstall", "ABCD", ""))
        kinds = {h.kind for h in narrow_hits}
        self.assertIn("modal_ok", kinds)
        self.assertIn("modal_cancel", kinds)

    def test_polish_confirm_modal_zero_hz_idle_fg_tty(self):
        src = inspect.getsource(tui._luna_confirm_modal)
        self.assertIn("is_fg_tty", src)
        self.assertIn("0.25 if dec._in_esc else None", src)

    def test_rc2_01_to_06_generalization_regressions(self):
        # RC2-01: Nested Kitty APC and XTVERSION inside OSC/DCS/APC must be ignored.
        base = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                 term="xterm-256color", colorterm="truecolor")
        for raw in (
            b"\x1b]0;\x1b_Gi=31;OK\x1b\\\x07\x1b[?62;22c",
            b"\x1bP>|foo\x1b_Gi=31;OK\x1b\\\x1b\\\x1b[?62;22c",
            b"\x1b]0;\x1bP>|kitty 0.40\x1b\\\x07\x1b[?62;22c",
            b"\x1b_G\x1bP>|wezterm 2024\x1b\\\x1b\\\x1b[?62;22c",
        ):
            parsed = term.parse_probe_response(raw, base)
            self.assertFalse(parsed.kitty_graphics)
            self.assertEqual(parsed.emulator, "")
            self.assertFalse(parsed.can_resize_window)
        # RC2-02 & RC2-06: Strict RFC-8259 JSON rejects NaN/Infinity; suspend_tty checks banner type.
        with self.assertRaises(ValueError):
            session_mod._strict_json_loads('{"extra": NaN}')
        with self.assertRaises(ValueError):
            session_mod._strict_json_loads('{"extra": Infinity}')
        rep, _ = session_mod._handle_session_request(
            {"cmd": "suspend_tty", "banner": 42},
            {"caps": base, "state_path": "", "lifecycle": None, "suspended": False, "front": None, "on_ac": True},
        )
        self.assertFalse(rep["ok"])
        # RC2-03: Invalid SGR 1006 button codes rejected.
        dec = wm_mod.InputDecoder()
        self.assertEqual(dec.feed(b"\x1b[<999;5;5M"), [])
        self.assertEqual(dec.feed(b"\x1b[<996;5;5M"), [])
        # RC2-04: Zero Sixel dimensions raise ValueError instead of clamping to 1x1.
        with self.assertRaises(ValueError):
            luna.encode_sixel_image(b"\x00" * 3, 0, 0)
        # RC2-05: T3 ASCII scrollbar & focus chevron meet WCAG >= 5.05:1 with zero low-contrast '#'.
        caps_asc = term.TerminalCaps(color_tier="truecolor", unicode_ok=False, interactive=True,
                                     term="xterm-kitty", colorterm="truecolor")
        g = comp.CellGrid(104, 30)
        comp.paint_luna_frame(g, {**_sample_state(), "focused_id": "btn_install", "activity": [f"l{i}" for i in range(40)]},
                              caps=caps_asc, focused=True, on_ac=True)
        for y in range(30):
            for x in range(104):
                ch, fg, bg, _ = g.get_cell(x, y)
                if ch in ("#", ">", ":") and fg >= 0 and bg >= 0:
                    self.assertGreaterEqual(luna.wcag_contrast_ratio(fg, bg), 5.05, (x, y, ch, hex(fg), hex(bg)))

    def test_luna_callout_rendering_wcag_and_no_alloy_fallback(self):
        caps_tc = term.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True,
                                    term="xterm-256color", colorterm="truecolor")
        for tone, expected_badge in (
            ("fail", "ERROR"),
            ("warn", "CHECK STATUS"),
            ("ok", "COMPLETE"),
            ("preview", "PREVIEW"),
        ):
            st = _sample_state("/home/self/.local/state/hearthav-desktop/install.log")
            st["mode"] = "preview" if tone == "preview" else "install"
            st["callout"] = {
                "title": f"Step 3 {tone} notice",
                "tone": tone,
                "lines": [
                    "./gate.bpf.c:705:23: error: defined with too many args",
                    "Install clang 14+ and re-run ./install-hearthav.sh.",
                    f"Full log: {st['log_path']}",
                ],
            }
            if tone == "fail":
                st["steps"][1]["status"] = "fail"
            g = comp.CellGrid(104, 30)
            comp.paint_luna_frame(g, st, caps=caps_tc, focused=True, on_ac=True)
            flat = "\n".join("".join(g.get_cell(x, y)[0] for x in range(104)) for y in range(30))
            self.assertIn(expected_badge, flat)
            self.assertIn(st["log_path"], flat)
            self.assertIn("defined with too many args", flat)
            self.assertNotIn("Ar Lorg Dóchais", flat)
            # Every rendered text cell in callout panel must satisfy WCAG >= 5.05:1 and never leak green on fail/warn.
            for y in range(30):
                for x in range(104):
                    ch, fg, bg, _ = g.get_cell(x, y)
                    if ch not in (" ", "▀", "▄", "▌", "▐", "╭", "╮", "╰", "╯", "─", "│", "◢", "░") and fg >= 0 and bg >= 0:
                        if x >= 27 and 2 <= y <= 27:
                            ratio = luna.wcag_contrast_ratio(fg, bg)
                            self.assertGreaterEqual(ratio, 5.05, (tone, x, y, ch, hex(fg), hex(bg), ratio))
                            if tone in ("fail", "warn"):
                                self.assertFalse(_is_green_dominant(bg), (tone, x, y, ch, hex(bg)))

        # Verify T0 plain fallback keeps title, root cause, and log path.
        caps_t0 = term.TerminalCaps(color_tier="none", unicode_ok=False, interactive=True, term="dumb", colorterm="")
        g0 = comp.CellGrid(60, 6)
        st_fail = _sample_state("/tmp/t0-install.log")
        st_fail["callout"] = {
            "title": "Step 3 stopped (exit 1)",
            "tone": "fail",
            "lines": ["./gate.bpf.c:705:23: error: defined with too many args", "Full log: /tmp/t0-install.log"],
        }
        comp.paint_luna_frame(g0, st_fail, caps=caps_t0)
        flat0 = "\n".join("".join(g0.get_cell(x, y)[0] for x in range(60)) for y in range(6))
        self.assertIn("Step 3 stopped (exit 1)", flat0)
        self.assertIn("defined with too many args", flat0)
        self.assertIn("/tmp/t0-install.log", flat0)

        # Verify _finish_run_output stays in Luna XP (never passes use_luna=False) on fail callout.
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "state.json"
            st = _sample_state(str(Path(tmp) / "install.log"))
            sp.write_text(json.dumps(st), encoding="utf-8")
            args = argparse.Namespace(state=str(sp), pct_end=52, allow_warn=False, verbose=False)
            seen_luna = []
            def fake_draw(state, caps, use_luna, **kw):
                seen_luna.append((use_luna, kw.get("move_cursor_bottom"), state["callout"]["tone"]))
                return None
            with patch.object(tui, "_draw_run_frame", side_effect=fake_draw):
                tui._finish_run_output(
                    st, st["steps"], 1, 1, "00:05", args, Path(st["log_path"]),
                    "error: failed to run custom build command",
                    "./gate.bpf.c:705:23: error: defined with too many args",
                    ["subprocess.CalledProcessError: Command failed"],
                    "", True, caps_tc, True, None, True, 0,
                    specific_error="./gate.bpf.c:705:23: error: defined with too many args",
                )
            self.assertEqual(seen_luna, [(True, True, "fail")])

    def test_error_root_cause_classifier_install2_replay(self):
        self.assertEqual(term.classify_error_line("./gate.bpf.c:705:23: error: defined with too many args"), "specific")
        self.assertEqual(term.classify_error_line("error[E0382]: borrow of moved value: `root_dirs`"), "specific")
        self.assertEqual(term.classify_error_line("sudo: a password is required"), "specific")
        self.assertEqual(term.classify_error_line("error: failed to run custom build command for `hearth-bpf v0.1.0`"), "summary")
        self.assertEqual(term.classify_error_line("subprocess.CalledProcessError: Command '['cargo']' returned non-zero exit status 101."), "wrapper")
        lines = term.build_failure_callout_lines(
            "./gate.bpf.c:705:23: error: defined with too many args",
            "error: failed to run custom build command for `hearth-bpf v0.1.0`",
            "./gate.bpf.c:1066:23: error: too many args to @alias_unresolved_scope",
            ["subprocess.CalledProcessError: Command '['cargo']' returned non-zero exit status 101."],
            "/home/self/.local/state/hearthav-desktop/install.log",
        )
        self.assertEqual(lines[0], "./gate.bpf.c:705:23: error: defined with too many args")
        self.assertTrue(all("CalledProcessError" not in ln for ln in lines))
        self.assertEqual(lines[-1], "Full log: /home/self/.local/state/hearthav-desktop/install.log")

    def test_cmd_run_allow_warn_returns_zero_on_child_error_and_nonzero_on_cancel(self):
        import signal
        import subprocess
        import time

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_path = d / "state.json"
            log_path = d / "purge.log"
            state_path.write_text(json.dumps({
                "mode": "purge",
                "log_path": str(log_path),
                "percent": 0,
                "steps": [{"title": "Step 1", "status": "pending", "detail": ""}],
            }), encoding="utf-8")

            # Child exits non-zero under --allow-warn: step marked "warn" and cmd_run exits 0
            # so `set -euo pipefail` in lib_uninstall.sh continues to remaining steps.
            res = subprocess.run(
                [
                    sys.executable, "-B", str(_paths.source_path("installer_tui.py")), "run",
                    "--state", str(state_path), "--step", "0", "--pct-start", "0", "--pct-end", "25",
                    "--allow-warn", "--ascii", "--",
                    sys.executable, "-c", "import sys; print('soft warning'); sys.exit(1)",
                ],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(st["steps"][0]["status"], "warn")
            self.assertEqual(st["percent"], 25)

            # Cancellation (SIGTERM) must still return non-zero even with --allow-warn.
            pid_file = d / "child.pid"
            proc = subprocess.Popen(
                [
                    sys.executable, "-B", str(_paths.source_path("installer_tui.py")), "run",
                    "--state", str(state_path), "--step", "0", "--allow-warn", "--ascii", "--",
                    sys.executable, "-c",
                    f"import os, pathlib, time; pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(30)",
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 5.0
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(pid_file.exists())
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 128 + signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
