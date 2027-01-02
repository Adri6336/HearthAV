# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Tier C desktop UI, steam.py, and LunaTUI security fixes."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
import desktop_processes  # noqa: F401
import installer_tui_compositor as comp
import installer_tui_luna as luna
import installer_tui_session as sess
import installer_tui_term as term
import steam


class TestTierCUiTuiRegressions(unittest.TestCase):
    """Offline deterministic regressions covering Tier C5 UI/TUI hardening."""

    def test_lunatui_grid_and_bliss_canvas_clamp_dimensions(self) -> None:
        grid = comp.CellGrid(99999, 99999)
        self.assertEqual(grid.cols, comp.MAX_GRID_COLS)
        self.assertEqual(grid.rows, comp.MAX_GRID_ROWS)
        grid.resize(5000, 5000)
        self.assertEqual(len(grid.cells), comp.MAX_GRID_COLS * comp.MAX_GRID_ROWS)
        canvas = luna.render_bliss_canvas(1024, 1024)
        self.assertEqual(len(canvas), 512 * 256)

    def test_terminal_sanitizer_strips_variation_selectors(self) -> None:
        s = "ok\uFE0F\uFE00\U000E0100\U000E01EF!"
        cleaned = term.sanitize_terminal_text(s)
        self.assertEqual(cleaned, "ok!")

    def test_session_socket_validator_rejects_symlink_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            sock_dir = link_dir / "inner"
            sock_dir.mkdir(mode=0o700)
            with self.assertRaises(PermissionError):
                sess._validate_session_sock_path(sock_dir / "tui.sock")

    def test_steam_rejects_root_and_unsafe_xauthority(self) -> None:
        from types import SimpleNamespace
        import stat

        with patch.object(os, "geteuid", return_value=0):
            with self.assertRaises(ValueError):
                steam.launch()
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            link = home / ".Xauthority"
            link.symlink_to("/etc/passwd")
            with patch.dict(os.environ, {"XAUTHORITY": str(link)}):
                self.assertIsNone(steam._verified_xauthority(home))
            with patch.dict(os.environ, {"XAUTHORITY": f"{home}/a:b"}):
                self.assertIsNone(steam._verified_xauthority(home))
            with patch.dict(os.environ, {"XAUTHORITY": f"{home}/a,b"}):
                self.assertIsNone(steam._verified_xauthority(home))
            other = home / "other.auth"
            other.write_bytes(b"fixture")
            real_lstat = Path.lstat

            def lstat_wrong_uid(self):
                if self == other:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid() + 1)
                return real_lstat(self)

            with patch.dict(os.environ, {"XAUTHORITY": str(other)}), \
                 patch.object(Path, "lstat", lstat_wrong_uid):
                self.assertIsNone(steam._verified_xauthority(home))

    def test_steam_rejects_symlink_and_non_socket_display_paths(self) -> None:
        import stat
        from types import SimpleNamespace

        image = "a" * 64
        uid = os.getuid()
        other_uid = uid + 1
        wl_dir = f"/run/user/{uid}"
        wl_sock = f"{wl_dir}/wayland-9"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "real"
            target.write_bytes(b"x")
            sym = root / "sym"
            sym.symlink_to(target)
            real_lstat = Path.lstat

            def base_map():
                return {
                    "/tmp": SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0),
                    "/tmp/.X11-unix": SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0),
                    "/tmp/.X11-unix/X9": SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0),
                    "/run": SimpleNamespace(st_mode=stat.S_IFDIR | 0o0755, st_uid=0),
                    "/run/user": SimpleNamespace(st_mode=stat.S_IFDIR | 0o0755, st_uid=0),
                    wl_dir: SimpleNamespace(st_mode=stat.S_IFDIR | 0o0700, st_uid=uid),
                    wl_sock: SimpleNamespace(st_mode=stat.S_IFSOCK | 0o0600, st_uid=uid),
                }

            def run_with_map(env, entries):
                def fake_lstat(self):
                    key = str(self)
                    if key in entries:
                        value = entries[key]
                        if value is None:
                            raise FileNotFoundError(2, "No such file or directory", key)
                        return value
                    return real_lstat(self)

                with patch.dict(os.environ, env), patch.object(Path, "lstat", fake_lstat):
                    return steam.run(image, "hearthav", "gui", app=root, display=True)

            x11_env = {"WAYLAND_DISPLAY": "", "DISPLAY": ":9", "XAUTHORITY": "/missing"}
            wl_env = {"WAYLAND_DISPLAY": "wayland-9", "DISPLAY": "", "XAUTHORITY": "/missing"}

            # Positive controls: valid X11 (socket uid 0 and uid) and valid Wayland (0700, uid).
            for sock_uid in (0, uid):
                with self.subTest(case="x11_valid", sock_uid=sock_uid):
                    entries = base_map()
                    entries["/tmp/.X11-unix/X9"] = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=sock_uid)
                    cmd = run_with_map(x11_env, entries)
                    self.assertIn("/tmp/.X11-unix/X9:/tmp/.X11-unix/X9:ro", cmd)
                    self.assertIn("GDK_BACKEND=x11", cmd)

            cmd = run_with_map(wl_env, base_map())
            self.assertIn(f"{wl_sock}:/tmp/wayland-9:ro", cmd)
            self.assertIn("GDK_BACKEND=wayland", cmd)

            # Fail-closed X11 directory/socket checks.
            x11_bad = (
                ("missing_x11_dir", "/tmp/.X11-unix", None),
                ("missing_x11_sock", "/tmp/.X11-unix/X9", None),
                ("symlink_tmp", "/tmp", SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)),
                ("symlink_x11_dir", "/tmp/.X11-unix", SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)),
                ("nonsticky_x11_dir", "/tmp/.X11-unix", SimpleNamespace(st_mode=stat.S_IFDIR | 0o0777, st_uid=0)),
                ("wrong_uid_x11_dir", "/tmp/.X11-unix", SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=other_uid)),
                ("wrong_uid_x11_sock", "/tmp/.X11-unix/X9", SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=other_uid)),
                ("x11_sock_symlink", "/tmp/.X11-unix/X9", SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)),
                ("x11_sock_reg", "/tmp/.X11-unix/X9", SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)),
                ("x11_sock_fifo", "/tmp/.X11-unix/X9", SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_uid=0)),
                ("x11_sock_dir", "/tmp/.X11-unix/X9", SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)),
            )
            for label, key, value in x11_bad:
                with self.subTest(case=label):
                    entries = base_map()
                    entries[key] = value
                    with self.assertRaises(ValueError):
                        run_with_map(x11_env, entries)

            # Fail-closed Wayland directory/socket checks.
            wl_bad = (
                ("missing_wl_dir", wl_dir, None),
                ("symlink_run", "/run", SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)),
                ("symlink_run_user", "/run/user", SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)),
                ("symlink_wl_dir", wl_dir, SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=uid)),
                ("group_writable_wl_dir", wl_dir, SimpleNamespace(st_mode=stat.S_IFDIR | 0o0775, st_uid=uid)),
                ("world_writable_wl_dir", wl_dir, SimpleNamespace(st_mode=stat.S_IFDIR | 0o0777, st_uid=uid)),
                ("wrong_uid_wl_dir", wl_dir, SimpleNamespace(st_mode=stat.S_IFDIR | 0o0700, st_uid=other_uid)),
                ("wrong_uid_wl_sock", wl_sock, SimpleNamespace(st_mode=stat.S_IFSOCK | 0o0600, st_uid=other_uid)),
                ("wl_sock_symlink", wl_sock, SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=uid)),
                ("wl_sock_reg", wl_sock, SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=uid)),
                ("wl_sock_fifo", wl_sock, SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_uid=uid)),
                ("wl_sock_dir", wl_sock, SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=uid)),
            )
            for label, key, value in wl_bad:
                with self.subTest(case=label):
                    entries = base_map()
                    entries[key] = value
                    with self.assertRaises(ValueError):
                        run_with_map(wl_env, entries)

            # Real symlink on disk is directly rejected by _is_socket_nofollow.
            self.assertFalse(steam._is_socket_nofollow(sym))


if __name__ == "__main__":
    unittest.main()
