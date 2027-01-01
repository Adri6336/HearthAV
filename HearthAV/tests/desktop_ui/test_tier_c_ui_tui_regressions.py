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


if __name__ == "__main__":
    unittest.main()
