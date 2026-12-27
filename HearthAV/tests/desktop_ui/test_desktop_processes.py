# SPDX-License-Identifier: GPL-2.0-only
"""Headless unit tests for desktop_processes.ProcessesPageMixin."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

SRC = Path(__file__).resolve().parents[2] / "src"
for sub in ("desktop_ui", "monitoring", "hearthshell", "scanning", "audit_policy"):
    p = str(SRC / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import proc_inspect_rules as pir  # noqa: E402


class TestDesktopProcessesSource(unittest.TestCase):
    def test_mixin_syntax_and_zero_auto_scan(self) -> None:
        path = SRC / "desktop_ui" / "desktop_processes.py"
        text = path.read_text(encoding="utf-8")
        self.assertIn("class ProcessesPageMixin:", text)
        self.assertIn("Inspect Running Processes", text)
        self.assertIn("sanitize_single_line", text)
        self.assertNotIn("timeout_add", text)

    def test_desktop_wires_processes_page_and_isolation(self) -> None:
        text = (SRC / "desktop_ui" / "desktop.py").read_text(encoding="utf-8")
        self.assertIn("desktop_processes.ProcessesPageMixin", text)
        self.assertIn('"desktop_processes"', text)
        self.assertIn('("Processes", "utilities-system-monitor-symbolic")', text)
        self.assertIn("self.processes_page()", text)
        self.assertIn("self._proc_cancel_scan()", text)

    def test_pango_risk_markup_escaping_invariant(self) -> None:
        out = pir.sanitize_single_line("<script>\n[OK]</script>", escape_pango_xml=True)
        self.assertNotIn("<script>", out)
        self.assertNotIn("\n", out)


if __name__ == "__main__":
    unittest.main()
