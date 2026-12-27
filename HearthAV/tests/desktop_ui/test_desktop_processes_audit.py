# SPDX-License-Identifier: GPL-2.0-only
"""Headless audit regression tests for desktop_processes.ProcessesPageMixin (M-Off2)."""

from __future__ import annotations

import importlib
from pathlib import Path
import sys
import threading
import types
import unittest

SRC = Path(__file__).resolve().parents[2] / "src"
for sub in ("desktop_ui", "monitoring", "hearthshell", "scanning", "audit_policy"):
    p = str(SRC / sub)
    if p not in sys.path:
        sys.path.insert(0, p)


class _FakeWidget:
    def __init__(self) -> None:
        self.sensitive = True
        self.visible = True
        self.text = ""
        self.fraction = 0.0

    def set_sensitive(self, val: bool) -> None:
        self.sensitive = bool(val)

    def show(self) -> None:
        self.visible = True

    def hide(self) -> None:
        self.visible = False

    def set_text(self, text: str) -> None:
        self.text = str(text)

    def get_text(self) -> str:
        return self.text

    def set_fraction(self, frac: float) -> None:
        self.fraction = float(frac)


class _FakeStore:
    def __init__(self) -> None:
        self.rows: dict[int, list[object]] = {}
        self.values: dict[tuple[object, int], object] = {}

    def clear(self) -> None:
        self.rows.clear()
        self.values.clear()

    def append(self, _parent: object, row: list[object]) -> int:
        pid = int(row[0])  # type: ignore[arg-type]
        self.rows[pid] = list(row)
        return pid

    def set_value(self, it: object, col: int, val: object) -> None:
        self.values[(it, col)] = val


class _FakeTreeView:
    def expand_all(self) -> None:
        pass


def _load_desktop_processes_headless():
    idle_queue: list[tuple[object, tuple[object, ...]]] = []

    fake_gi = types.ModuleType("gi")
    fake_gi.require_version = lambda *a, **kw: None  # type: ignore[attr-defined]
    fake_repo = types.ModuleType("gi.repository")
    fake_glib = types.ModuleType("GLib")
    fake_glib.idle_add = lambda fn, *args: (idle_queue.append((fn, args)), 1)[1]  # type: ignore[attr-defined]
    fake_gtk = types.ModuleType("Gtk")
    fake_gdk = types.ModuleType("Gdk")
    fake_pango = types.ModuleType("Pango")
    fake_repo.GLib = fake_glib  # type: ignore[attr-defined]
    fake_repo.Gtk = fake_gtk  # type: ignore[attr-defined]
    fake_repo.Gdk = fake_gdk  # type: ignore[attr-defined]
    fake_repo.Pango = fake_pango  # type: ignore[attr-defined]

    fake_alloy = types.ModuleType("alloy")
    fake_alloy.tone = lambda *a, **kw: None  # type: ignore[attr-defined]
    fake_widgets = types.ModuleType("desktop_widgets")
    for name in ("box", "button", "card", "label", "put", "scroll", "style", "themed_dialog"):
        setattr(fake_widgets, name, lambda *a, **kw: _FakeWidget())

    saved = {k: sys.modules.get(k) for k in ("gi", "gi.repository", "alloy", "desktop_widgets", "desktop_processes")}
    sys.modules["gi"] = fake_gi
    sys.modules["gi.repository"] = fake_repo
    sys.modules["alloy"] = fake_alloy
    sys.modules["desktop_widgets"] = fake_widgets
    sys.modules.pop("desktop_processes", None)
    try:
        mod = importlib.import_module("desktop_processes")
        return mod, idle_queue
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


class _FakeVerdict:
    def __init__(self, level: str) -> None:
        self.level = level


class _FakeExplanation:
    def __init__(self, tier: str, summary: str) -> None:
        self.epistemic_tier = tier
        self.summary = summary


class _FakeNode:
    def __init__(self, pid: int, level: str = "INFO", tier: str = "E2", summary: str = "ok") -> None:
        self.pid = pid
        self.ppid = 0
        self.comm = f"proc{pid}"
        self.state = "S"
        self.kthread_flag = 0
        self.verdict = _FakeVerdict(level)
        self.explanation = _FakeExplanation(tier, summary)
        self.spatial = types.SimpleNamespace(net_outbound=False, net_listen=False)


class _FakeSnap:
    def __init__(self, nodes: dict[int, _FakeNode]) -> None:
        self.nodes = nodes
        self.children: dict[int, list[int]] = {}
        self.unique_exec_count = len(nodes)
        self.ttft_ms = 5.0
        self.ttdc_ms = 12.0


class TestDesktopProcessesAudit(unittest.TestCase):
    def _make_page(self, mod):
        page = mod.ProcessesPageMixin()
        page.closed = False
        page._proc_cancel = None
        page._proc_snap = None
        page._proc_filter_mode = "All"
        page._proc_btn_run = _FakeWidget()
        page._proc_btn_cancel = _FakeWidget()
        page._proc_progress = _FakeWidget()
        page._proc_status = _FakeWidget()
        page._proc_search = _FakeWidget()
        page._proc_store = _FakeStore()
        page._proc_iters = {}
        page._proc_tv = _FakeTreeView()
        return page

    def _drain_idle(self, idle_queue):
        while idle_queue:
            fn, args = idle_queue.pop(0)
            fn(*args)

    def _join_worker(self):
        for t in list(threading.enumerate()):
            if t.name == "hearthproc-scan":
                t.join(timeout=2.0)

    def test_worker_exception_finishes_and_allows_subsequent_scan(self) -> None:
        mod, idle_queue = _load_desktop_processes_headless()
        page = self._make_page(mod)

        class _BoomInspector:
            def snapshot_tree(self):
                raise RuntimeError("procfs exploded")

        orig_inspector = mod.proc_inspect.ProcessInspector
        mod.proc_inspect.ProcessInspector = _BoomInspector
        try:
            page._proc_start_scan()
            self._join_worker()
            self._drain_idle(idle_queue)
        finally:
            mod.proc_inspect.ProcessInspector = orig_inspector

        # Must reset state so subsequent scans are not deadlocked.
        self.assertIsNone(page._proc_cancel)
        self.assertTrue(page._proc_btn_run.sensitive)
        self.assertFalse(page._proc_btn_cancel.sensitive)
        self.assertFalse(page._proc_btn_cancel.visible)
        self.assertFalse(page._proc_progress.visible)
        self.assertIn("Scan failed", page._proc_status.text)
        self.assertIn("procfs exploded", page._proc_status.text)

        # Second scan succeeds cleanly!
        node = _FakeNode(101, level="LOW", tier="E1", summary="initial summary")

        class _OkInspector:
            def snapshot_tree(self):
                return _FakeSnap({101: node})

            def stream_deep_scan(self, snap, on_update, cancel_event):
                node.explanation.summary = "deep summary"
                node.verdict.level = "HIGH"
                on_update(node)
                # Mutate node AFTER calling on_update to prove immutable copy was queued!
                node.explanation.summary = "mutated off-thread"
                node.verdict.level = "CRITICAL"

        mod.proc_inspect.ProcessInspector = _OkInspector
        try:
            page._proc_start_scan()
            self._join_worker()
            self._drain_idle(idle_queue)
        finally:
            mod.proc_inspect.ProcessInspector = orig_inspector

        self.assertIsNone(page._proc_cancel)
        self.assertTrue(page._proc_btn_run.sensitive)
        self.assertIn("Complete", page._proc_status.text)
        self.assertEqual(page._proc_store.values[(101, 1)], "HIGH")
        self.assertEqual(page._proc_store.values[(101, 4)], "deep summary")

    def test_closed_guards_prevent_ui_updates(self) -> None:
        mod, _ = _load_desktop_processes_headless()
        page = self._make_page(mod)
        page.closed = True
        page._proc_cancel = threading.Event()
        page._proc_status.set_text("unchanged")
        page._proc_btn_run.set_sensitive(False)

        snap = _FakeSnap({1: _FakeNode(1)})
        self.assertFalse(page._proc_apply_pass1(snap))
        self.assertIsNone(page._proc_snap)
        self.assertFalse(page._proc_update_row((1, "HIGH", "E1", "x"), 0.5))
        self.assertEqual(page._proc_store.values, {})
        self.assertFalse(page._proc_finish_scan(snap, False))
        self.assertIsNone(page._proc_cancel)
        self.assertEqual(page._proc_status.text, "unchanged")
        self.assertFalse(page._proc_btn_run.sensitive)


if __name__ == "__main__":
    unittest.main()
