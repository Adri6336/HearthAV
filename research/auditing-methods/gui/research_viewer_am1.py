#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-time GTK 3 Scientific Research Viewer for HearthAudit v1 (Session 18).

Displays 10 KPI cards, falsifiable hypotheses (H1-H12), KVM benchmark cycles,
live event stream, and git/agent branch topology. Auto-refreshes every 1.0 s
from atomic JSON/JSONL state files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import gi
gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

RESEARCH_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"

CSS = b"""
window.root-bg { background-color: #0b1830; color: #eef4ff; }
.hdr { background: linear-gradient(180deg, #1b4d89, #0e2e57 60%, #09203f); border-bottom: 2px solid #4c86cf; padding: 12px 18px; }
.title-lg { font-size: 14.5pt; font-weight: 700; color: #ffffff; }
.sub-sm { font-size: 9pt; color: #dbeafe; }
.card { background-color: #102448; border: 1px solid #3560a8; border-radius: 8px; padding: 8px 10px; }
.kpi-lbl { font-size: 7.8pt; color: #9ec0f8; font-weight: 600; }
.kpi-val { font-size: 12.5pt; font-weight: 700; color: #ffffff; }
.kpi-sub { font-size: 7.5pt; color: #87ecaf; }
.badge-run { background: #297f21; color: #fff; border-radius: 5px; padding: 3px 10px; font-weight: 700; }
.badge-done { background: #16620f; color: #fff; border-radius: 5px; padding: 3px 10px; font-weight: 700; }
"""


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default
    except Exception:
        return default


def _tail_events(limit: int = 100) -> list[dict[str, Any]]:
    if not EVENTS_FILE.is_file():
        return []
    try:
        lines = EVENTS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
        return [json.loads(ln) for ln in reversed(lines) if ln.strip()]
    except Exception:
        return []


def _fmt_val(val: Any, unit: str) -> str:
    if val is None:
        return "—"
    if isinstance(val, float):
        if unit in {"%", " ms"}:
            return f"{val:.2f}{unit}"
        return f"{val:.4f}{unit}" if abs(val) < 1.0 and unit == "" else f"{val:.3f}{unit}"
    return f"{val}{unit}"


class Viewer(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="HearthAudit v1 (Session 18) — Scientific Research Viewer")
        self.set_default_size(1420, 860)
        self.get_style_context().add_class("root-bg")
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.add(vbox)

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        hdr.get_style_context().add_class("hdr")
        tbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.lbl_title = Gtk.Label(
            xalign=0,
            label="HearthAudit v1 (Session 18) — Scalable, Falsifiable Scientific Auditing for HearthAV",
        )
        self.lbl_title.get_style_context().add_class("title-lg")
        self.lbl_phase = Gtk.Label(xalign=0)
        self.lbl_phase.get_style_context().add_class("sub-sm")
        tbox.pack_start(self.lbl_title, False, False, 0)
        tbox.pack_start(self.lbl_phase, False, False, 0)
        hdr.pack_start(tbox, True, True, 0)
        self.lbl_status = Gtk.Label(label="RUNNING")
        self.lbl_status.get_style_context().add_class("badge-run")
        hdr.pack_end(self.lbl_status, False, False, 0)
        vbox.pack_start(hdr, False, False, 0)

        self.kpi_grid = Gtk.Grid(column_spacing=8, row_spacing=8, margin_start=12, margin_end=12)
        self.kpi_grid.set_column_homogeneous(True)
        vbox.pack_start(self.kpi_grid, False, False, 0)

        nb = Gtk.Notebook(margin_start=12, margin_end=12, margin_bottom=12)
        vbox.pack_start(nb, True, True, 0)

        self.hyp_store = Gtk.ListStore(str, str, str, str, str)
        self.hyp_view = self._make_tree(self.hyp_store, [("ID", 64), ("Cycle", 130), ("Title", 400), ("Status", 110), ("Evidence", 540)])
        nb.append_page(self._scroll(self.hyp_view), Gtk.Label(label="Hypotheses (H1–H12)"))

        self.bench_store = Gtk.ListStore(str, str, str, str)
        self.bench_view = self._make_tree(self.bench_store, [("Cycle", 180), ("Env", 100), ("Description", 440), ("Summary", 540)])
        nb.append_page(self._scroll(self.bench_view), Gtk.Label(label="Benchmark Cycles"))

        self.ev_store = Gtk.ListStore(str, str, str, str)
        self.ev_view = self._make_tree(self.ev_store, [("Timestamp", 170), ("Kind", 120), ("Actor", 200), ("Message", 760)])
        nb.append_page(self._scroll(self.ev_view), Gtk.Label(label="Live Events"))

        self.ag_store = Gtk.ListStore(str, str, str)
        self.ag_view = self._make_tree(self.ag_store, [("Agent Role", 360), ("Branch", 320), ("Status", 140)])
        nb.append_page(self._scroll(self.ag_view), Gtk.Label(label="Agents & Branches"))

        self.refresh()
        GLib.timeout_add(1000, self.refresh)

    def _scroll(self, widget: Gtk.Widget) -> Gtk.ScrolledWindow:
        sw = Gtk.ScrolledWindow()
        sw.add(widget)
        return sw

    def _make_tree(self, store: Gtk.ListStore, cols: list[tuple[str, int]]) -> Gtk.TreeView:
        tv = Gtk.TreeView(model=store)
        for i, (title, width) in enumerate(cols):
            rnd = Gtk.CellRendererText()
            rnd.set_property("ellipsize", Pango.EllipsizeMode.END)
            col = Gtk.TreeViewColumn(title, rnd, text=i)
            col.set_min_width(width)
            col.set_resizable(True)
            tv.append_column(col)
        return tv

    def refresh(self) -> bool:
        state = _read_json(STATE_FILE, {})
        git = state.get("git", {})
        self.lbl_phase.set_text(
            f"{state.get('current_phase', '—')}  |  Branch: {git.get('current_branch', '—')} ({git.get('head_sha', '—')})"
            f"  |  VM runs: {state.get('vm_runs', 0)}  |  Updated: {state.get('updated_at', '—')}"
        )
        st = state.get("status", "RUNNING")
        self.lbl_status.set_text(st)
        ctx = self.lbl_status.get_style_context()
        ctx.remove_class("badge-run")
        ctx.remove_class("badge-done")
        ctx.add_class("badge-done" if st == "COMPLETE" else "badge-run")

        for ch in self.kpi_grid.get_children():
            self.kpi_grid.remove(ch)
        for idx, k in enumerate(state.get("kpis", [])):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.get_style_context().add_class("card")
            l1 = Gtk.Label(xalign=0, label=k["label"])
            l1.get_style_context().add_class("kpi-lbl")
            l2 = Gtk.Label(xalign=0, label=_fmt_val(k["current"], k["unit"]))
            l2.get_style_context().add_class("kpi-val")
            l3 = Gtk.Label(xalign=0, label=f"C0: {_fmt_val(k['baseline'], k['unit'])}  →  Gate: {_fmt_val(k['target'], k['unit'])}")
            l3.get_style_context().add_class("kpi-sub")
            box.pack_start(l1, False, False, 0)
            box.pack_start(l2, False, False, 0)
            box.pack_start(l3, False, False, 0)
            self.kpi_grid.attach(box, idx % 5, idx // 5, 1, 1)
        self.kpi_grid.show_all()

        self.hyp_store.clear()
        for h in _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", []):
            ev = h.get("vm_evidence") or h.get("conclusion") or h.get("acceptance_criteria") or ""
            self.hyp_store.append([h["id"], h.get("cycle", ""), h.get("title", ""), h.get("status", ""), ev])

        self.bench_store.clear()
        for c in reversed(_read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])):
            self.bench_store.append([c.get("cycle_id", ""), c.get("env", "KVM"), c.get("description", ""), json.dumps(c.get("summary", {}), sort_keys=True)])

        self.ev_store.clear()
        for ev in _tail_events(120):
            self.ev_store.append([ev.get("ts", ""), ev.get("kind", ""), ev.get("actor", ""), ev.get("message", "")])

        self.ag_store.clear()
        for a in state.get("agents", []):
            self.ag_store.append([a.get("role", ""), a.get("branch", ""), a.get("status", "")])
        return True


def main() -> int:
    win = Viewer()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
