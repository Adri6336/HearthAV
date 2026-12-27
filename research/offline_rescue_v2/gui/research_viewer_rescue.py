#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-time GTK 3 Scientific Research Viewer for HearthRescue v2 (Session 12).

Displays all 9 HearthRescue v2 KPIs (STR, BTFR, CVR, TTFCF, BEEP, THERM,
SENTINEL, UI/FRR, XVIEW) plus Overall Composite Score, live falsifiable
hypotheses (H1-H12) with ACCEPTED / REJECTED / REVISED verdicts, KVM benchmark
matrices, Metrics Spec, 46-citation Literature Review, and live event stream.
Auto-polls every 1.0 s.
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
SPEC_FILE = RESEARCH_ROOT / "DEFENSE_METRICS_SPEC.md"
LIT_FILE = RESEARCH_ROOT / "LITERATURE_REVIEW.md"

KPI_CARDS = (
    ("str_pct", "STR · Stealth", "%", False),
    ("btfr_pct", "BTFR · Twin FP", "%", True),
    ("cvr_pct", "CVR · ClamAV Cut", "%", False),
    ("ttfcf_s", "TTFCF · 1st Hit", "s", True),
    ("beep_pct", "BEEP · Battery", "%", False),
    ("therm_pct", "THERM · Safety", "%", False),
    ("sentinel_pct", "SENT · Fuzz", "%", False),
    ("uiinj_frr_pct", "UI/FRR · Honest", "%", False),
    ("xview_pct", "XVIEW · V_live", "%", False),
    ("overall_or_score_pct", "Overall", "%", False),
)

CSS = b"""
window.research-root { background-color: #0b111b; color: #e6eef8; }
.header-bar { background: linear-gradient(90deg, #1b1826, #30243d); border-bottom: 1px solid #59436e; padding: 12px 18px; }
.title-main { font-size: 15pt; font-weight: 700; color: #f8fafc; }
.subtitle-main { font-size: 9.5pt; color: #d8c8eb; }
.kpi-card { background-color: #151824; border: 1px solid #2e344d; border-radius: 8px; padding: 7px 8px; }
.kpi-label { font-size: 8pt; color: #9aa6ba; font-weight: 600; }
.kpi-value { font-size: 12.5pt; font-weight: 700; color: #f8fafc; }
.kpi-pos { font-size: 8pt; color: #4ade80; }
.kpi-neg { font-size: 8pt; color: #f87171; }
.mono-view { font-family: "Liberation Mono", monospace; font-size: 9.5pt; background-color: #090e17; color: #dbeafe; }
"""


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default
    except Exception:
        return default


def _read_events(limit: int = 80) -> list[dict[str, Any]]:
    if not EVENTS_FILE.is_file():
        return []
    rows = []
    for line in EVENTS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return list(reversed(rows))


class HearthRescueViewer(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="HearthRescue v2 (Session 12) — Live Research Viewer")
        self.set_default_size(1340, 800)
        self.get_style_context().add_class("research-root")
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(root)

        hdr = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        hdr.get_style_context().add_class("header-bar")
        self.lbl_title = Gtk.Label(label="HearthRescue v2 · Session 12 Scientific Dashboard", xalign=0)
        self.lbl_title.get_style_context().add_class("title-main")
        self.lbl_sub = Gtk.Label(label="Initializing…", xalign=0)
        self.lbl_sub.get_style_context().add_class("subtitle-main")
        hdr.pack_start(self.lbl_title, False, False, 0)
        hdr.pack_start(self.lbl_sub, False, False, 0)
        root.pack_start(hdr, False, False, 0)

        kpi_grid = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        kpi_grid.set_margin_start(10)
        kpi_grid.set_margin_end(10)
        kpi_grid.set_margin_top(8)
        kpi_grid.set_margin_bottom(8)
        self.kpi_widgets: dict[str, tuple[Gtk.Label, Gtk.Label]] = {}
        for key, label_txt, _unit, _low in KPI_CARDS:
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            card.get_style_context().add_class("kpi-card")
            lk = Gtk.Label(label=label_txt, xalign=0)
            lk.get_style_context().add_class("kpi-label")
            lv = Gtk.Label(label="—", xalign=0)
            lv.get_style_context().add_class("kpi-value")
            ld = Gtk.Label(label="base: —", xalign=0)
            ld.get_style_context().add_class("kpi-label")
            card.pack_start(lk, False, False, 0)
            card.pack_start(lv, False, False, 0)
            card.pack_start(ld, False, False, 0)
            kpi_grid.pack_start(card, True, True, 0)
            self.kpi_widgets[key] = (lv, ld)
        root.pack_start(kpi_grid, False, False, 0)

        nb = Gtk.Notebook()
        root.pack_start(nb, True, True, 0)

        self.hyp_store = Gtk.ListStore(str, str, str, str)
        hyp_tv = Gtk.TreeView(model=self.hyp_store)
        for idx, (col, w) in enumerate((("ID", 64), ("Status", 104), ("Title", 440), ("Evidence", 620))):
            r = Gtk.CellRendererText()
            r.set_property("ellipsize", Pango.EllipsizeMode.END)
            c = Gtk.TreeViewColumn(col, r, text=idx)
            c.set_fixed_width(w)
            c.set_resizable(True)
            hyp_tv.append_column(c)
        sw_h = Gtk.ScrolledWindow()
        sw_h.add(hyp_tv)
        nb.append_page(sw_h, Gtk.Label(label="Hypotheses"))

        self.bench_store = Gtk.ListStore(str, str, str, str, str, str, str, str, str)
        btv = Gtk.TreeView(model=self.bench_store)
        cols = (
            ("Cycle", 150), ("Overall", 75), ("STR", 65), ("BTFR", 65),
            ("CVR", 65), ("TTFCF", 65), ("BEEP", 65), ("THERM", 65), ("Description", 520),
        )
        for idx, (col, w) in enumerate(cols):
            r = Gtk.CellRendererText()
            c = Gtk.TreeViewColumn(col, r, text=idx)
            c.set_fixed_width(w)
            c.set_resizable(True)
            btv.append_column(c)
        sw_b = Gtk.ScrolledWindow()
        sw_b.add(btv)
        nb.append_page(sw_b, Gtk.Label(label="Benchmarks"))

        self.ev_buf = self._make_text_tab(nb, "Live Events")
        spec_buf = self._make_text_tab(nb, "Metrics Spec")
        spec_buf.set_text(SPEC_FILE.read_text(encoding="utf-8") if SPEC_FILE.is_file() else "")
        lit_buf = self._make_text_tab(nb, "Literature")
        lit_buf.set_text(LIT_FILE.read_text(encoding="utf-8") if LIT_FILE.is_file() else "")

        self.refresh()
        GLib.timeout_add(1000, self.refresh)

    def _make_text_tab(self, nb: Gtk.Notebook, title: str) -> Gtk.TextBuffer:
        tv = Gtk.TextView()
        tv.set_editable(False)
        tv.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        tv.get_style_context().add_class("mono-view")
        sw = Gtk.ScrolledWindow()
        sw.add(tv)
        nb.append_page(sw, Gtk.Label(label=title))
        return tv.get_buffer()

    def refresh(self) -> bool:
        state = _read_json(STATE_FILE, {})
        self.lbl_sub.set_text(
            f"Status: {state.get('status', '?')}  |  Phase: {state.get('current_phase', '?')}  |  "
            f"Branch: {state.get('git', {}).get('current_branch', '?')}  |  VM runs: {state.get('vm_lab', {}).get('runs', 0)}"
        )
        base = state.get("kpis", {}).get("baseline", {})
        curr = state.get("kpis", {}).get("current", {})
        for key, _lbl, unit, lower_better in KPI_CARDS:
            lv, ld = self.kpi_widgets[key]
            cv = curr.get(key)
            bv = base.get(key)
            lv.set_text(f"{cv:.2f}{unit}" if isinstance(cv, (int, float)) else "—")
            if isinstance(cv, (int, float)) and isinstance(bv, (int, float)):
                delta = cv - bv
                good = delta <= 0 if lower_better else delta >= 0
                ld.set_text(f"base {bv:.1f} ({delta:+.1f})")
                ctx = ld.get_style_context()
                ctx.remove_class("kpi-pos")
                ctx.remove_class("kpi-neg")
                ctx.add_class("kpi-pos" if good else "kpi-neg")
            else:
                ld.set_text("base: —")

        hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
        self.hyp_store.clear()
        for h in hyps:
            self.hyp_store.append([
                str(h.get("id", "")),
                str(h.get("status", "")),
                str(h.get("title", "")),
                str(h.get("vm_evidence", "")),
            ])

        benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
        self.bench_store.clear()
        for c in benches:
            s = c.get("summary", {})
            self.bench_store.append([
                str(c.get("cycle_id", "")),
                f"{s.get('overall_or_score_pct', 0):.2f}",
                f"{s.get('str_pct', 0):.2f}",
                f"{s.get('btfr_pct', 0):.2f}",
                f"{s.get('cvr_pct', 0):.2f}",
                f"{s.get('ttfcf_s', 0):.2f}",
                f"{s.get('beep_pct', 0):.2f}",
                f"{s.get('therm_pct', 0):.2f}",
                str(c.get("description", "")),
            ])

        ev_lines = [
            f"[{e.get('ts', '')}] {e.get('kind', '')} · {e.get('actor', '')}: {e.get('message', '')}"
            for e in _read_events()
        ]
        self.ev_buf.set_text("\n".join(ev_lines))
        return True


def main() -> int:
    win = HearthRescueViewer()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
