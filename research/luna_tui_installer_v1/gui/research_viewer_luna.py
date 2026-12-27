#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-time GTK 3 Scientific Research Viewer for LunaTUI v1 (Session 15).

Displays 9 KPI cards (Composite + PROBE/DIFF/AESTH/REFLOW/POWER/INTERACT/COMPAT/SEC_ZREG),
falsifiable hypotheses (H1+), KVM benchmark cycles, live event stream, and git topology.
Auto-refreshes every 1.0 s from atomic JSON state files.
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
.hdr { background: linear-gradient(180deg, #2368dd, #0648cf 56%, #0637a7); border-bottom: 2px solid #6098f5; padding: 12px 18px; }
.title-lg { font-size: 15pt; font-weight: 700; color: #ffffff; }
.sub-sm { font-size: 9pt; color: #dbeafe; }
.card { background-color: #102448; border: 1px solid #3560a8; border-radius: 8px; padding: 8px 10px; }
.kpi-lbl { font-size: 8pt; color: #9ec0f8; font-weight: 600; }
.kpi-val { font-size: 13pt; font-weight: 700; color: #ffffff; }
.kpi-sub { font-size: 7.8pt; color: #87ecaf; }
.badge-run { background: #297f21; color: #fff; border-radius: 5px; padding: 3px 10px; font-weight: 700; }
.badge-done { background: #16620f; color: #fff; border-radius: 5px; padding: 3px 10px; font-weight: 700; }
"""


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default
    except Exception:
        return default


def _tail_events(limit: int = 80) -> list[dict[str, Any]]:
    if not EVENTS_FILE.is_file():
        return []
    try:
        lines = EVENTS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
        return [json.loads(ln) for ln in reversed(lines) if ln.strip()]
    except Exception:
        return []


class Viewer(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="LunaTUI v1 (Session 15) — Scientific Research Viewer")
        self.set_default_size(1340, 820)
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
        self.lbl_title = Gtk.Label(xalign=0, label="LunaTUI v1 (Session 15) — Dynamic Windowed Luna XP Terminal Installer")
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
        self.kpi_widgets: list[tuple[Gtk.Label, Gtk.Label, Gtk.Label]] = []
        for idx in range(9):
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            card.get_style_context().add_class("card")
            ln = Gtk.Label(xalign=0); ln.get_style_context().add_class("kpi-lbl")
            lv = Gtk.Label(xalign=0); lv.get_style_context().add_class("kpi-val")
            ls = Gtk.Label(xalign=0); ls.get_style_context().add_class("kpi-sub")
            card.pack_start(ln, False, False, 0)
            card.pack_start(lv, False, False, 0)
            card.pack_start(ls, False, False, 0)
            self.kpi_grid.attach(card, idx % 5, idx // 5, 1, 1)
            self.kpi_widgets.append((ln, lv, ls))
        vbox.pack_start(self.kpi_grid, False, False, 0)

        nb = Gtk.Notebook(margin_start=12, margin_end=12, margin_bottom=12)
        self.hyp_view = self._make_text_tab(nb, "Hypotheses (H1+)")
        self.bench_view = self._make_text_tab(nb, "Benchmarks (C0-M6*)")
        self.events_view = self._make_text_tab(nb, "Live Event Stream")
        self.agents_view = self._make_text_tab(nb, "Branches & Agents")
        vbox.pack_start(nb, True, True, 0)

        self.refresh()
        GLib.timeout_add(1000, self.refresh)

    def _make_text_tab(self, nb: Gtk.Notebook, title: str) -> Gtk.TextBuffer:
        sc = Gtk.ScrolledWindow()
        tv = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD)
        tv.modify_font(Pango.FontDescription("Monospace 9.5"))
        tv.set_left_margin(10)
        tv.set_top_margin(8)
        sc.add(tv)
        nb.append_page(sc, Gtk.Label(label=title))
        return tv.get_buffer()

    def refresh(self) -> bool:
        state = _read_json(STATE_FILE, {})
        self.lbl_phase.set_text(
            f"{state.get('current_phase', '—')}   |   VM runs: {state.get('vm_runs', 0)}   |   Updated: {state.get('updated_at', '—')}"
        )
        st = state.get("status", "RUNNING")
        self.lbl_status.set_text(st)
        ctx = self.lbl_status.get_style_context()
        ctx.remove_class("badge-run")
        ctx.remove_class("badge-done")
        ctx.add_class("badge-done" if st == "COMPLETE" else "badge-run")

        kpis = state.get("kpis", [])
        for idx, (ln, lv, ls) in enumerate(self.kpi_widgets):
            if idx < len(kpis):
                k = kpis[idx]
                ln.set_text(k["label"])
                cur = k.get("current")
                base = k.get("baseline")
                lv.set_text("—" if cur is None else f"{cur:.2f}{k['unit']}")
                btxt = "—" if base is None else f"{base:.1f}"
                ls.set_text(f"C0={btxt}  Target={k['target']:.0f}{k['unit']}")

        hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
        h_lines = []
        for h in hyps:
            h_lines.append(f"[{h['status']:<8}] {h['id']:<3} ({h.get('cycle', '')}) — {h['title']}")
            if h.get("vm_evidence"):
                h_lines.append(f"           Evidence: {h['vm_evidence']}")
            else:
                h_lines.append(f"           H0: {h.get('null_hypothesis', '')}")
            h_lines.append("")
        self.hyp_view.set_text("\n".join(h_lines))

        cycles = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
        b_lines = []
        for c in cycles:
            s = c.get("summary") or {}
            b_lines.append(
                f"=== {c['cycle_id']} ({c.get('env', 'KVM')}) ===\n"
                f"  {c.get('description', '')}\n"
                f"  Composite={s.get('composite_pct', '—')}% | PROBE={s.get('probe_pct', '—')}% | "
                f"DIFF={s.get('diff_pct', '—')}% | AESTH={s.get('aesth_pct', '—')}% | "
                f"REFLOW={s.get('reflow_pct', '—')}% | POWER={s.get('power_pct', '—')}% | "
                f"INTERACT={s.get('interact_pct', '—')}% | COMPAT={s.get('compat_pct', '—')}% | "
                f"SEC_ZREG={s.get('sec_zreg_pct', '—')}%\n"
            )
        self.bench_view.set_text("\n".join(b_lines) if b_lines else "Waiting for C0 baseline...")

        evs = _tail_events()
        self.events_view.set_text("\n".join(f"{e['ts']}  [{e['kind']}] {e['actor']}: {e['message']}" for e in evs))

        git = state.get("git") or {}
        a_lines = [f"Active Branch: {git.get('current_branch', '—')}  (ahead of main: {git.get('commits_ahead_of_main', 0)})", ""]
        a_lines.append("Agents:")
        for a in state.get("agents", []):
            a_lines.append(f"  - {a['role']:<36} [{a['status']:<8}]  {a['branch']}")
        a_lines.extend(["", "Recent Commits (main..HEAD):"])
        a_lines.extend(f"  {c}" for c in git.get("recent_commits", []))
        self.agents_view.set_text("\n".join(a_lines))
        return True


def main() -> int:
    win = Viewer()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
