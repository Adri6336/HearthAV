#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-time GTK 3 Scientific Research Viewer for Silent Silicon v1 (Session 10).

Displays the 8 Silent Silicon v1 (Phase 2 Silent Silicon & Surgical Isolation)
KPIs (STTR Hardware TPM2 & External V_pkg/RawFS, SZPR Surgical Zones &
BenignRole/STARTUP, PTAG Physical-Touch Authority Gates, ACTD Agentic C2
Turn-Taking Detector, SILO Silent Hardware Compatibility, BEEP Battery Energy
Efficiency, BTFR Zero-Friction Benign Twin FPR, and Overall Composite Score),
live hypotheses (H1+) with ACCEPT / REJECT / REVISED verdicts, KVM & Rust/eBPF
benchmark matrices, Defense Metrics Spec, Peer-Reviewed Literature Review,
multi-agent branch topology, and live event stream. Auto-refreshes every 1.0s.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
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

CSS = b"""
window.research-root {
    background-color: #0b111b;
    color: #e6eef8;
}
.header-bar {
    background: linear-gradient(90deg, #0d1f2d, #16324f);
    border-bottom: 1px solid #2a5377;
    padding: 12px 18px;
}
.title-main {
    font-size: 15.5pt;
    font-weight: 700;
    color: #f0f9ff;
}
.subtitle-main {
    font-size: 9.5pt;
    color: #9dc3e6;
}
.badge {
    border-radius: 6px;
    padding: 4px 10px;
    font-weight: 700;
    font-size: 9.5pt;
}
.badge-running { background-color: #0284c7; color: #ffffff; }
.badge-complete { background-color: #15803d; color: #ffffff; }
.badge-vm-ready { background-color: #0f766e; color: #ecfdf5; }
.badge-accepted { background-color: #14532d; color: #86efac; border: 1px solid #22c55e; }
.badge-rejected { background-color: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
.badge-revised { background-color: #78350f; color: #fde68a; border: 1px solid #f59e0b; }
.badge-testing { background-color: #1e3a8a; color: #93c5fd; border: 1px solid #3b82f6; }
.badge-proposed { background-color: #334155; color: #cbd5e1; border: 1px solid #64748b; }

.kpi-card {
    background-color: #121c2e;
    border: 1px solid #233856;
    border-radius: 8px;
    padding: 10px 12px;
}
.kpi-label {
    font-size: 8.5pt;
    color: #94a3b8;
    font-weight: 600;
}
.kpi-value {
    font-size: 14pt;
    font-weight: 700;
    color: #f8fafc;
}
.kpi-delta-pos { font-size: 8.8pt; color: #4ade80; font-weight: 600; }
.kpi-delta-neg { font-size: 8.8pt; color: #f87171; font-weight: 600; }
.kpi-delta-flat { font-size: 8.8pt; color: #94a3b8; }

.section-hdr {
    font-size: 10.5pt;
    font-weight: 700;
    color: #38bdf8;
    margin-bottom: 4px;
}
.detail-box {
    background-color: #0f172a;
    border: 1px solid #24344f;
    border-radius: 8px;
    padding: 12px;
}
.mono-view {
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 9.5pt;
    background-color: #090e17;
    color: #dbeafe;
}
treeview {
    background-color: #101827;
    color: #e2e8f0;
    font-size: 10pt;
}
treeview:selected {
    background-color: #0284c7;
    color: #ffffff;
}
notebook > header {
    background-color: #111928;
    border-bottom: 1px solid #243654;
}
notebook tab {
    padding: 8px 14px;
    color: #94a3b8;
}
notebook tab:checked {
    color: #ffffff;
    border-bottom: 3px solid #38bdf8;
}
"""

STATUS_COLORS = {
    "ACCEPTED": "#22c55e",
    "REJECTED": "#ef4444",
    "REVISED": "#f59e0b",
    "TESTING": "#60a5fa",
    "PROPOSED": "#94a3b8",
}


def _load_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _load_events(limit: int = 250) -> list[dict[str, Any]]:
    if not EVENTS_FILE.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in EVENTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                continue
    except OSError:
        pass
    return out


class ResearchViewerSilentSiliconWindow(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="HearthAV · Silent Silicon v1 (Session 10) Phase 2 Scientific Research Lab")
        self.set_default_size(1480, 920)
        self.get_style_context().add_class("research-root")

        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self._last_mtimes: dict[str, int] = {}
        self._hypotheses: list[dict[str, Any]] = []
        self._selected_hyp_id: str | None = None
        self._filter_status: str = "ALL"

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(root)

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        hdr.get_style_context().add_class("header-bar")
        title_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.lbl_title = Gtk.Label(
            label="Silent Silicon v1 (Session 10) · Phase 2 Silent Silicon & Surgical Isolation (HW TPM2, V_pkg/RawFS, Zones, FIDO2, Agentic C2)",
            xalign=0,
        )
        self.lbl_title.get_style_context().add_class("title-main")
        self.lbl_phase = Gtk.Label(label="Initializing Session 10...", xalign=0)
        self.lbl_phase.get_style_context().add_class("subtitle-main")
        title_col.pack_start(self.lbl_title, False, False, 0)
        title_col.pack_start(self.lbl_phase, False, False, 0)
        hdr.pack_start(title_col, True, True, 0)

        badges_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.badge_status = Gtk.Label(label="LIVE · RUNNING")
        self.badge_status.get_style_context().add_class("badge")
        self.badge_status.get_style_context().add_class("badge-running")
        self.badge_vm = Gtk.Label(label="KVM+RUST LAB: READY")
        self.badge_vm.get_style_context().add_class("badge")
        self.badge_vm.get_style_context().add_class("badge-vm-ready")
        self.badge_counts = Gtk.Label(label="0 Accepted · 0 Rejected · 0 Revised · 0 Active")
        self.badge_counts.get_style_context().add_class("subtitle-main")
        btn_refresh = Gtk.Button(label="Refresh")
        btn_refresh.connect("clicked", lambda *_: self.refresh(force=True))
        badges_box.pack_start(self.badge_counts, False, False, 4)
        badges_box.pack_start(self.badge_vm, False, False, 0)
        badges_box.pack_start(self.badge_status, False, False, 0)
        badges_box.pack_start(btn_refresh, False, False, 0)
        hdr.pack_end(badges_box, False, False, 0)
        root.pack_start(hdr, False, False, 0)

        self.kpi_strip = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.kpi_strip.set_border_width(10)
        self.kpi_widgets: dict[str, tuple[Gtk.Label, Gtk.Label]] = {}
        kpi_defs = [
            ("silicon_tpm_trust_pct", "1. HW TPM2/V_pkg STTR (↑)"),
            ("surgical_zones_persistence_pct", "2. Zones/STARTUP SZPR (↑)"),
            ("physical_touch_authority_pct", "3. FIDO2/Polkit PTAG (↑)"),
            ("agentic_c2_detection_pct", "4. Agentic C2 ACTD (↑)"),
            ("silent_degradation_compat_pct", "5. Silent Compat SILO (↑)"),
            ("battery_energy_efficiency_pct", "6. Battery BEEP (↑)"),
            ("benign_workflow_fpr_pct", "7. Zero-Fric FPR BTFR (↓)"),
            ("overall_ss_score_pct", "8. Phase 2 Score (↑)"),
        ]
        for key, label_txt in kpi_defs:
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            card.get_style_context().add_class("kpi-card")
            lbl = Gtk.Label(label=label_txt, xalign=0)
            lbl.get_style_context().add_class("kpi-label")
            val = Gtk.Label(label="—", xalign=0)
            val.get_style_context().add_class("kpi-value")
            dlt = Gtk.Label(label="awaiting S10-C0", xalign=0)
            dlt.get_style_context().add_class("kpi-delta-flat")
            card.pack_start(lbl, False, False, 0)
            card.pack_start(val, False, False, 0)
            card.pack_start(dlt, False, False, 0)
            self.kpi_strip.pack_start(card, True, True, 0)
            self.kpi_widgets[key] = (val, dlt)
        root.pack_start(self.kpi_strip, False, False, 0)

        self.notebook = Gtk.Notebook()
        self.notebook.set_border_width(8)
        root.pack_start(self.notebook, True, True, 0)

        self._build_hypotheses_tab()
        self._build_benchmarks_tab()
        self._build_goalpost_spec_tab()
        self._build_literature_tab()
        self._build_agents_git_tab()
        self._build_live_stream_tab()

        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        footer.set_border_width(6)
        self.lbl_footer = Gtk.Label(label="Watching research/silent_silicon_v1/state/ every 1.0s...", xalign=0)
        self.lbl_footer.get_style_context().add_class("subtitle-main")
        footer.pack_start(self.lbl_footer, True, True, 8)
        root.pack_end(footer, False, False, 0)

        self.connect("destroy", Gtk.main_quit)
        self.refresh(force=True)
        GLib.timeout_add(1000, self._tick)

    def _build_hypotheses_tab(self) -> None:
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        outer.set_border_width(8)
        fbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        fbar.pack_start(Gtk.Label(label="Filter Verdict:"), False, False, 4)
        for st in ("ALL", "ACCEPTED", "REJECTED", "REVISED", "TESTING", "PROPOSED"):
            btn = Gtk.Button(label=st)
            btn.connect("clicked", self._on_filter_clicked, st)
            fbar.pack_start(btn, False, False, 0)
        outer.pack_start(fbar, False, False, 0)

        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.set_position(660)

        self.hyp_store = Gtk.ListStore(str, str, str, str, str, str, str)
        self.hyp_tree = Gtk.TreeView(model=self.hyp_store)
        for title, col_idx, color_idx, width in [
            ("ID", 0, None, 60),
            ("Cycle", 1, None, 75),
            ("Verdict", 2, 3, 95),
            ("Hypothesis", 4, None, 310),
            ("Branch", 5, None, 180),
            ("Commit", 6, None, 80),
        ]:
            renderer = Gtk.CellRendererText()
            renderer.set_property("ellipsize", Pango.EllipsizeMode.END)
            if color_idx is not None:
                renderer.set_property("weight", Pango.Weight.BOLD)
                col = Gtk.TreeViewColumn(title, renderer, text=col_idx, foreground=color_idx)
            else:
                col = Gtk.TreeViewColumn(title, renderer, text=col_idx)
            col.set_min_width(width)
            col.set_resizable(True)
            self.hyp_tree.append_column(col)

        self.hyp_tree.get_selection().connect("changed", self._on_hyp_selected)
        sc_left = Gtk.ScrolledWindow()
        sc_left.add(self.hyp_tree)
        paned.pack1(sc_left, True, False)

        sc_right = Gtk.ScrolledWindow()
        sc_right.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.detail_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.detail_box.get_style_context().add_class("detail-box")
        self.detail_box.set_border_width(14)

        self.d_header = Gtk.Label(label="Select a Session 10 hypothesis (H1+) to inspect live KVM & Rust/eBPF evidence", xalign=0)
        self.d_header.get_style_context().add_class("title-main")
        self.d_header.set_line_wrap(True)
        self.d_meta = Gtk.Label(label="", xalign=0)
        self.d_meta.get_style_context().add_class("subtitle-main")
        self.d_meta.set_line_wrap(True)
        self.d_verdict_badge = Gtk.Label(label="—", xalign=0)
        self.d_verdict_badge.get_style_context().add_class("badge")
        self.d_verdict_badge.set_halign(Gtk.Align.START)

        self.d_text = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.d_text.get_style_context().add_class("mono-view")
        for m in ("left", "right", "top", "bottom"):
            getattr(self.d_text, f"set_{m}_margin")(8)

        self.detail_box.pack_start(self.d_header, False, False, 0)
        self.detail_box.pack_start(self.d_verdict_badge, False, False, 0)
        self.detail_box.pack_start(self.d_meta, False, False, 0)
        self.detail_box.pack_start(self.d_text, True, True, 0)
        sc_right.add(self.detail_box)
        paned.pack2(sc_right, True, False)

        outer.pack_start(paned, True, True, 0)
        self.notebook.append_page(outer, Gtk.Label(label="1. Hypotheses & Verdicts (H1+)"))

    def _build_benchmarks_tab(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(10)
        self.bench_header = Gtk.Label(label="Silent Silicon v1 KVM & Rust/eBPF Benchmark Matrix (S10 Baseline vs Latest)", xalign=0)
        self.bench_header.get_style_context().add_class("section-hdr")
        box.pack_start(self.bench_header, False, False, 0)

        self.bench_store = Gtk.ListStore(str, str, str, str, str, str, str)
        self.bench_tree = Gtk.TreeView(model=self.bench_store)
        for title, idx, color_idx, w in [
            ("Indicator / Evaluation Suite", 0, None, 290),
            ("Checks", 1, None, 75),
            ("Baseline (S10-C0)", 2, None, 135),
            ("Current Cycle", 3, None, 135),
            ("Delta", 4, 6, 110),
            ("Diagnostic Notes / Phase 2 Trust, UX & Energy Stats", 5, None, 440),
        ]:
            r = Gtk.CellRendererText()
            if color_idx is not None:
                r.set_property("weight", Pango.Weight.BOLD)
                c = Gtk.TreeViewColumn(title, r, text=idx, foreground=color_idx)
            else:
                c = Gtk.TreeViewColumn(title, r, text=idx)
            c.set_min_width(w)
            c.set_resizable(True)
            self.bench_tree.append_column(c)

        sc = Gtk.ScrolledWindow()
        sc.add(self.bench_tree)
        box.pack_start(sc, True, True, 0)

        self.cycle_history_view = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.cycle_history_view.get_style_context().add_class("mono-view")
        sc2 = Gtk.ScrolledWindow()
        sc2.set_min_content_height(190)
        sc2.add(self.cycle_history_view)
        box.pack_start(sc2, False, True, 0)
        self.notebook.append_page(box, Gtk.Label(label="2. Phase 2 KVM Matrix"))

    def _build_goalpost_spec_tab(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_border_width(10)
        hdr = Gtk.Label(label="Session 10 Silent Silicon v1 Quantitative Metrics Spec (DEFENSE_METRICS_SPEC.md)", xalign=0)
        hdr.get_style_context().add_class("section-hdr")
        box.pack_start(hdr, False, False, 0)
        self.spec_view = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.spec_view.get_style_context().add_class("mono-view")
        for m in ("left", "right", "top", "bottom"):
            getattr(self.spec_view, f"set_{m}_margin")(10)
        sc = Gtk.ScrolledWindow()
        sc.add(self.spec_view)
        box.pack_start(sc, True, True, 0)
        self.notebook.append_page(box, Gtk.Label(label="3. Metrics Spec"))

    def _build_literature_tab(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_border_width(10)
        hdr = Gtk.Label(label="Peer-Reviewed Literature Survey & External Citations (LITERATURE_REVIEW.md)", xalign=0)
        hdr.get_style_context().add_class("section-hdr")
        box.pack_start(hdr, False, False, 0)
        self.lit_view = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.lit_view.get_style_context().add_class("mono-view")
        for m in ("left", "right", "top", "bottom"):
            getattr(self.lit_view, f"set_{m}_margin")(10)
        sc = Gtk.ScrolledWindow()
        sc.add(self.lit_view)
        box.pack_start(sc, True, True, 0)
        self.notebook.append_page(box, Gtk.Label(label="4. Literature & Citations"))

    def _build_agents_git_tab(self) -> None:
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        paned.set_border_width(10)
        paned.set_position(300)

        self.agent_store = Gtk.ListStore(str, str, str, str, str)
        self.agent_tree = Gtk.TreeView(model=self.agent_store)
        for title, idx, color_idx, w in [
            ("Subagent / Role", 0, None, 290),
            ("Dedicated Branch", 1, None, 250),
            ("State", 2, 4, 110),
            ("Assigned Mission", 3, None, 500),
        ]:
            r = Gtk.CellRendererText()
            if color_idx is not None:
                r.set_property("weight", Pango.Weight.BOLD)
                c = Gtk.TreeViewColumn(title, r, text=idx, foreground=color_idx)
            else:
                c = Gtk.TreeViewColumn(title, r, text=idx)
            c.set_min_width(w)
            c.set_resizable(True)
            self.agent_tree.append_column(c)
        sc1 = Gtk.ScrolledWindow()
        sc1.add(self.agent_tree)
        paned.pack1(sc1, True, False)

        self.git_view = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.git_view.get_style_context().add_class("mono-view")
        sc2 = Gtk.ScrolledWindow()
        sc2.add(self.git_view)
        paned.pack2(sc2, True, False)
        self.notebook.append_page(paned, Gtk.Label(label="5. Multi-Agent Branches"))

    def _build_live_stream_tab(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_border_width(10)
        hdr = Gtk.Label(label="Real-Time Session 10 Experiment, Ablation & Red-Team Stream", xalign=0)
        hdr.get_style_context().add_class("section-hdr")
        box.pack_start(hdr, False, False, 0)
        self.event_view = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.event_view.get_style_context().add_class("mono-view")
        sc = Gtk.ScrolledWindow()
        sc.add(self.event_view)
        box.pack_start(sc, True, True, 0)
        self.notebook.append_page(box, Gtk.Label(label="6. Live Stream"))

    def _on_filter_clicked(self, _btn: Gtk.Button, status: str) -> None:
        self._filter_status = status
        self._populate_hypotheses()

    def _on_hyp_selected(self, selection: Gtk.TreeSelection) -> None:
        model, itr = selection.get_selected()
        if itr is None:
            return
        hid = model[itr][0]
        self._selected_hyp_id = hid
        for h in self._hypotheses:
            if h.get("id") == hid:
                self._render_hypothesis_detail(h)
                break

    def _render_hypothesis_detail(self, h: dict[str, Any]) -> None:
        status = str(h.get("status", "PROPOSED")).upper()
        self.d_header.set_text(f"{h.get('id', '')} — {h.get('title', '')}")
        self.d_verdict_badge.set_text(f"VERDICT: {status}")
        ctx = self.d_verdict_badge.get_style_context()
        for cls in ("badge-accepted", "badge-rejected", "badge-revised", "badge-testing", "badge-proposed"):
            ctx.remove_class(cls)
        ctx.add_class(f"badge-{status.lower()}" if status in STATUS_COLORS else "badge-proposed")
        self.d_meta.set_text(
            f"Cycle: {h.get('cycle', '—')}  |  Agent: {h.get('owner_agent', '—')}  |  "
            f"Branch: {h.get('branch', '—')}  |  Commit: {h.get('commit_sha', 'pending')}\n"
            f"Updated: {h.get('updated_at', '—')}"
            + (f"  |  Replaces: {h['parent_hypothesis']}" if h.get("parent_hypothesis") else "")
        )
        sections = [
            ("PROBLEM STATEMENT", h.get("problem", "—")),
            ("HYPOTHESIS", h.get("hypothesis", "—")),
            ("NULL HYPOTHESIS (H0)", h.get("null_hypothesis", "—")),
            ("ACCEPTANCE CRITERIA", h.get("acceptance_criteria", "—")),
            ("PROPOSED MECHANISM & SCIENTIFIC BASIS", h.get("mechanism", "—")),
        ]
        if h.get("vm_evidence"):
            sections.append(("KVM VM, RUST/eBPF & ENERGY EVIDENCE", json.dumps(h["vm_evidence"], indent=2)))
        if h.get("peer_review"):
            sections.append(("INDEPENDENT RED-TEAM AUDIT & VERDICT", json.dumps(h["peer_review"], indent=2)))
        if h.get("conclusion"):
            sections.append(("SCIENTIFIC CONCLUSION", str(h["conclusion"])))
        if h.get("revert_cmd"):
            sections.append(("REVERTIBILITY", str(h["revert_cmd"])))
        self.d_text.get_buffer().set_text("\n\n".join(f"━━ {t} ━━\n{c}" for t, c in sections))

    def _populate_hypotheses(self) -> None:
        self.hyp_store.clear()
        sel_path = None
        for h in self._hypotheses:
            st = str(h.get("status", "PROPOSED")).upper()
            if self._filter_status != "ALL" and st != self._filter_status:
                continue
            color = STATUS_COLORS.get(st, "#94a3b8")
            itr = self.hyp_store.append([
                str(h.get("id", "")),
                str(h.get("cycle", "")),
                st,
                color,
                str(h.get("title", "")),
                str(h.get("branch", "")),
                str(h.get("commit_sha", "—"))[:10],
            ])
            if h.get("id") == self._selected_hyp_id:
                sel_path = self.hyp_store.get_path(itr)
        if sel_path is not None:
            self.hyp_tree.get_selection().select_path(sel_path)
        elif len(self.hyp_store) > 0:
            self.hyp_tree.get_selection().select_path(Gtk.TreePath(len(self.hyp_store) - 1))

    def _tick(self) -> bool:
        self.refresh(force=False)
        return True

    def refresh(self, *, force: bool = False) -> None:
        files = [STATE_FILE, HYPOTHESES_FILE, BENCHMARKS_FILE, EVENTS_FILE, SPEC_FILE, LIT_FILE]
        changed = force
        for p in files:
            mt = p.stat().st_mtime_ns if p.is_file() else 0
            if self._last_mtimes.get(str(p)) != mt:
                self._last_mtimes[str(p)] = mt
                changed = True
        if not changed:
            return

        state = _load_json(STATE_FILE, {})
        self._hypotheses = _load_json(HYPOTHESES_FILE, [])
        bdata = _load_json(BENCHMARKS_FILE, {"cycles": []})
        events = _load_events(250)

        self.lbl_phase.set_text(
            f"Branch: {state.get('branch', 'research/silent-silicon-v1')}   ·   "
            f"{state.get('current_phase', 'Initializing')}   ·   Updated: {state.get('updated_at', '—')}"
        )
        prog_status = str(state.get("status", "RUNNING")).upper()
        self.badge_status.set_text(f"LIVE · {prog_status}" if prog_status == "RUNNING" else prog_status)
        sc = self.badge_status.get_style_context()
        sc.remove_class("badge-running")
        sc.remove_class("badge-complete")
        sc.add_class("badge-complete" if prog_status == "COMPLETE" else "badge-running")

        vm = state.get("vm_lab", {})
        vm_st = str(vm.get("status", "READY")).upper()
        self.badge_vm.set_text(f"KVM+RUST LAB: {vm_st} ({vm.get('runs_completed', 0)} runs)")

        n_acc = sum(1 for h in self._hypotheses if str(h.get("status", "")).upper() == "ACCEPTED")
        n_rej = sum(1 for h in self._hypotheses if str(h.get("status", "")).upper() == "REJECTED")
        n_rev = sum(1 for h in self._hypotheses if str(h.get("status", "")).upper() == "REVISED")
        n_tst = sum(1 for h in self._hypotheses if str(h.get("status", "")).upper() in ("TESTING", "PROPOSED"))
        self.badge_counts.set_text(f"{n_acc} Accepted · {n_rej} Rejected · {n_rev} Revised · {n_tst} Active")

        base_kpi = state.get("kpis", {}).get("baseline", {})
        cur_kpi = state.get("kpis", {}).get("current", {})
        lower_is_better = {"benign_workflow_fpr_pct", "op_p99_ms"}
        for key, (val_lbl, dlt_lbl) in self.kpi_widgets.items():
            cv = cur_kpi.get(key)
            bv = base_kpi.get(key)
            if cv is None:
                val_lbl.set_text("—")
                dlt_lbl.set_text("awaiting S10-C0")
                continue
            suffix = "%" if key.endswith("_pct") else (" ms" if key.endswith("_ms") else "")
            val_lbl.set_text(f"{cv:.2f}{suffix}" if isinstance(cv, float) else f"{cv}{suffix}")
            dc = dlt_lbl.get_style_context()
            for cls in ("kpi-delta-pos", "kpi-delta-neg", "kpi-delta-flat"):
                dc.remove_class(cls)
            if isinstance(bv, (int, float)) and isinstance(cv, (int, float)):
                diff = cv - bv
                d_txt = f"{diff:+.2f}{suffix}" if isinstance(diff, float) else f"{diff:+d}{suffix}"
                dlt_lbl.set_text(f"base {bv}{suffix} ({d_txt})")
                improved = (diff < -0.05) if key in lower_is_better else (diff > 0.05)
                worsened = (diff > 0.05) if key in lower_is_better else (diff < -0.05)
                dc.add_class("kpi-delta-pos" if improved else ("kpi-delta-neg" if worsened else "kpi-delta-flat"))
            else:
                dlt_lbl.set_text("baseline captured")
                dc.add_class("kpi-delta-flat")

        self._populate_hypotheses()

        self.bench_store.clear()
        cycles = bdata.get("cycles", [])
        if cycles:
            base_c = cycles[0]
            cur_c = cycles[-1]
            self.bench_header.set_text(
                f"Silent Silicon v1 Matrix: Baseline ({base_c.get('cycle_id')}) vs Latest ({cur_c.get('cycle_id')}) · "
                f"Kernel: {cur_c.get('vm_kernel', vm.get('kernel', 'KVM'))}"
            )
            base_cats = base_c.get("categories", {})
            cur_cats = cur_c.get("categories", {})
            for cat in dict.fromkeys(list(base_cats.keys()) + list(cur_cats.keys())):
                bc = base_cats.get(cat, {})
                cc = cur_cats.get(cat, {})
                b_sc = bc.get("score_pct", 0.0)
                c_sc = cc.get("score_pct", 0.0)
                d = c_sc - b_sc
                col = "#22c55e" if d > 0.05 else ("#ef4444" if d < -0.05 else "#94a3b8")
                self.bench_store.append([
                    cat,
                    str(cc.get("total", bc.get("total", 0))),
                    f"{b_sc:.1f}% ({bc.get('passed', 0)}/{bc.get('total', 0)})",
                    f"{c_sc:.1f}% ({cc.get('passed', 0)}/{cc.get('total', 0)})",
                    f"{d:+.1f}%",
                    str(cc.get("notes", "")),
                    col,
                ])
            hist_lines = [
                f"[{c.get('cycle_id')}] {c.get('recorded_at', '')} | {c.get('description', '')}\n"
                f"    Summary: {json.dumps(c.get('summary', {}), sort_keys=True)}"
                for c in cycles
            ]
            self.cycle_history_view.get_buffer().set_text("\n".join(hist_lines))

        if SPEC_FILE.is_file():
            self.spec_view.get_buffer().set_text(SPEC_FILE.read_text(encoding="utf-8", errors="replace"))
        if LIT_FILE.is_file():
            self.lit_view.get_buffer().set_text(LIT_FILE.read_text(encoding="utf-8", errors="replace"))

        self.agent_store.clear()
        ag_colors = {"ACTIVE": "#60a5fa", "DONE": "#22c55e", "MERGED": "#22c55e", "PENDING": "#94a3b8", "BLOCKED": "#ef4444"}
        for ag in state.get("agents", []):
            ast = str(ag.get("status", "PENDING")).upper()
            self.agent_store.append([
                str(ag.get("name", "")),
                str(ag.get("branch", "")),
                ast,
                str(ag.get("focus", "")),
                ag_colors.get(ast, "#94a3b8"),
            ])

        git_info = state.get("git", {})
        git_lines = [
            f"Current Branch: {git_info.get('current_branch', '—')}   (Commits ahead of main: {git_info.get('commits_ahead_of_main', 0)})",
            "",
            "━━ RESEARCH & SUBAGENT BRANCHES ━━",
        ]
        for b in git_info.get("research_branches", []):
            git_lines.append(f"  {b['name']:<40}  {b['sha']}  ({b['when']})  {b['subject']}")
        git_lines += ["", "━━ SESSION 10 REVERTIBLE COMMIT LOG (main..HEAD) ━━"]
        for c in git_info.get("recent_commits", []):
            git_lines.append(f"  {c}")
        self.git_view.get_buffer().set_text("\n".join(git_lines))

        ev_lines = [
            f"[{e.get('ts', '')}] [{e.get('kind', '')}] ({e.get('actor', '')}) {e.get('message', '')}"
            for e in reversed(events)
        ]
        self.event_view.get_buffer().set_text("\n".join(ev_lines))

        self.lbl_footer.set_text(
            f"Session 10 Live · {len(self._hypotheses)} hypotheses · {len(cycles)} VM cycles · {len(events)} events · State: {STATE_DIR}"
        )


def main() -> int:
    if not Gtk.init_check(sys.argv)[0]:
        print("GTK display unavailable; cannot open Research Viewer window.", file=sys.stderr)
        return 1
    win = ResearchViewerSilentSiliconWindow()
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
