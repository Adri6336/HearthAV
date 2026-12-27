# SPDX-License-Identifier: GPL-2.0-only
"""GTK 3 progressive-disclosure Processes inspection page (HearthProc v1).

Strictly on-request (0 background timers, 0 auto-scan on startup or tab switch).
Matches HearthAV's Luna XP Activity card layout with 3-level disclosure:
  - Zoom-0: TreeView with plain-English 1-sentence summary, tinted risk pill & E0-E4 chip.
  - Zoom-1: "What & Where" pane (lineage, cwd, file buckets, net/pipe peers, posture).
  - Zoom-2: "Technical details & what was not checked" expander (redacted argv, SHA-256,
            package provenance, HearthMem mode, finding codes, cross-view, Not Checked).
All displayed strings pass through sanitize_single_line() at the UI boundary.
"""

from __future__ import annotations

import threading
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import alloy
import desktop_widgets
import proc_inspect
from proc_inspect_rules import ProcessNode, sanitize_single_line

box = desktop_widgets.box
button = desktop_widgets.button
card = desktop_widgets.card
label = desktop_widgets.label
put = desktop_widgets.put
scroll = desktop_widgets.scroll
style = desktop_widgets.style

_RISK_PILL = {
    "CRITICAL": ("▲", "Critical", "danger", "#92251c", "#ffe6d3"),
    "HIGH": ("▲", "High risk", "danger", "#92251c", "#ffe6d3"),
    "MEDIUM": ("◆", "Review", "caution", "#86420d", "#fff2d9"),
    "LOW": ("•", "Notice", None, "#3b3545", "#ede9f3"),
    "INFO": ("•", "Routine", None, "#3b3545", "#ede9f3"),
}


class ProcessesPageMixin:
    """Thin GTK 3 mixin exposing the on-request HearthProc v1 console."""

    def processes_page(self) -> None:
        self._proc_cancel: threading.Event | None = None
        self._proc_snap: proc_inspect.SnapshotResult | None = None
        self._proc_iters: dict[int, Any] = {}
        self._proc_filter_mode = "All"
        self._proc_selected_path = ""
        self._proc_filter_btns: dict[str, Gtk.RadioButton] = {}

        page = box(True, 12)
        self.stack.add_named(page, "Processes")

        # Header row matching Activity (heading left + linked filter tabs right).
        top = box()
        heading = label("Processes", role="heading")
        top.pack_start(heading, True, True, 0)
        tabs = box(gap=0, role="linked")
        first_btn: Gtk.RadioButton | None = None
        for mode, caption in (
            ("Needs Review", "Needs review"),
            ("All", "All processes"),
            ("Network", "Network"),
            ("Unverified", "Unverified"),
            ("Kernel", "Kernel"),
        ):
            rb = Gtk.RadioButton.new_with_label_from_widget(first_btn, caption)
            if first_btn is None:
                first_btn = rb
            rb.set_mode(False)
            if mode == "All":
                rb.set_active(True)
            rb.connect("toggled", lambda w, m=mode: self._proc_on_filter_toggled(w, m))
            put(tabs, rb)
            self._proc_filter_btns[mode] = rb
        put(top, tabs)
        put(page, top)

        # Scope / status bar + search + Inspect / Cancel actions.
        scope = box(gap=8)
        self._proc_status = label(
            "On-request check · Click Inspect processes to run (0.0 J/hr idle).",
            role="muted",
            wrap=True,
        )
        self._proc_search = Gtk.SearchEntry()
        self._proc_search.set_placeholder_text("Filter name, summary, PID…")
        self._proc_search.set_width_chars(18)
        self._proc_search.get_accessible().set_name("Filter processes by name, summary, or PID")
        self._proc_search.connect("search-changed", self._proc_rebuild_tree)
        self._proc_btn_run = button("Inspect processes", self._proc_start_scan, primary=True)
        self._proc_btn_run.set_tooltip_text("Run a one-time snapshot and deep check of running processes.")
        self._proc_btn_cancel = button("Cancel", self._proc_cancel_scan)
        self._proc_btn_cancel.set_sensitive(False)
        self._proc_btn_cancel.set_no_show_all(True)
        scope.pack_start(self._proc_status, True, True, 0)
        put(scope, self._proc_search, self._proc_btn_run, self._proc_btn_cancel)
        put(page, scope)

        self._proc_progress = Gtk.ProgressBar()
        self._proc_progress.set_no_show_all(True)
        put(page, self._proc_progress)

        # Zoom-0 TreeView + Zoom-1/Zoom-2 Card inside vertical Paned (matching Activity).
        split = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
        # Columns: 0=pid, 1=risk_level, 2=tier, 3=comm, 4=summary, 5=state
        self._proc_store = Gtk.TreeStore(int, str, str, str, str, str)
        tv = Gtk.TreeView(model=self._proc_store)
        tv.set_headers_visible(True)
        tv.set_enable_search(False)
        tv.get_accessible().set_name("Running processes tree")

        c_pid = Gtk.TreeViewColumn("PID")
        r_pid = Gtk.CellRendererText(ypad=7, xpad=8)
        c_pid.pack_start(r_pid, True)
        c_pid.add_attribute(r_pid, "text", 0)
        c_pid.set_min_width(50)
        tv.append_column(c_pid)

        c_risk = Gtk.TreeViewColumn("Risk")
        r_risk = Gtk.CellRendererText(ypad=7, xpad=6)
        c_risk.pack_start(r_risk, True)
        c_risk.set_cell_data_func(r_risk, self._proc_render_risk_cell)
        c_risk.set_min_width(96)
        tv.append_column(c_risk)

        c_tier = Gtk.TreeViewColumn("Tier")
        r_tier = Gtk.CellRendererText(ypad=7, xpad=8)
        c_tier.pack_start(r_tier, True)
        c_tier.add_attribute(r_tier, "text", 2)
        c_tier.set_min_width(44)
        tv.append_column(c_tier)

        c_name = Gtk.TreeViewColumn("Process")
        r_name = Gtk.CellRendererText(ypad=7, xpad=8)
        c_name.pack_start(r_name, True)
        c_name.add_attribute(r_name, "text", 3)
        c_name.set_min_width(140)
        c_name.set_resizable(True)
        tv.append_column(c_name)
        tv.set_expander_column(c_name)

        c_sum = Gtk.TreeViewColumn("Plain-English summary")
        r_sum = Gtk.CellRendererText(ypad=7, xpad=8)
        r_sum.set_property("ellipsize", Pango.EllipsizeMode.END)
        c_sum.pack_start(r_sum, True)
        c_sum.add_attribute(r_sum, "text", 4)
        c_sum.set_expand(True)
        tv.append_column(c_sum)

        tv.get_selection().connect("changed", self._proc_on_select)
        self._proc_tv = tv

        tree_scroll = scroll(tv)
        tree_scroll.set_min_content_height(150)
        split.pack1(tree_scroll, True, False)

        # Bottom detail panel (Zoom-1 + Zoom-2) matching Activity's card layout.
        panel, inside = card(True, 7, 11)
        header = box(gap=9)
        self._proc_badge = label("• Routine", role="tag")
        self._proc_source = label("HearthProc v1 · Ready", role="field", wrap=True)
        self._proc_copy_path = style(button("Copy path", self._proc_copy_exe_path), "link")
        self._proc_copy_path.set_no_show_all(True)
        put(header, self._proc_badge, self._proc_source)
        header.pack_end(self._proc_copy_path, False, False, 0)
        self._proc_detail_header = header
        self._proc_detail_header.set_no_show_all(True)
        self._proc_badge.show()
        self._proc_source.show()

        body = box(True, 5)
        self._proc_exe_label = label("", wrap=True, role="muted")
        self._proc_exe_label.set_selectable(True)
        self._proc_exe_label.set_no_show_all(True)
        self._proc_summary_label = label(
            "Click Inspect processes to examine every running app, service, and worker locally in plain English.",
            wrap=True,
            role="smallhead",
        )
        self._proc_summary_label.set_selectable(True)
        self._proc_why_label = label("", wrap=True)
        self._proc_why_label.set_selectable(True)
        self._proc_why_label.set_no_show_all(True)
        self._proc_where_label = label(
            "Checks stay strictly on this computer. Nothing runs in the background when you close this page.",
            wrap=True,
            role="muted",
        )
        self._proc_where_label.set_selectable(True)

        self._proc_expander = Gtk.Expander(label="Technical details & what was not checked")
        self._proc_detail_z2 = label("", wrap=True, role="muted")
        self._proc_detail_z2.set_selectable(True)
        self._proc_detail_z2.show()
        self._proc_expander.add(self._proc_detail_z2)
        self._proc_expander.set_no_show_all(True)

        put(
            body,
            self._proc_exe_label,
            self._proc_summary_label,
            self._proc_why_label,
            self._proc_where_label,
            self._proc_expander,
        )
        body_scroll = scroll(body)
        body_scroll.set_overlay_scrolling(False)
        body_scroll.set_min_content_height(100)
        body_scroll.get_accessible().set_name("Process explanation and technical proof")

        put(inside, header)
        inside.pack_start(body_scroll, True, True, 0)
        split.pack2(panel, True, False)
        split.set_position(250)
        self._proc_split = split
        page.pack_start(split, True, True, 0)

    def _proc_render_risk_cell(self, _column: Any, cell: Any, model: Any, it: Any, _data: Any) -> None:
        raw_lvl = str(model[it][1] or "INFO").upper()
        sym, text, _tone, ink, fill = _RISK_PILL.get(raw_lvl, _RISK_PILL["INFO"])
        safe_text = sanitize_single_line(text, escape_pango_xml=True, max_len=16)
        cell.set_property(
            "markup",
            f'<span weight="bold" foreground="{ink}" background="{fill}"> {sym}  {safe_text} </span>',
        )

    def _proc_on_filter_toggled(self, widget: Gtk.RadioButton, mode: str) -> None:
        if not widget.get_active():
            return
        self._proc_set_filter(mode)

    def _proc_set_filter(self, mode: str) -> None:
        self._proc_filter_mode = mode
        self._proc_rebuild_tree()

    def _proc_copy_exe_path(self, *_args: Any) -> None:
        if not self._proc_selected_path:
            return
        safe_path = sanitize_single_line(self._proc_selected_path, escape_pango_xml=False, max_len=240)
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(safe_path, -1)
        self._proc_status.set_text("Copied the escaped executable path to the clipboard.")

    def _proc_cancel_scan(self, *_args: Any) -> None:
        if self._proc_cancel is not None:
            self._proc_cancel.set()
        self._proc_btn_cancel.set_sensitive(False)
        self._proc_status.set_text("Canceling deep scan…")

    def _proc_start_scan(self, *_args: Any) -> None:
        if self._proc_cancel is not None and not self._proc_cancel.is_set():
            return
        cancel = threading.Event()
        self._proc_cancel = cancel
        self._proc_btn_run.set_sensitive(False)
        self._proc_btn_cancel.set_sensitive(True)
        self._proc_btn_cancel.show()
        self._proc_progress.show()
        self._proc_progress.set_fraction(0.1)
        self._proc_status.set_text("Pass 1: Taking fast process snapshot…")

        def _worker() -> None:
            inspector = proc_inspect.ProcessInspector()
            snap = inspector.snapshot_tree()
            GLib.idle_add(self._proc_apply_pass1, snap)
            if cancel.is_set():
                GLib.idle_add(self._proc_finish_scan, snap, True)
                return
            total = max(1, sum(1 for n in snap.nodes.values() if n.kthread_flag == 0))
            done = [0]

            def _on_upd(node: ProcessNode) -> None:
                done[0] += 1
                GLib.idle_add(self._proc_update_row, node, done[0] / total)

            inspector.stream_deep_scan(snap, on_update=_on_upd, cancel_event=cancel)
            GLib.idle_add(self._proc_finish_scan, snap, cancel.is_set())

        threading.Thread(target=_worker, name="hearthproc-scan", daemon=True).start()

    def _risk_markup(self, level: str) -> str:
        safe_lvl = sanitize_single_line(level, escape_pango_xml=True, max_len=16)
        color = {
            "CRITICAL": "#92251c",
            "HIGH": "#92251c",
            "MEDIUM": "#86420d",
            "LOW": "#3b3545",
        }.get(level, "#3b3545")
        return f"<span foreground='{color}'><b>{safe_lvl}</b></span>"

    def _node_matches(self, node: ProcessNode, q: str) -> bool:
        mode = self._proc_filter_mode
        if mode == "Needs Review" and node.verdict.level not in ("MEDIUM", "HIGH", "CRITICAL"):
            return False
        if mode == "Network" and not (node.spatial.net_outbound or node.spatial.net_listen):
            return False
        if mode == "Unverified" and (node.explanation is None or node.explanation.epistemic_tier not in ("E3", "E4")):
            return False
        if mode == "Kernel" and node.kthread_flag != 1:
            return False
        if q:
            hay = f"{node.pid} {node.comm} {node.explanation.summary if node.explanation else ''}".lower()
            if q not in hay:
                return False
        return True

    def _proc_apply_pass1(self, snap: proc_inspect.SnapshotResult) -> bool:
        self._proc_snap = snap
        self._proc_rebuild_tree()
        self._proc_progress.set_fraction(0.25)
        self._proc_status.set_text(
            f"Pass 1 ready in {snap.ttft_ms:.0f} ms · {len(snap.nodes)} processes "
            f"({snap.unique_exec_count} unique binaries) · Deep checking…"
        )
        return False

    def _proc_rebuild_tree(self, *_args: Any) -> None:
        self._proc_store.clear()
        self._proc_iters.clear()
        snap = self._proc_snap
        if snap is None:
            return
        q = self._proc_search.get_text().strip().lower() if hasattr(self, "_proc_search") else ""
        added: set[int] = set()

        def _insert(node: ProcessNode, parent_iter: Any) -> None:
            if node.pid in added:
                return
            added.add(node.pid)
            expl = node.explanation
            it = self._proc_store.append(parent_iter, [
                node.pid,
                sanitize_single_line(node.verdict.level, escape_pango_xml=False, max_len=16),
                sanitize_single_line(expl.epistemic_tier if expl else "E4", escape_pango_xml=False, max_len=4),
                sanitize_single_line(node.comm, escape_pango_xml=False, max_len=48),
                sanitize_single_line(expl.summary if expl else "Pending.", escape_pango_xml=False, max_len=180),
                sanitize_single_line(node.state, escape_pango_xml=False, max_len=4),
            ])
            self._proc_iters[node.pid] = it
            for cpid in sorted(snap.children.get(node.pid, [])):
                cnode = snap.nodes.get(cpid)
                if cnode and self._node_matches(cnode, q):
                    _insert(cnode, it)

        for pid in sorted(snap.nodes):
            node = snap.nodes[pid]
            if not self._node_matches(node, q):
                continue
            parent = snap.nodes.get(node.ppid)
            if parent is None or not self._node_matches(parent, q):
                _insert(node, None)
        if self._proc_iters:
            self._proc_tv.expand_all()

    def _proc_update_row(self, node: ProcessNode, frac: float) -> bool:
        it = self._proc_iters.get(node.pid)
        if it is not None:
            expl = node.explanation
            self._proc_store.set_value(it, 1, sanitize_single_line(node.verdict.level, escape_pango_xml=False, max_len=16))
            self._proc_store.set_value(it, 2, sanitize_single_line(expl.epistemic_tier if expl else "E4", escape_pango_xml=False, max_len=4))
            self._proc_store.set_value(it, 4, sanitize_single_line(expl.summary if expl else "", escape_pango_xml=False, max_len=180))
        self._proc_progress.set_fraction(min(1.0, 0.25 + 0.75 * frac))
        return False

    def _proc_finish_scan(self, snap: proc_inspect.SnapshotResult, canceled: bool) -> bool:
        self._proc_btn_run.set_sensitive(True)
        self._proc_btn_cancel.set_sensitive(False)
        self._proc_btn_cancel.hide()
        self._proc_progress.hide()
        self._proc_cancel = None
        flagged = sum(1 for n in snap.nodes.values() if n.verdict.level in ("HIGH", "CRITICAL"))
        review = sum(1 for n in snap.nodes.values() if n.verdict.level == "MEDIUM")
        state_lbl = "Canceled" if canceled else "Complete"
        self._proc_status.set_text(
            f"{state_lbl} · {len(snap.nodes)} processes ({snap.unique_exec_count} unique) · "
            f"{flagged} urgent, {review} review · Tree {snap.ttft_ms:.0f} ms · Deep {snap.ttdc_ms:.0f} ms · 0.0 J/hr idle"
        )
        return False

    def _proc_select_pid(self, pid: int) -> None:
        it = self._proc_iters.get(pid)
        if it is None:
            return
        path = self._proc_store.get_path(it)
        if path is not None:
            self._proc_tv.expand_to_path(path)
            self._proc_tv.get_selection().select_iter(it)

    def _proc_on_select(self, selection: Any) -> None:
        if self._proc_snap is None:
            return
        model, it = selection.get_selected()
        if it is None:
            return
        pid = int(model.get_value(it, 0))
        node = self._proc_snap.nodes.get(pid)
        if node is None or node.explanation is None:
            return
        expl = node.explanation
        sp = node.spatial
        posture = node.security_posture
        lvl = str(node.verdict.level or "INFO").upper()
        sym, text, tone, _ink, _fill = _RISK_PILL.get(lvl, _RISK_PILL["INFO"])
        tier_s = sanitize_single_line(expl.epistemic_tier, escape_pango_xml=False, max_len=8)
        pkg = sanitize_single_line(node.vocab.package if node.vocab else "", escape_pango_xml=False, max_len=64)
        mem_mode_s = sanitize_single_line(node.mem_mode, escape_pango_xml=False, max_len=32)

        self._proc_badge.set_text(f"{sym} {sanitize_single_line(text, escape_pango_xml=False, max_len=16)}")
        alloy.tone(self._proc_badge, tone)
        prov_note = f"Package: {sanitize_single_line(pkg, escape_pango_xml=False, max_len=64)}" if pkg else "Unmatched local package"
        ctx_tag = " · Provenance context" if node.verdict.provenance_contextualized else ""
        self._proc_source.set_text(
            f"HearthProc analysis · PID {node.pid} · Tier {tier_s} · {prov_note}{ctx_tag}"
        )
        self._proc_detail_header.show()

        self._proc_selected_path = node.exe_path or ""
        self._proc_copy_path.set_visible(bool(self._proc_selected_path))
        exe_clean = sanitize_single_line(node.exe_path or "unavailable (kernel thread or exited)", escape_pango_xml=False, max_len=180)
        self._proc_exe_label.set_text(exe_clean)
        self._proc_exe_label.show()

        self._proc_summary_label.set_text(sanitize_single_line(expl.summary, escape_pango_xml=False, max_len=240))
        if expl.why_flagged:
            self._proc_why_label.set_text(sanitize_single_line(expl.why_flagged, escape_pango_xml=False, max_len=260))
            self._proc_why_label.show()
        else:
            self._proc_why_label.hide()

        cwd_clean = sanitize_single_line(sp.cwd or "not available", escape_pango_xml=False, max_len=140)
        net_bits = []
        if sp.net_outbound:
            net_bits.append("outbound " + ", ".join(sanitize_single_line(x, escape_pango_xml=False, max_len=48) for x in sp.net_outbound[:3]))
        if sp.net_listen:
            net_bits.append("listening " + ", ".join(sanitize_single_line(x, escape_pango_xml=False, max_len=48) for x in sp.net_listen[:2]))
        net_txt = "; ".join(net_bits) if net_bits else "none"
        bucket_txt = ", ".join(f"{sanitize_single_line(k, escape_pango_xml=False, max_len=20)} ({len(v)})" for k, v in sp.open_buckets.items()) or "none"
        where_lines = [
            f"What & where: {sanitize_single_line(expl.what_where, escape_pango_xml=False, max_len=200)}  Working folder: {cwd_clean}",
            f"Files: {bucket_txt}  ·  Network: {net_txt}  ·  io_uring rings: {sp.io_uring_fds}",
            f"Posture: Kthread={node.kthread_flag}, NoNewPrivs={posture.get('nnp', 0)}, Seccomp={posture.get('seccomp', 0)}, TracerPid={posture.get('tracer_pid', 0)}",
        ]
        self._proc_where_label.set_text("\n".join(where_lines))

        codes = ", ".join(
            sanitize_single_line(f"{f.code} ({f.mitre})" if f.mitre else f.code, escape_pango_xml=False, max_len=64)
            for f in node.findings
        ) or "none"
        argv_txt = sanitize_single_line(" ".join(node.argv_redacted[:12]) or "(none)", escape_pango_xml=False, max_len=200)
        z2_lines = [
            f"Executable: {exe_clean}",
            f"SHA-256: {sanitize_single_line(node.exe_sha256 or 'not hashed', escape_pango_xml=False, max_len=80)}",
            f"Package: {sanitize_single_line(pkg or 'none matched', escape_pango_xml=False, max_len=64)}  |  Memory mode: {mem_mode_s}  |  Tier: {tier_s}",
            f"Redacted args: {argv_txt}",
            f"Findings: {sanitize_single_line(codes, escape_pango_xml=False, max_len=180)}",
            f"Cross-view daemon: {'present' if self._proc_snap.hearthd_present else 'absent (procfs view only)'}",
            sanitize_single_line(expl.not_checked, escape_pango_xml=False, max_len=240),
        ]
        self._proc_detail_z2.set_text("\n".join(z2_lines))
        self._proc_expander.show()
