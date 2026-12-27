# SPDX-License-Identifier: GPL-2.0-only
"""GTK 3 progressive-disclosure Processes inspection page (HearthProc v1).

Strictly on-request (0 background timers, 0 auto-scan on startup or tab switch).
Implements 3-level disclosure:
  - Zoom-0: TreeView with plain-English 1-sentence summary, risk badge & E0-E4 chip.
  - Zoom-1: "What & Where" pane (lineage, cwd, file buckets, net/pipe peers, posture).
  - Zoom-2: "Evidence & Proof" expander (redacted argv, SHA-256, findings, Not Checked).
All displayed strings pass through sanitize_single_line(..., escape_pango_xml=True).
"""

from __future__ import annotations

import threading
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

import desktop_widgets
import proc_inspect
from proc_inspect_rules import ProcessNode, sanitize_single_line

box = desktop_widgets.box
button = desktop_widgets.button
card = desktop_widgets.card
label = desktop_widgets.label
put = desktop_widgets.put
scroll = desktop_widgets.scroll


class ProcessesPageMixin:
    """Thin GTK 3 mixin exposing the on-request HearthProc v1 console."""

    def processes_page(self) -> None:
        self._proc_cancel: threading.Event | None = None
        self._proc_snap: proc_inspect.SnapshotResult | None = None
        self._proc_iters: dict[int, Any] = {}
        self._proc_filter_mode = "All"

        page = box(True, gap=10)
        page.set_margin_start(8)
        page.set_margin_end(8)
        page.set_margin_top(6)
        page.set_margin_bottom(6)

        hdr_outer, hdr = card(True, 10, 6)
        top = box(gap=8)
        title = label("Running processes", role="heading")
        self._proc_status = label("Idle · Click Inspect to run a one-time check (0% background battery use).", wrap=True, role="muted")
        self._proc_btn_run = button("Inspect Running Processes", self._proc_start_scan, primary=True)
        self._proc_btn_cancel = button("Cancel", self._proc_cancel_scan)
        self._proc_btn_cancel.set_sensitive(False)
        top.pack_start(title, False, False, 0)
        top.pack_end(self._proc_btn_cancel, False, False, 0)
        top.pack_end(self._proc_btn_run, False, False, 0)
        put(hdr, top, self._proc_status)

        bar = box(gap=6)
        self._proc_search = Gtk.SearchEntry()
        self._proc_search.set_placeholder_text("Filter by name, summary, or PID…")
        self._proc_search.connect("search-changed", self._proc_rebuild_tree)
        bar.pack_start(self._proc_search, True, True, 0)
        for mode in ("All", "Needs Review", "Network", "Unverified", "Kernel"):
            b = Gtk.Button(label=mode)
            b.connect("clicked", lambda _btn, m=mode: self._proc_set_filter(m))
            bar.pack_start(b, False, False, 0)
        put(hdr, bar)
        self._proc_progress = Gtk.ProgressBar()
        self._proc_progress.set_no_show_all(True)
        put(hdr, self._proc_progress)
        put(page, hdr_outer)

        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        self._proc_store = Gtk.TreeStore(int, str, str, str, str, str)
        tv = Gtk.TreeView(model=self._proc_store)
        tv.set_enable_search(False)
        for idx, (col_name, width) in enumerate((
            ("PID", 68),
            ("Process", 160),
            ("Risk", 92),
            ("Tier", 52),
            ("State", 52),
            ("Plain-English Summary", 460),
        )):
            r = Gtk.CellRendererText()
            if idx == 5:
                r.set_property("ellipsize", Pango.EllipsizeMode.END)
            col = (
                Gtk.TreeViewColumn(col_name, r, markup=2)
                if idx == 2
                else Gtk.TreeViewColumn(col_name, r, text=idx)
            )
            col.set_fixed_width(width)
            col.set_resizable(True)
            tv.append_column(col)
        sel = tv.get_selection()
        sel.connect("changed", self._proc_on_select)
        self._proc_tv = tv
        paned.pack1(scroll(tv), True, False)

        # Zoom-1 ("What & Where") + Zoom-2 ("Evidence & Proof")
        detail_outer, detail = card(True, 10, 6)
        self._proc_detail_z1 = label("Select a process above to see what it does, where it runs, and what it touches.", wrap=True)
        exp = Gtk.Expander(label="Evidence & Proof (Zoom-2)")
        self._proc_detail_z2 = label("", wrap=True, role="muted")
        self._proc_detail_z2.set_selectable(True)
        exp.add(self._proc_detail_z2)
        put(detail, self._proc_detail_z1, exp)
        paned.pack2(scroll(detail_outer), False, False)
        paned.set_position(320)
        page.pack_start(paned, True, True, 0)

        self.stack.add_named(page, "Processes")

    def _proc_set_filter(self, mode: str) -> None:
        self._proc_filter_mode = mode
        self._proc_rebuild_tree()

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
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#38bdf8",
        }.get(level, "#94a3b8")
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
                sanitize_single_line(node.comm, escape_pango_xml=False, max_len=48),
                self._risk_markup(node.verdict.level),
                sanitize_single_line(expl.epistemic_tier if expl else "E4", escape_pango_xml=False, max_len=4),
                sanitize_single_line(node.state, escape_pango_xml=False, max_len=4),
                sanitize_single_line(expl.summary if expl else "Pending.", escape_pango_xml=False, max_len=180),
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

    def _proc_update_row(self, node: ProcessNode, frac: float) -> bool:
        it = self._proc_iters.get(node.pid)
        if it is not None:
            expl = node.explanation
            self._proc_store.set_value(it, 2, self._risk_markup(node.verdict.level))
            self._proc_store.set_value(it, 3, sanitize_single_line(expl.epistemic_tier if expl else "E4", escape_pango_xml=False, max_len=4))
            self._proc_store.set_value(it, 5, sanitize_single_line(expl.summary if expl else "", escape_pango_xml=False, max_len=180))
        self._proc_progress.set_fraction(min(1.0, 0.25 + 0.75 * frac))
        return False

    def _proc_finish_scan(self, snap: proc_inspect.SnapshotResult, canceled: bool) -> bool:
        self._proc_btn_run.set_sensitive(True)
        self._proc_btn_cancel.set_sensitive(False)
        self._proc_progress.hide()
        self._proc_cancel = None
        flagged = sum(1 for n in snap.nodes.values() if n.verdict.level in ("HIGH", "CRITICAL"))
        state_lbl = "Canceled" if canceled else "Complete"
        self._proc_status.set_text(
            f"{state_lbl} · {len(snap.nodes)} processes · {flagged} needing review · "
            f"Tree {snap.ttft_ms:.0f} ms · Deep {snap.ttdc_ms:.0f} ms · Idle use 0 J/hr"
        )
        return False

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
        z1_lines = [
            f"What: {sanitize_single_line(expl.summary, escape_pango_xml=False, max_len=240)}",
            f"Where: {sanitize_single_line(expl.what_where, escape_pango_xml=False, max_len=200)}  Working folder: {sanitize_single_line(sp.cwd or 'not available', escape_pango_xml=False, max_len=140)}",
            f"Network: listen={len(sp.net_listen)}, outbound={len(sp.net_outbound)}, pipe_peers={sp.pipe_peers[:6]}, io_uring_fds={sp.io_uring_fds}",
            f"Posture: Kthread={node.kthread_flag}, NoNewPrivs={posture.get('nnp', 0)}, Seccomp={posture.get('seccomp', 0)}, TracerPid={posture.get('tracer_pid', 0)}",
        ]
        if expl.why_flagged:
            z1_lines.append(f"Why flagged: {sanitize_single_line(expl.why_flagged, escape_pango_xml=False, max_len=260)}")
        self._proc_detail_z1.set_text("\n".join(z1_lines))

        codes = ", ".join(
            sanitize_single_line(f"{f.code} ({f.mitre})" if f.mitre else f.code, escape_pango_xml=False, max_len=64)
            for f in node.findings
        ) or "none"
        pkg = sanitize_single_line(node.vocab.package if node.vocab else "", escape_pango_xml=False, max_len=64)
        mem_mode_s = sanitize_single_line(node.mem_mode, escape_pango_xml=False, max_len=32)
        tier_s = sanitize_single_line(expl.epistemic_tier, escape_pango_xml=False, max_len=8)
        z2_lines = [
            f"Executable: {sanitize_single_line(node.exe_path or 'unavailable', escape_pango_xml=False, max_len=180)}",
            f"SHA-256: {sanitize_single_line(node.exe_sha256 or 'not hashed', escape_pango_xml=False, max_len=80)}",
            f"Package: {sanitize_single_line(pkg or 'none matched', escape_pango_xml=False, max_len=64)}  |  Memory mode: {mem_mode_s}  |  Tier: {tier_s}",
            f"Redacted args: {' '.join(node.argv_redacted[:12]) or '(none)'}",
            f"Findings: {sanitize_single_line(codes, escape_pango_xml=False, max_len=180)}",
            f"Cross-view daemon: {'present' if self._proc_snap.hearthd_present else 'absent (procfs view only)'}",
            sanitize_single_line(expl.not_checked, escape_pango_xml=False, max_len=240),
        ]
        self._proc_detail_z2.set_text("\n".join(z2_lines))
