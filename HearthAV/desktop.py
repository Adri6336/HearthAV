# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop console. Heavy reads and scanning stay out of the GTK event loop."""
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, GdkPixbuf, Gdk
import audit
import core_alerts
import investigation
import events
import guard
import preferences
import vault
from scanner import HERE, STALE, response_root, safe

ICON = (
    HERE / "system/hearthav.svg"
    if HERE != Path("/usr/lib/hearthav")
    else Path("/usr/share/icons/hicolor/scalable/apps/hearthav.svg")
)
CSS = b"""
#hearth { background: #faf8f6; color: #302c37; }
#hearth label { color: #302c37; font-family: Cantarell, Sans; }
#hearth .muted { color: #6e6671; font-size: 10pt; }
#hearth .heading { font-size: 19pt; font-weight: 800; }
#hearth .smallhead { font-size: 11pt; font-weight: bold; }
#hearth .side { background: #272231; }
#hearth .side label { color: #fdf7f2; }
#hearth .side .muted { color: #d9cbd7; }
#hearth .side .brand { font-size: 15pt; font-weight: 800; }
#hearth .panel { background: #fff; border: 1px solid #e9e3e0; border-radius: 13px; }
#hearth .hero { background-image: linear-gradient(112deg,#352c40,#533347 65%,#874838); border-radius: 16px; }
#hearth .hero label { color: #fffaf7; }
#hearth .hero .muted { color: #f2dad5; }
#hearth .hero.warning { background-image: linear-gradient(110deg,#512639,#833442); }
#hearth .number { font-size: 17pt; font-weight: 800; color: #372d41; }
#hearth button { background-image: none; background-color: #fff; box-shadow: none; text-shadow: none;
 border: 1px solid #dfd8d9; border-radius: 8px; padding: 7px 13px; color: #342d3c; }
#hearth button:hover { background-color:#fff1e7; border-color: #f39763; }
#hearth button.primary { background-color: #ff985b; border-color:#ff985b; font-weight: bold; }
#hearth button.primary:hover { background-color:#ffb780; }
#hearth button:disabled label { color:#948b92; }
#hearth button:checked { background-color: #ffe1cd; }
#hearth headerbar { background: #272231; box-shadow: none; border-color: #44394a; }
#hearth headerbar label { color: #fff8f1; }
#hearth .side image { color: #ffe1cb; }
#hearth switch slider { background: #ffffff; }
#hearth switch { background: #c8bec8; border-color: #9c8b99; }
#hearth .side button { background: transparent; border-color: transparent; padding:10px 12px; }
#hearth .side button:hover { background-color:#3a3246; }
#hearth .side button.current { background-color:#4d3944; }
#hearth .side button.current label { color:#ffb886; font-weight: bold; }
#hearth treeview { background: #fff; color: #302c37; }
#hearth treeview:selected { background: #fbe2d4; color: #372938; }
#hearth treeview header button { background: #f5f0ee; border-radius:0; }
#hearth switch:checked { background-color:#aa492b; border-color:#aa492b; }
#hearth .badge { color:#993c20; font-size:10pt; font-weight:bold; }
#hearth button:focus, #hearth treeview:focus, #hearth switch:focus {
 outline: 2px solid #9f4022; outline-offset: -3px; }
#hearth .side button:focus { outline-color:#ffbd8e; }
#hearth .review { background:#fff0e5; border:1px solid #f5c6a6; border-radius:12px; }
#hearth .review label { color:#693522; }
"""


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def label(text="", *, wrap=False, role=None):
    w = Gtk.Label(label=text, xalign=0)
    w.set_line_wrap(wrap)
    if wrap:
        w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(64)
    if role:
        style(w, role)
    return w


def button(title, fn, primary=False):
    w = Gtk.Button.new_with_label(title)
    if primary:
        style(w, "primary")
    w.connect("clicked", fn)
    return w


def box(vertical=False, gap=10, role=None, pad=0):
    w = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=gap
    )
    if role:
        style(w, role)
    for setter in (w.set_margin_start, w.set_margin_end, w.set_margin_top, w.set_margin_bottom):
        setter(pad)
    return w


def card(vertical=False, gap=8, pad=17, role="panel"):
    outer = box(vertical, 0, role)
    inner = box(vertical, gap, pad=pad)
    outer.pack_start(inner, True, True, 0)
    return outer, inner


def put(parent, *children):
    for child in children:
        parent.pack_start(child, False, False, 0)


def scroll(widget):
    view = Gtk.ScrolledWindow()
    view.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    view.add(widget)
    return view


OPTIONS = [
    (
        "learn",
        "Learn typical activity",
        "Estimate novelty locally. Unfamiliar activity alone only triggers review.",
    ),
    (
        "watch_processes",
        "Observe running applications",
        "Sample your processes without storing command lines.",
    ),
    (
        "inspect_maps",
        "Inspect executable mappings",
        "Look for unusual executable memory and changes in process activity.",
    ),
    (
        "developer_watch",
        "Check developer tools",
        "Watch selected AI client settings and Python startup hooks.",
    ),
    (
        "browser_watch",
        "Check browser extensions",
        "Review extension permissions, code changes and links to local applications.",
    ),
    (
        "deep_review",
        "Inspect unusual activity again",
        "Check the file tail or queue another scan of an unusual user program.",
    ),
    (
        "auto_quarantine",
        "Quarantine confirmed downloads",
        "Move an eligible file to private storage after two matching signature scans.",
    ),
    (
        "pause_process",
        "Briefly pause a confirmed program",
        "Pause up to 16 matching native processes together for about five seconds.",
    ),
    ("energy", "Power mode", "Adaptive reduces background work while the battery is discharging."),
    ("sensitivity", "Novelty sensitivity", "Higher sensitivity may produce more false alarms."),
    (
        "sweep_minutes",
        "Background sweep",
        "Minutes between checks for missed file events when plugged in.",
    ),
    ("process_seconds", "Process sampling", "Seconds between observations when plugged in."),
    ("batch_size", "Walk batch size", "Directory entries visited before yielding to incoming events."),
    (
        "burst_count",
        "Bulk change alert",
        "Distinct documents changed in ten seconds before a review alert.",
    ),
]


class Window(Gtk.Window):
    def __init__(self):
        super().__init__(title="HearthAV")
        self.set_name("hearth")
        self.set_default_size(980, 680)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_icon_from_file(str(ICON))
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            self.get_screen(), sheet, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        self.log = events.Log()
        self.records = self.job = None
        self.loading = self.closed = self.busy = False
        self.connect("destroy", self.shutdown)
        self.connect("key-press-event", self.shortcut)
        self.set_titlebar(Gtk.HeaderBar(title="HearthAV", show_close_button=True))
        root = box(gap=0)
        self.add(root)
        outer, side = card(True, 6, 15, "side")
        outer.set_size_request(190, -1)
        put(root, outer)
        logo = box(gap=9)
        logo.set_margin_bottom(23)
        logo.set_margin_top(6)
        put(logo, self.mark(33), label("HearthAV", role="brand"))
        put(side, logo)
        main = box(True, 13, pad=23)
        root.pack_start(main, True, True, 0)
        self.stack = Gtk.Stack(
            transition_type=Gtk.StackTransitionType.CROSSFADE, transition_duration=155
        )
        main.pack_start(self.stack, True, True, 0)
        self.nav = {}
        for name, icon in (
            ("Overview", "go-home-symbolic"),
            ("Activity", "view-list-symbolic"),
            ("Investigate", "system-search-symbolic"),
            ("Protection", "security-high-symbolic"),
            ("Network", "network-wired-symbolic"),
            ("Advanced", "preferences-system-symbolic"),
        ):
            nav = Gtk.Button()
            line = box(gap=12)
            glyph = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
            put(line, glyph, label(name))
            nav.add(line)
            nav.get_accessible().set_name(name)
            if name == "Investigate":
                nav.set_tooltip_text("Review findings and save a private report. Ctrl+I opens the selected Activity row.")
            nav.connect("clicked", lambda _, n=name: self.show_page(n))
            put(side, nav)
            self.nav[name] = nav
        self.sidebar = label("Local protection", wrap=True, role="muted")
        side.pack_end(label(f"HearthAV    {guard.RELEASE}", role="muted"), False, False, 4)
        side.pack_end(self.sidebar, False, False, 4)
        self.actions = [
            button("Quick scan", lambda *_: self.start("scan"), True),
            button("Scan file…", lambda *_: self.pick(False)),
            button("Scan folder…", lambda *_: self.pick(True)),
            button("Self-test", lambda *_: self.start("self-test")),
        ]
        self.overview()
        self.activity_page()
        self.review_page()
        self.network_page()
        self.options = {}
        try:
            self.saved_settings = preferences.read(self.log)
        except (ValueError, OSError, RecursionError, sqlite3.Error):
            self.saved_settings = None
        self.settings_page("Protection", OPTIONS[:8])
        self.settings_page("Advanced", OPTIONS[8:])
        footer = box()
        self.spinner = Gtk.Spinner()
        self.result = label(
            "Quick scan checks Downloads, Desktop and local programs.", wrap=True, role="muted"
        )
        self.result.set_lines(2)
        self.result.set_ellipsize(Pango.EllipsizeMode.END)
        put(footer, self.spinner)
        footer.pack_start(self.result, True, True, 0)
        self.cancel = button("Cancel scan", self.cancel_scan)
        self.cancel.set_no_show_all(True)
        put(footer, self.cancel)
        put(main, footer)
        self.show_page("Overview")
        self.refresh()
        self.timer = GLib.timeout_add_seconds(3, self.refresh)

    def mark(self, width):
        return Gtk.Image.new_from_pixbuf(
            GdkPixbuf.Pixbuf.new_from_file_at_scale(str(ICON), width, -1, True)
        )

    def shortcut(self, _, event):
        if (event.state & Gtk.accelerator_get_default_mod_mask() == Gdk.ModifierType.CONTROL_MASK
                and event.keyval == Gdk.KEY_i):
            if self.stack.get_visible_child_name() == "Activity" and self.selected():
                self.open_case()
            else:
                self.show_page("Investigate")
            return True
        return False

    def show_page(self, name, ident=None):
        self.stack.set_visible_child_name(name)
        for key, b in self.nav.items():
            getattr(b.get_style_context(), "add_class" if key == name else "remove_class")("current")
            b.get_accessible().set_description("Current page" if key == name else "")
        if name == "Network" and not self.job:
            self.result.set_text("Network changes apply to every account on this computer.")
        elif not self.job and self.result.get_text().startswith("Network changes apply"):
            self.result.set_text("Quick scan checks Downloads, Desktop and local programs.")
        if name == "Activity":
            self.refresh()
        elif name == "Investigate":
            self.load_review(ident)

    def overview(self):
        page = box(True, 15)
        self.stack.add_named(scroll(page), "Overview")
        put(page, label("Overview", role="heading"))
        self.hero, line = card(False, 22, 24, "hero")
        put(page, self.hero)
        details = box(True, 7)
        self.title_line = label("Checking local protection…", wrap=True, role="heading")
        self.sub = label(wrap=True, role="muted")
        self.hero_hint = label(wrap=True, role="muted")
        put(details, self.title_line, self.sub, self.hero_hint)
        line.pack_start(details, True, True, 0)
        put(line, self.mark(98))
        actions = box()
        put(actions, *self.actions)
        put(page, actions)
        metrics = box()
        metrics.set_homogeneous(True)
        self.metrics = []
        for title in ("Files checked", "Visible processes", "Queued checks"):
            tile, col = card(True, 4, 15)
            value = label("—", role="number")
            self.metrics.append(value)
            put(col, label(title, role="muted"), value)
            metrics.pack_start(tile, True, True, 0)
        put(page, metrics)
        panel, summary = card(True, 12)
        row = box()
        self.attention = label("Recent activity", role="smallhead", wrap=True)
        row.pack_start(self.attention, True, True, 0)
        put(row, button("Review activity", lambda *_: self.show_page("Activity")))
        self.summary = label(wrap=True, role="muted")
        put(summary, row, self.summary)
        put(page, panel)
        self.learning = label(wrap=True, role="muted")
        put(page, self.learning)

    def activity_page(self):
        page = box(True, 12)
        self.stack.add_named(page, "Activity")
        top = box()
        self.activity = label("Activity", role="heading")
        top.pack_start(self.activity, True, True, 0)
        self.safe_list = Gtk.ToggleButton.new_with_label("Safe list")
        self.limits = Gtk.CheckButton.new_with_label("Include scan limits")
        for b in (self.safe_list, self.limits):
            b.connect("toggled", self.refresh)
        put(top, self.limits, self.safe_list)
        put(page, top)
        self.rows = Gtk.ListStore(str, str, str)
        self.table = Gtk.TreeView(model=self.rows)
        self.table.get_accessible().set_name("Activity. Press Enter to investigate this finding.")
        self.table.connect("row-activated", self.open_case)
        for idx, heading in enumerate(("Time", "Type", "Finding")):
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 9)
            if idx == 2:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(heading, cell, text=idx)
            column.set_expand(idx == 2)
            self.table.append_column(column)
        self.table.get_selection().connect("changed", self.select)
        page.pack_start(scroll(self.table), True, True, 0)
        panel, inside = card(True, 8)
        self.detail = label(wrap=True, role="muted")
        self.detail.set_selectable(True)
        self.detail.set_lines(5)
        self.detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.allow = button("Mark safe…", self.decide)
        self.isolate = button("Quarantine…", self.quarantine, True)
        self.allow.set_sensitive(False)
        self.isolate.set_sensitive(False)
        buttons = box()
        self.inspect = button("Investigate", self.open_case)
        self.inspect.set_tooltip_text("View the timeline and export this finding. Ctrl+I")
        self.inspect.set_sensitive(False)
        put(buttons, self.inspect, self.isolate, self.allow, button("Restore…", self.restore))
        put(inside, self.detail, buttons)
        put(page, panel)

    def open_case(self, *_):
        row = self.selected()
        if row:
            self.show_page("Investigate", row[5])

    def review_page(self):
        self.review = self.review_text = self.review_id = None
        self.review_loading = self.exporting = False
        page = box(True, 12)
        self.stack.add_named(page, "Investigate")
        header = box()
        header.pack_start(label("Investigate", role="heading"), True, True, 0)
        self.refresh_report = button("Refresh", lambda *_: self.load_review(self.review_id))
        self.export_report = button("Save .txt…", self.save_report, True)
        self.export_report.set_tooltip_text("Save a private report and a separate AI instruction file.")
        self.export_report.set_sensitive(False)
        put(header, self.refresh_report, self.export_report)
        put(page, header)

        tile, about = card(True, 6, 15, "review")
        self.review_status = label(wrap=True, role="smallhead")
        self.review_scope = label(wrap=True, role="muted")
        put(about, self.review_status, self.review_scope)
        put(page, tile)
        self.review_rows = Gtk.ListStore(str, str, str, str)
        self.case_table = Gtk.TreeView(model=self.review_rows)
        self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        for idx, title in enumerate(("ID", "UTC", "Type", "Observation")):
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 8)
            cell.set_property("xpad", 9)
            if idx == 3:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, cell, text=idx)
            column.set_expand(idx == 3)
            self.case_table.append_column(column)
        self.case_table.get_selection().connect("changed", self.choose_case)
        self.case_table.connect("row-activated", self.case_timeline)
        page.pack_start(scroll(self.case_table), True, True, 0)

        panel, detail = card(True, 8)
        self.review_advice = label("Select a finding to review its context.", wrap=True)
        self.review_advice.set_selectable(True)
        actions = box()
        self.all_cases = button("All groups", lambda *_: self.load_review(None))
        self.timeline = button("View timeline", self.case_timeline)
        put(actions, self.all_cases, self.timeline)
        put(detail, self.review_advice, actions)
        put(page, panel)
        self.all_cases.set_sensitive(False)
        self.timeline.set_sensitive(False)

    def load_review(self, ident):
        if self.exporting or self.review_loading:
            self.result.set_text("Wait for the current report to finish, then select a finding.")
            return
        self.review_loading = True
        self.review_id = ident
        self.review = self.review_text = None
        self.review_rows.clear()
        self.export_report.set_sensitive(False)
        self.timeline.set_sensitive(False)
        self.refresh_report.set_sensitive(False)
        self.all_cases.set_sensitive(False)
        self.review_status.set_text("Checking the journal and protection status…")
        self.review_scope.set_text("This view hides paths and file hashes.")
        self.review_advice.set_text("")

        def read():
            try:
                tool = "hearthav_investigate" if ident else "hearthav_triage"
                view = audit.invoke(tool, {"id": ident} if ident else {})
                status = investigation.coverage()
                text = investigation.render(view, status)
                GLib.idle_add(self.display_review, view, status, text)
            except Exception:
                GLib.idle_add(self.display_review, None, None, None)

        threading.Thread(target=read, daemon=True).start()

    def display_review(self, view, status, text):
        self.review_loading = False
        if self.closed:
            return False
        self.refresh_report.set_sensitive(True)
        self.all_cases.set_sensitive(bool(self.review_id))
        if not view:
            self.review_status.set_text("This report is unavailable.")
            self.review_scope.set_text("The event may have expired. Check local history or return to All groups.")
            return False
        self.review, self.review_text = view, text
        self.export_report.set_sensitive(True)
        if self.review_id:
            rows = view["timeline"]
            title = f"Timeline for #{self.review_id}   ·   Showing {len(rows)} of {view['candidate_count']}"
            self.case_table.get_accessible().set_name("Event timeline in UTC. Press Enter to change the focus.")
        else:
            rows = [g["focus"] for g in view["groups"]]
            title = f"Review queue   ·   Showing {len(rows)} of {view['group_count']}"
            self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        risk = ("Check coverage" if status["heartbeat"] != "recent" or status.get("definitions") != "within_age_limit"
                or status.get("watch_errors") or status.get("browser_gaps")
                or status.get("browser_pass_completed") is False or status["guard"] != "ready" or status["inventory"] != "passed"
                or status.get("shield") in ("stale", "degraded") else "Local history consistent")
        if status["heartbeat"] != "recent":
            risk = "Monitor " + status["heartbeat"]
        if view["unconfirmed_pauses"]:
            risk = "Check pause outcome"
        if not view["integrity"]["valid"]:
            risk = "History verification failed"
        self.review_status.set_text(title + "   ·   " + risk)
        self.review_status.set_tooltip_text(
            f"Monitor {status['heartbeat']}   ·   Guard {status['guard']}   ·   Inventory {status['inventory']}"
        )
        suffix = "   ·   Older findings omitted" if view["older_omitted"] or view["history_gap"] else ""
        self.review_scope.set_text(
            f"{view['as_of'].replace('T',' ')}   ·   Findings checked  {view['examined']}   ·   "
            f"{view['coverage_gaps']} incomplete   ·   {view['approved_rows']} approved" + suffix
        )
        self.case_rows = rows
        focus = 0
        for i, item in enumerate(rows):
            if item["id"] == self.review_id:
                focus = i
            text = item["observation"]
            if item["approval_id"]:
                text = "Approved   ·   " + text
            self.review_rows.append([f"#{item['id']}", item["at"][5:-1].replace("T", " "),
                                     item["level"].capitalize(), text])
        if rows:
            self.case_table.get_selection().select_path(focus)
            self.case_table.scroll_to_cell(Gtk.TreePath.new_from_indices([focus]), None, True, 0.5, 0)
        else:
            self.review_advice.set_text("No findings in this snapshot. Check Advanced for coverage gaps.")
        self.result.set_text("Save a private report and AI instructions. No data is sent from HearthAV.")
        return False

    def case_index(self):
        model, it = self.case_table.get_selection().get_selected()
        if it is not None:
            return model.get_path(it).get_indices()[0]

    def choose_case(self, *_):
        index = self.case_index()
        self.timeline.set_sensitive(False)
        if index is None or not self.review:
            return
        item = self.case_rows[index]
        self.timeline.set_sensitive(item["id"] != self.review_id and not self.exporting)
        if self.review_id:
            context = {
                "focus": "Timeline focus",
                "same_sha256": "Same file hash",
                "same_subject_and_pid_within_5s": "Same subject and PID within five seconds",
                "same_subject_only": "Same subject only",
                "time_only": "Close in time only",
            }[item["link"]]
        else:
            group = self.review["groups"][index]
            by = "hash" if item["content"] else "subject"
            context = ("Single finding" if group["rows"] == 1 else
                       f"{group['rows']} grouped by {by}   ·   Rules  {group['rules']}")
        action = next((a for a in reversed(self.review["actions"]) if a["id"] == item["id"]), None)
        detail = f"#{item['id']}   ·   {context}   ·   {item['location_hint'].replace('_', ' ')}"
        if action:
            detail += "   ·   " + action["action"].replace("_", " ")
        guidance = investigation.advice(item)
        if any(pause["id"] == item["id"] for pause in self.review["unconfirmed_pauses"]):
            guidance = "Pause requested without a later resume or skip in this view. Check current status independently."
        self.review_advice.set_text(detail + "\n" + guidance)

    def case_timeline(self, *_):
        index = self.case_index()
        if index is not None and self.case_rows[index]["id"] != self.review_id:
            self.load_review(self.case_rows[index]["id"])

    def save_report(self, *_):
        if self.exporting or not self.review_text:
            return
        text = self.review_text
        scope = f"the timeline for #{self.review_id}" if self.review_id else "the review queue"
        if not self.confirm(
            "Save two private text files?",
            f"This saves {scope} and separate AI instructions. Paths, hashes and raw messages are hidden. "
            "Times, activity and security status are sensitive. Review both files before sharing.",
            "Save files",
        ):
            return
        self.exporting = True
        for w in (self.export_report, self.refresh_report, self.timeline, self.all_cases):
            w.set_sensitive(False)

        def write():
            try:
                paths = investigation.write_pair(text)
            except Exception:
                paths = None
            GLib.idle_add(self.saved_report, paths)

        threading.Thread(target=write, daemon=False).start()

    def saved_report(self, paths):
        self.exporting = False
        if self.closed:
            return False
        self.export_report.set_sensitive(True)
        self.refresh_report.set_sensitive(True)
        self.all_cases.set_sensitive(bool(self.review_id))
        self.choose_case()
        if not paths:
            self.result.set_text("Report save failed. Check the permissions and space in your private state folder.")
            return False
        folder = str(Path(paths["report"]).parent)
        self.result.set_text("Saved a local report and AI instructions. Review them before sharing.")
        dialog = Gtk.Dialog(title="Reports saved", transient_for=self, modal=True)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        body = box(True, 12, pad=20)
        path = Gtk.Entry(text=folder, editable=False)
        path.get_accessible().set_name("Private report folder")
        put(body, label("Two text files saved", role="smallhead"),
            label(investigation.REPORT + "\n" + investigation.GUIDE),
            label("Copy this folder path. In Files, press Ctrl+L and paste the path.", wrap=True), path)
        dialog.get_content_area().add(body)
        dialog.show_all()
        path.grab_focus()
        path.select_region(0, -1)
        dialog.run()
        dialog.destroy()
        return False

    def network_page(self):
        page = box(True, 14)
        self.stack.add_named(scroll(page), "Network")
        put(page, label("Network", role="heading"))
        panel, body = card(True, 8, 20, "hero")
        self.network_title = label("Checking firewall status…", role="heading", wrap=True)
        self.network_detail = label(wrap=True, role="muted")
        put(body, self.network_title, self.network_detail)
        put(page, panel)
        self.network_busy = self.network_ready = False
        self.network_feedback = False
        self.network_configured = False
        self.network_mode = None
        self.network_choices = {
            "balanced": ("Balanced", "Block unexpected incoming connections. Apps can go online unless a rule blocks them."),
            "public": ("Public Wi-Fi", "Use tighter limits on repeated remote login attempts when you travel."),
            "shadow": ("Preview for 24 hours", "Count what would be blocked. While previewing, HearthAV stops blocking network traffic. Your other firewall stays in place."),
            "server": ("Server", "Allow more remote login attempts. Set up rules for the services you want to share."),
            "strict": ("Strict", "Block outgoing connections unless a rule allows them. Some apps may go offline."),
            "lockdown": ("Lockdown", "Restrict both incoming and outgoing connections. Check your access rules first."),
        }
        panel, body = card(True, 10)
        self.network_choice = Gtk.ComboBoxText()
        for key, (title, _) in self.network_choices.items():
            self.network_choice.append(key, title)
        self.network_choice.get_accessible().set_name("Firewall profile")
        self.network_explain = label(wrap=True, role="muted")
        self.network_choice.connect("changed", lambda w: self.network_explain.set_text(
            self.network_choices[w.get_active_id()][1]))
        self.network_choice.set_active_id("balanced")
        self.network_try = button("Try for 30 seconds", self.network_change, True)
        self.network_end = button("End preview", lambda *_: self.network_command(["end-preview"]))
        self.network_end.set_no_show_all(True)
        row = box()
        row.pack_start(self.network_choice, True, True, 0)
        put(row, self.network_try, self.network_end)
        self.network_note = label(wrap=True, role="muted")
        put(body, label("Choose a firewall profile", role="smallhead"), row, self.network_explain, self.network_note)
        self.network_controls = panel
        panel.set_no_show_all(True)
        body.show_all()
        put(page, panel)
        panel, body = card(True, 8)
        head = box()
        head.pack_start(label("Blocked connections", role="smallhead"), True, True, 0)
        put(head, button("View activity", lambda *_: self.show_page("Activity")))
        put(body, head, label("Check which program was running before allowing a connection. If you’re unsure, keep it blocked.", role="muted", wrap=True))
        put(page, panel)
        advanced = Gtk.Expander(label="Advanced · Preview custom rules")
        editor = box(True, 8, pad=10)
        self.policy_text = Gtk.TextView(monospace=True)
        self.policy_text.get_accessible().set_name("Draft firewall policy in TOML")
        self.policy_text.get_buffer().set_text('profile = "balanced"\n')
        self.policy_text.set_size_request(-1, 130)
        self.policy_result = label(wrap=True, role="muted")
        self.policy_result.set_selectable(True)
        put(editor, label("Check a draft policy locally. This preview does not change your connections.", wrap=True),
            self.policy_text, button("Check rules", self.network_preview), self.policy_result)
        advanced.add(editor)
        put(page, advanced)
        self.network_advanced = advanced
        editor.show_all()
        self.network_tool = Path("/usr/bin/hearth-ctl")

    def network_status(self, data):
        net = data.get("unified") if data.get("active") else {}
        if not isinstance(net, dict):
            net = {}
        mode, profile = net.get("mode"), net.get("profile")
        installed = self.network_tool.is_file()
        title = "Network protection is optional"
        detail = "The HearthAV firewall tools aren’t installed. You can still scan files and review activity."
        if mode == "unavailable" or (not mode and (installed or data.get("unified"))):
            title, detail = "Firewall status unavailable", "Previously applied rules may still be active. Ask your administrator to check the protection service."
        elif mode == "safe":
            title, detail = "Safe mode", "Additional HearthAV rules are paused for recovery."
        elif profile == "off":
            title = "No active profile reported"
            detail = ("Choose a profile below to try network protection." if net.get("control")
                      else "Firewall management is disabled. Previously applied rules may still be active.")
        elif isinstance(profile, str) and profile in self.network_choices:
            title = "Firewall · " + self.network_choices[profile][0]
            detail = ("Check your apps during the 24-hour preview. HearthAV is only observing connections."
                      if profile == "shadow" else "Network rules are active for everyone using this computer.")
            if net.get("pending"):
                title = "Temporary settings"
                detail = "These changes will be undone unless an administrator confirms them."
        if type(net.get("preview_count")) is int and (profile == "shadow" or net["preview_count"]):
            detail += f' Preview recorded {net["preview_count"]:,} connection alerts for this account.'
        if mode == "cgroup":
            detail += " Kernel file blocking and some checks on existing connections are unavailable."
        elif mode == "firewall":
            detail += " Kernel monitoring is off. File scans work independently."
        if net.get("partial") is True:
            detail += " Home folder monitoring is incomplete."
        factors = net.get("factors")
        if isinstance(factors, list) and len(factors) == 3 and all(type(k) is str and k in core_alerts.FACTORS for k in factors):
            self.evidence.set_text("What stood out in the latest high-priority alert  ·  "
                                   + ", ".join(core_alerts.FACTORS[k] for k in factors))
            self.evidence.show()
        else:
            self.evidence.hide()
        self.network_title.set_text(title)
        self.network_detail.set_text(detail)
        if mode in ("lsm", "cgroup", "firewall") and not self.network_configured:
            if isinstance(profile, str) and profile in self.network_choices:
                self.network_choice.set_active_id(profile)
            self.network_configured = True
        self.network_mode = mode
        self.network_controls.set_visible(installed and mode in ("lsm", "cgroup", "firewall"))
        self.network_advanced.set_visible(installed)
        self.network_ready = net.get("control") is True and not net.get("pending")
        self.network_try.set_sensitive(self.network_ready and not self.network_busy and profile != "shadow")
        self.network_end.set_visible(profile == "shadow")
        self.network_end.set_sensitive(self.network_ready and not self.network_busy)
        if not self.network_busy and not self.network_feedback:
            self.network_note.set_text("Administrator approval is required. Test your connection before keeping any change."
                if self.network_ready else ("Waiting for confirmation." if net.get("pending")
                else "Firewall changes require administrator setup."))

    def network_preview(self, *_):
        buf = self.policy_text.get_buffer()
        text = buf.get_text(*buf.get_bounds(), False)
        if len(text.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def preview():
            try:
                reply = subprocess.run([self.network_tool, "diff", "-"], input=text, text=True,
                                       capture_output=True, timeout=4, check=True)
                msg = reply.stdout
            except (OSError, subprocess.SubprocessError):
                msg = "Check the profile, network addresses and port numbers, then try again."
            GLib.idle_add(self.policy_result.set_text, msg)
        threading.Thread(target=preview, daemon=True).start()

    def network_change(self, *_):
        profile = self.network_choice.get_active_id()
        if profile == "shadow" and self.network_mode != "lsm":
            self.network_note.set_text("Preview needs full kernel monitoring. Your current settings are unchanged.")
            return
        title, detail = self.network_choices[profile]
        prompt = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=f"Try {title} on this computer?")
        prompt.format_secondary_text(detail + "\n\nThis affects everyone using the computer. Test your connection before keeping the change.")
        prompt.add_button("Cancel", Gtk.ResponseType.CANCEL)
        prompt.add_button("Try settings", Gtk.ResponseType.OK)
        prompt.set_default_response(Gtk.ResponseType.CANCEL)
        accept = prompt.run() == Gtk.ResponseType.OK
        prompt.destroy()
        if accept:
            self.network_command(["profile", profile, "--confirm", "30s"])

    def network_command(self, args):
        if self.network_busy or not self.network_ready:
            return
        self.network_busy = True
        self.network_try.set_sensitive(False)
        self.network_end.set_sensitive(False)
        self.network_note.set_text("Waiting for administrator approval…")
        def worker():
            try:
                out = subprocess.check_output(["/usr/bin/pkexec", self.network_tool, *args],
                                              text=True, stderr=subprocess.DEVNULL, timeout=60).strip()
            except (OSError, subprocess.SubprocessError):
                out = ""
            GLib.idle_add(self.network_reply, out)
        threading.Thread(target=worker, daemon=True).start()

    def network_reply(self, reply):
        if self.closed:
            return False
        self.network_busy = False
        prefix, _, token = reply.partition(" ")
        if prefix == "pending" and len(token) == 64 and all(c in "0123456789abcdef" for c in token):
            dialog = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                       text="Can you still connect?")
            dialog.add_button("Undo changes", Gtk.ResponseType.CANCEL)
            dialog.add_button("Keep settings", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            deadline = time.monotonic() + 29
            def countdown():
                seconds = max(0, int(deadline-time.monotonic()))
                dialog.format_secondary_text(f"Try a site or app you use. Settings revert automatically in about {seconds} seconds unless you confirm.")
                if not seconds:
                    dialog.response(Gtk.ResponseType.CLOSE)
                return True
            countdown()
            timer = GLib.timeout_add(500, countdown)
            response = dialog.run()
            GLib.source_remove(timer)
            dialog.destroy()
            if response in (Gtk.ResponseType.OK, Gtk.ResponseType.CANCEL):
                self.network_ready = True
                self.network_command(["confirm" if response == Gtk.ResponseType.OK else "rollback", token])
                return False
        self.network_feedback = True
        self.network_note.set_text({"confirmed": "Settings saved.", "restored": "Previous settings restored."}.get(
            reply, "Change not confirmed. Check the firewall status. Temporary changes expire after 30 seconds."))
        self.refresh()
        return False

    def settings_page(self, name, settings):
        page = box(True, 12)
        holder = box(True, 10)
        self.stack.add_named(holder, name)
        top = box()
        top.pack_start(label(name, role="heading"), True, True, 0)
        put(top, button("Save settings", self.save_settings, True))
        put(holder, top)
        holder.pack_start(scroll(page), True, True, 0)
        values = self.saved_settings or preferences.DEFAULTS
        if self.saved_settings is None:
            put(page, label(preferences.MISMATCH, wrap=True))
        if name == "Advanced":
            self.scope = label(wrap=True, role="muted")
            self.model_info = label(wrap=True, role="muted")
            self.audit_info = label(wrap=True, role="muted")
            self.evidence = label(wrap=True, role="muted")
            self.shield_info = label(wrap=True, role="muted")
            self.probes = label(wrap=True, role="muted")
            panel, body = card(True, 7)
            put(
                body,
                label("Coverage and learning", role="smallhead"),
                self.scope,
                self.model_info,
                self.audit_info,
                self.evidence,
                self.shield_info,
                self.probes,
            )
            put(page, panel)
        else:
            put(
                page,
                label(
                    "Changes apply to the local monitor within about ten seconds.",
                    role="muted",
                    wrap=True,
                ),
            )
        for key, title, desc in settings:
            if key == "auto_quarantine":
                put(
                    page,
                    label("Automatic response", role="smallhead"),
                    label(
                        "Optional for confirmed signatures in Downloads. Automatic quarantine keeps a second scanner ready when memory permits. It can use about 1 GiB of extra RAM. Check Advanced for its status.",
                        wrap=True,
                        role="muted",
                    ),
                )
            tile, row = card(False, 14, 14)
            copy = box(True, 3)
            put(copy, label(title, role="smallhead"), label(desc, role="muted", wrap=True))
            row.pack_start(copy, True, True, 0)
            if key in preferences.CHOICES:
                w = Gtk.ComboBoxText()
                for value in preferences.CHOICES[key]:
                    w.append_text(str(value).capitalize())
                w.set_active(preferences.CHOICES[key].index(values[key]))
            else:
                w = Gtk.Switch(active=values[key])
            w.set_valign(Gtk.Align.CENTER)
            w.get_accessible().set_name(title)
            self.options[key] = w
            put(row, w)
            put(page, tile)
        put(page, label("Save settings applies changes from both settings pages.", role="muted"))

    def save_settings(self, *_):
        if self.saved_settings is None:
            self.result.set_text(preferences.MISMATCH)
            return
        changes = {
            k: preferences.CHOICES[k][w.get_active()] if k in preferences.CHOICES else w.get_active()
            for k, w in self.options.items()
        }
        folder = None
        if changes["pause_process"] or changes["auto_quarantine"]:
            folder = response_root()
            if folder is None:
                self.result.set_text("Automatic response requires an eligible Downloads folder.")
                return
            if not self.confirm(
                "Allow automatic responses?",
                "Enabled actions can move files or briefly interrupt up to 16 matching processes. "
                "Signature matches can be false positives. Restore files from Activity. "
                f"These actions apply to files under {safe(folder)}",
                "Save settings",
            ):
                return

        def save():
            self.saved_settings = preferences.save(
                changes, self.log, expected=self.saved_settings, approved_root=folder
            )
            return "Settings saved. The monitor will pick them up shortly."

        self.background(save)

    def background(self, fn):
        if self.busy:
            return
        self.busy = True
        self.spinner.start()

        def finish(msg):
            self.busy = False
            if not self.closed:
                self.result.set_text(msg)
                if not self.job:
                    self.spinner.stop()
                self.refresh()
            return False

        def work():
            try:
                msg = fn()
            except Exception as exc:
                msg = "Operation failed. " + safe(exc)
            GLib.idle_add(finish, msg)

        threading.Thread(target=work, daemon=False).start()

    def refresh(self, *_):
        if self.closed or self.loading:
            return True
        self.loading = True
        flags = self.safe_list.get_active(), self.limits.get_active()
        # Building all 250 decision records takes hundreds of SQL calls. Skip that
        # work while the table is hidden, after populating the initial snapshot.
        load_rows = self.records is None or self.stack.get_visible_child_name() == "Activity"

        def work():
            try:
                d = events.status()
                history = self.log.recent(
                    250, flags[1], raw_paths=True, safe_only=flags[0], with_ids=True
                ) if load_rows else None
                latest = self.log.recent(1, False)
                health = guard.health() if HERE == Path("/usr/lib/hearthav") else None
                state = guard.readiness(health) if health is not None else "portable"
                d["verifier_status"] = audit.verifier_status(d, health) if health is not None else None
                d["volume_policy"] = audit.downloads_policy()
                d["input_gate"] = (health or {}).get("interpreter_gate", {})
                hit = (
                    self.log.open_matches(d.get("started", 0))
                    if d.get("counts", {}).get("match")
                    else False
                )
                shield = guard.shield_status() if HERE == Path("/usr/lib/hearthav") else None
                GLib.idle_add(self.apply_status, flags, history, latest, d, state, hit, shield)
            except Exception as exc:
                GLib.idle_add(self.refresh_failed, safe(exc))

        threading.Thread(target=work, daemon=True).start()
        return True

    def refresh_failed(self, msg):
        self.loading = False
        if not self.closed:
            self.network_status({"active": False, "unified": {"mode": "unavailable"}})
            self.title_line.set_text("Status unavailable")
            self.result.set_text(msg)
        return False

    def apply_status(self, flags, rows, latest, d, boot, hit, shield=None):
        self.loading = False
        if self.closed:
            return False
        if (flags != (self.safe_list.get_active(), self.limits.get_active()) or
                (rows is None and self.stack.get_visible_child_name() == "Activity")):
            self.refresh()
            return False
        show_safe = flags[0]
        self.activity.set_text("Safe list" if show_safe else "Activity")
        self.allow.set_label("Undo safe…" if show_safe else "Mark safe…")
        self.limits.set_sensitive(not show_safe)
        self.network_status(d)
        counts = d.get("counts", {})
        title = "Monitor inactive"
        quiet = False
        if d["active"]:
            if d.get("on_demand") and not hit:
                title = "Limited background scanning"
            elif not d.get("engine"):
                title = "Loading protection…"
            elif time.time() - d["db_time"] > STALE:
                title = "Signature update overdue"
            elif (d.get("coverage_errors") or d.get("profile_error") or d.get("config_error")
                  or d.get("browser", {}).get("state") == "partial"):
                title = "Check protection coverage"
            elif hit:
                title = "Review a signature match"
            else:
                title = (
                    "Monitoring and scanning"
                    if d["pending"] or d["enumerating"]
                    else "Monitoring is active"
                )
                quiet = True
        volume = d.get("volume_policy")
        gate = d.get("input_gate", {})
        if (volume == "unavailable" or d.get("kernel_alerts") == "unavailable"
                or d.get("kernel_denials") == "unavailable"
                or (shield and shield["state"] in ("stale", "degraded"))
                or gate.get("state") in ("degraded", "unconfirmed")):
            title, quiet = "Check kernel protection coverage", False
        net = d.get("unified", {})
        if isinstance(net, dict) and (net.get("mode") in ("unavailable", "safe") or net.get("partial") is True):
            title, quiet = "Check additional protection", False
        if d.get("audit", {}).get("valid") is False:
            title, quiet = "Critical · Check activity integrity", False
        if boot == "alert":
            title, quiet = "Critical · Check the boot guard", False
        elif boot == "pending":
            title, quiet = "Checking startup services", False
        getattr(self.hero.get_style_context(), "remove_class" if quiet else "add_class")("warning")
        self.title_line.set_text(title)
        self.sub.set_text(
            f"ClamAV {d['engine']}    ·    {d['signatures']:,} signatures"
            if d.get("engine")
            else "The desktop monitor has no current signature report."
        )
        p = d.get("protections", {})
        response = (
            "Automatic response enabled"
            if p.get("auto_quarantine") or p.get("pause_process")
            else "Alerts only"
        )
        self.hero_hint.set_text(
            "Last definitions   " + events.format_time(d["db_time"])
            if d.get("engine")
            else "You can still run a manual scan."
        )
        if d.get("on_demand"):
            self.sub.set_text("Fast checks run first. Only flagged or incomplete files get an automatic signature scan.")
            self.hero_hint.set_text("Choose Quick scan for a full signature check of your usual folders.")
        mode = "Energy saver" if d.get("power", {}).get("economy") else "Normal power"
        if volume in ("ready", "unavailable") or (shield and shield["state"] != "off"):
            if volume in ("ready", "unavailable"):
                policy = "Noexec mount" if volume == "ready" else "Check mount"
            else:
                policy = "Downloads barrier" if shield["state"] == "active" else "Check barrier"
            response = policy if response == "Alerts only" else policy + "\nAuto response"
        self.sidebar.set_text((response + "\n" + mode) if d.get("active") else "Monitor offline")
        for w, v in zip(
            self.metrics,
            [
                counts.get("checked"),
                d.get("checked_processes") if p.get("watch_processes", True) else None,
                d.get("pending"),
            ],
        ):
            w.set_text(f"{v:,}" if type(v) is int and d["active"] else "—")
        self.attention.set_text("Latest finding" if latest else "No recent findings")
        self.summary.set_text(
            (
                f"{events.format_time(latest[0][0])}    ·    {latest[0][1].capitalize()}\n"
                + safe(latest[0][3])[:116]
            )
            if latest
            else "New alerts will appear here. Open Activity for limits and safe decisions."
        )
        browser = d.get("browser", {})
        self.scope.set_text(
            "File checks    "
            + (", ".join(safe(path) for path in d.get("folders", [])) or "No report")
            + "\nBulk changes    "
            + (", ".join(safe(path) for path in d.get("bulk", [])) or "No report")
            + f"\n{d.get('startup',0)} startup entries    ·    {counts.get('limit',0)} scan limits    ·    {counts.get('error',0)} errors"
            + f"\nBrowser extensions    {safe(browser.get('state', 'unknown'))}    ·    "
            + f"{browser.get('files',0)} files    ·    {browser.get('gaps',0)} coverage gaps"
        )
        models = d.get("baseline", {})
        descriptions = []
        for kind, item in models.items():
            detail = "Ready" if item["ready"] else "Learning"
            factors = (item.get("last") or {}).get("factors", [])
            descriptions.append(
                f"{kind.capitalize()} profile    {detail}    ·    {item['samples']:,} samples"
                + ("    ·    Recent factors    " + ", ".join(factors) if factors else "")
            )
        self.model_info.set_text(
            "\n".join(descriptions) if p.get("learn") else "Learning off or unavailable"
        )
        self.audit_info.set_text(
            "Boot guard    "
            + boot
            + "    ·    Activity integrity    "
            + ("verified" if d.get("audit", {}).get("valid") else "unconfirmed")
        )
        probes = d.get("mappings", {})
        self.probes.set_text(
            f"Process observations    {probes.get('inspected', 0)} mapping checks    ·    "
            f"{probes.get('tcp_checks', 0)} TCP checks    ·    {probes.get('tcp_correlated', 0)} correlations\n"
            f"Incomplete checks    {probes.get('fd_partial', 0)} descriptor lists    ·    "
            f"{probes.get('tcp_partial', 0)} TCP tables"
            if d["active"] and p.get("watch_processes") and p.get("inspect_maps")
            else "Process mapping and connection coverage off or unavailable"
        )
        lines = []
        if volume in ("ready", "unavailable"):
            lines.append("Downloads noexec mount in this session    " + volume)
        if gate and (gate["state"] != "off" or volume == "ready"):
            lines.append(f"Interpreter gate    {gate['state']}    ·    {gate.get('denied', 0)} denials    ·    "
                         f"{gate.get('unknown', 0)} unknown openers    ·    {gate.get('overflow', 0)} overflows")
        if shield and shield["state"] != "off":
            lines.append(
                f"Fanotify barrier    {shield['state'].capitalize()}    ·    {shield['directories']} directories    ·    "
                f"{shield['blocked']} executions blocked    ·    {shield['system_changes']} system changes    ·    "
                f"{shield['overflows']} queue overflows    ·    {shield['watches']} watches    ·    "
                f"{shield['gaps']} coverage gaps"
            )
        if not lines:
            lines.append("Fanotify barrier    " + ("Off" if shield else "Requires a managed installation"))
        if d["active"] and d.get("kernel_alerts") in ("connected", "unavailable"):
            lines.append("Kernel behavior alerts    " + d["kernel_alerts"].capitalize())
        if d["active"] and d.get("kernel_denials") in ("connected", "unavailable"):
            lines.append("Kernel denial counters    " + d["kernel_denials"].capitalize())
        if d.get("verifier_status") and p.get("auto_quarantine"):
            lines.append("Independent quarantine scanner    " + (
                "Warm" if d["active"] and d["verifier_status"] == "warm" else
                "Readiness unconfirmed. A new check can take several seconds."))
        self.shield_info.set_text("\n".join(lines))
        self.learning.set_text(
            "    ·    ".join(x.split("samples")[0] + "samples" for x in descriptions)
            if p.get("learn") and d["active"]
            else "Check Advanced for coverage and learning status."
        )
        if rows is not None and rows != self.records:
            previous = self.selected()
            self.rows.clear()
            self.records = rows
            index = 0
            for n, (at, kind, path, reason, sha, ident, decision) in enumerate(rows):
                if previous and previous[5] == ident:
                    index = n
                self.rows.append(
                    [events.format_time(at)[5:], kind.capitalize(), f"#{ident}  {safe(reason)}"]
                )
            if rows:
                self.table.get_selection().select_path(index)
            else:
                self.detail.set_text(
                    "No detections marked safe."
                    if show_safe
                    else "No events in this view. Choose Safe list to review or undo decisions."
                )
        return False

    def selected(self):
        model, it = self.table.get_selection().get_selected()
        if it is not None:
            return self.records[model.get_path(it).get_indices()[0]]

    def select(self, selection):
        self.isolate.set_sensitive(False)
        self.allow.set_sensitive(False)
        row = self.selected()
        self.inspect.set_sensitive(bool(row))
        if row:
            at, kind, path, reason, sha, ident, decision = row
            marked = decision["marked_safe"]
            self.isolate.set_sensitive(not marked and bool(sha) and kind in ("match", "review"))
            self.allow.set_sensitive(bool(decision["scope"]))
            info = decision.get("effect", "Incomplete scans and errors cannot be marked safe.")
            if marked:
                info = (
                    f"Marked via {decision['actor'].upper()} on {events.format_time(decision['marked_at'])}"
                    f"   ·   Silenced repeats  {decision['suppressed_observations']}\n" + info
                )
            self.detail.set_text(
                f"#{ident}   {safe(path)}\n{reason}\n" + ("SHA-256  " + sha + "\n" if sha else "") + info
            )

    def decide(self, *_):
        row = self.selected()
        if not row:
            return
        _, kind, path, reason, sha, ident, decision = row
        if not decision["scope"]:
            return
        mark = not decision["marked_safe"]
        title = f"Mark detection #{ident} safe?" if mark else f"Undo safe decision #{ident}?"
        effect = (
            decision["effect"] if mark else "This finding will return to activity and can alert again."
        )
        if mark and kind == "match":
            effect += " ClamAV matched a signature. Verify the file independently before proceeding."
        msg = f"{effect}   •   {safe(path)}   •   {reason}" + (f"   •   SHA-256  {sha}" if sha else "")
        if not self.confirm(title, msg, "Mark safe" if mark else "Undo safe"):
            return

        def change():
            self.log.decide(ident, decision["review_token"], mark)
            return f"Moved #{ident} to Safe list." if mark else f"Decision reversed for #{ident}."

        self.background(change)

    def confirm(self, title, message, action):
        dialog = Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=title,
        )
        dialog.format_secondary_text(safe(message))
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, action, Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        ok = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return ok

    def quarantine(self, *_):
        model, it = self.table.get_selection().get_selected()
        if it is None:
            return
        _, kind, path, reason, sha, ident, decision = self.records[model.get_path(it).get_indices()[0]]
        if not sha or kind not in ("match", "review"):
            return
        if self.confirm(
            "Move this file to quarantine?",
            f"{path}   ·   {reason}. This moves the file and removes execute permission. "
            "It cannot stop a program already running.",
            "Quarantine",
        ):
            self.background(lambda: "Quarantined. Restore ID  " + vault.isolate(Path(path), sha))

    def restore(self, *_):
        try:
            entries = list(vault.items())
            if not entries:
                self.result.set_text("Quarantine is empty.")
                return
            dialog = Gtk.Dialog(title="Quarantined files", transient_for=self, modal=True)
            dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Review", Gtk.ResponseType.OK)
            box = dialog.get_content_area()
            box.set_border_width(18)
            choice = Gtk.ComboBoxText()
            for key, info in entries:
                choice.append_text(key[:8] + "   " + safe(info["path"])[-85:])
            choice.set_active(0)
            box.add(choice)
            dialog.show_all()
            ok = dialog.run() == Gtk.ResponseType.OK
            key, info = entries[choice.get_active()]
            dialog.destroy()
            if ok and self.confirm(
                "Restore this file and its permissions?",
                info["path"] + "   ·   Restore only if you trust this file.",
                "Restore",
            ):
                self.background(lambda: "Restored  " + safe(vault.restore(key)))
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.result.set_text("Restore failed. " + safe(exc))

    def pick(self, folder):
        action = Gtk.FileChooserAction.SELECT_FOLDER if folder else Gtk.FileChooserAction.OPEN
        dialog = Gtk.FileChooserDialog(
            title="Choose a local scan target", transient_for=self, action=action
        )
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Scan", Gtk.ResponseType.OK)
        target = dialog.get_filename() if dialog.run() == Gtk.ResponseType.OK else None
        dialog.destroy()
        if target:
            self.start("scan", target)

    def start(self, *args):
        if self.job or self.busy:
            return
        self.job = subprocess.Popen(
            [str(HERE / "hearthav"), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        self.spinner.start()
        self.result.set_text("Loading ClamAV…")
        for action in self.actions:
            action.set_sensitive(False)
        self.cancel.show()
        threading.Thread(target=self.read, args=(self.job,), daemon=True).start()

    def read(self, job):
        last = ""
        for line in job.stdout:
            last = safe(line.strip())[:240]
            if last.startswith(("Checked ", "PASS ")):
                GLib.idle_add(self.result.set_text, last)
        GLib.idle_add(self.done, job.wait(), last)

    def done(self, code, last):
        self.job = None
        self.cancel.hide()
        self.spinner.stop()
        for action in self.actions:
            action.set_sensitive(True)
        if code < 0:
            last = "Scan stopped."
        elif code == 0 and last.startswith("PASS"):
            last = "Self-test passed. The clean file, EICAR test and ZIP test all behaved as expected."
        elif code == 2:
            last = "Scan incomplete. " + last
            self.limits.set_active(True)
        self.result.set_text(last)
        self.refresh()
        return False

    def cancel_scan(self, *_):
        if self.job and self.job.poll() is None:
            self.job.terminate()

    def shutdown(self, *_):
        self.cancel_scan()
        GLib.source_remove(self.timer)
        self.closed = True
        if not (self.busy or self.loading):
            self.log.close()
        if Gtk.main_level():
            Gtk.main_quit()


def run(*, activity=False):
    GLib.set_prgname("hearthav")
    window = Window()
    if activity:
        window.show_page("Activity")
    window.show_all()
    Gtk.main()
