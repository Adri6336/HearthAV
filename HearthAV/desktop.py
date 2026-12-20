# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop console. Heavy reads and scanning stay out of the GTK event loop."""
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, Gdk, Gio
import audit
import core_alerts
import investigation
import events
import guard
import preferences
import vault
from scanner import HERE, LOW_SCAN_MEMORY, covers_home, current_definitions, incomplete, response_root, safe

import alloy
import bash_inspector
import voices
import offline_ui

ICON = alloy.ICON
CSS = alloy.STYLE


def _clean_env(*, include_home=False):
    """Build a minimal, sanitized environment for child processes."""
    env = {"PATH": "/usr/bin:/bin", "LANG": os.environ.get("LANG", "C.UTF-8")}
    for key in ("LC_ALL", "LC_CTYPE", "TZ"):
        if key in os.environ:
            env[key] = os.environ[key]
    if include_home:
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME",
                    "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def label(text="", *, wrap=False, role=None):
    w = alloy.keep_name(Gtk.Label(label=text, xalign=0))
    w.set_line_wrap(wrap)
    if wrap:
        w.set_line_wrap_mode(Pango.WrapMode.WORD if role == "heading" else Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(64)
    if role:
        style(w, role)
    return w


def themed_dialog(dialog):
    dialog.set_name("hearth")
    if dialog.get_title() and not dialog.get_titlebar():
        dialog.set_titlebar(Gtk.HeaderBar(title=dialog.get_title(), show_close_button=True))
    return style(dialog, "dialog")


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


SYSTEM_APP = HERE == Path("/usr/lib/hearthav")
# The SteamOS app can see home files, but cannot monitor the host's processes.
HOME_ONLY = HERE == Path("/opt/hearthav") and (HERE / "image.id").is_file()
BASH_INSPECTOR = (
    "bash_inspector", "Bash inspector",
    "HearthAV checks copied text for Bash commands and clears the clipboard while you review "
    "them. Clipboard history may keep a copy.",
)
OPTIONS = [
    ("energy", "Power use", "Automatic does less work when you’re running on battery."),
    ("browser_watch", "Check browser extensions", "Look for changes to add-ons and the permissions they ask for."),
    ("learn", "Learn what’s normal", "Learn on this computer. Unusual activity can trigger a closer look."),
    ("watch_processes", "Watch running apps", "Check your apps from time to time without saving their full commands."),
    ("auto_quarantine", "Move matching downloads to quarantine", "Keep a download separate after two scans find the same threat."),
    ("pause_process", "Briefly pause matching apps", "Pause up to 16 matching programs for about five seconds."),
    ("sensitivity", "How often to flag unusual activity", "More warnings can mean more false alarms."),
    ("deep_review", "Double-check unusual activity", "Look at more of a file or check an unusual program again."),
    ("inspect_maps", "Check code loaded by apps", "Look for unusual files in the memory of running apps. Requires Watch running apps."),
    ("developer_watch", "Check developer tools", "Watch selected AI app settings and scripts that run when Python starts."),
    ("sweep_minutes", "Recheck folders", "Look for changes the live checks missed. Times apply when plugged in."),
    ("process_seconds", "Check running apps", "Time between checks when plugged in."),
    ("batch_size", "Files per group", "Smaller groups let HearthAV respond to new files sooner."),
    ("burst_count", "Warn about many changes", "Warn if this many different documents change in ten seconds."),
]
CHOICE_LABELS = {
    "energy": ("Automatic", "Full speed", "Save battery"),
    "sensitivity": ("Fewer", "Balanced", "More"),
    "sweep_minutes": tuple(f"{v} min" for v in preferences.CHOICES["sweep_minutes"]),
    "process_seconds": tuple(f"{v} sec" for v in preferences.CHOICES["process_seconds"]),
}
FINDINGS = {
    "match": ("Urgent alert", "Review the evidence immediately. Keep any flagged files closed."),
    "review": ("Needs review", "Check whether you expected this activity. If you’re unsure, keep the file closed and ask for help."),
    "change": ("Change", "Check whether a recent install or update explains this change."),
    "error": ("Check failed", "HearthAV couldn’t complete this check. Read the reason below before trying again."),
    "limit": ("Partial scan", "Part of this file could not be checked. Verify the source before using it."),
}


def finding(kind, rule=None):
    if rule == "deception.major":
        return "Major intrusion alert", audit.kernel_guidance(rule)
    if isinstance(rule, str) and rule.startswith("deception."):
        return "Intrusion trap", audit.kernel_guidance(rule)
    if kind == "match" and rule == "clamav.match":
        return "Signature match", "Keep the file closed. If it’s yours, quarantine it while you check where it came from."
    if kind == "review" and rule == "fusion.yara":
        return "Fast file review", audit.kernel_guidance(rule)
    return FINDINGS.get(kind, ("Check details", "Review this entry before taking action."))


class Window(Gtk.Window):
    def __init__(self):
        super().__init__(title="HearthAV")
        self.set_name("hearth")
        monitor = self.get_display().get_primary_monitor() or self.get_display().get_monitor(0)
        area = monitor.get_workarea()
        self.set_default_size(min(980, area.width or 980), min(680, max(440, (area.height or 740) - 60)))
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_icon_from_file(str(ICON))
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            self.get_screen(), sheet, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        self.log = events.Log()
        self.records = self.job = self.watcher = None
        self.home_scan = False
        self.record_filter = None
        self.stopping = False
        self.connect("delete-event", self.before_close)
        self.loading = self.closed = self.busy = False
        self.connect("destroy", self.shutdown)
        self.connect("key-press-event", self.shortcut)
        self.watch_ready = False
        self.offline_busy = False
        chrome = box(True, 0)
        self.overlay = Gtk.Overlay()
        self.overlay.add(chrome)
        self.add(self.overlay)
        self.inspector = None
        self.gnome_watch = None
        self.gnome_active = False
        self.gnome_setup = False
        self.data_control = False
        edition = label("LINUX   /   " + guard.RELEASE, role="edition")
        put(chrome, alloy.header("Security center", edition), alloy.rail())
        root = box(gap=12, pad=18)
        # Keep every action reachable on small displays and at high text scaling.
        viewport = Gtk.ScrolledWindow()
        viewport.add(root)
        chrome.pack_start(viewport, True, True, 0)
        navigation = box(True, gap=12)
        navigation.set_size_request(186, -1)
        put(root, scroll(navigation))
        outer, side = card(True, 0, 0, "side")
        put(navigation, outer)
        put(side, alloy.caption("NAVIGATION"))
        self.stack = Gtk.Stack()
        self.workspace = box(gap=0)
        self.workspace.pack_start(self.stack, True, True, 0)
        root.pack_start(self.workspace, True, True, 0)
        self.nav = {}
        for name, icon in (
            ("Overview", "go-home-symbolic"),
            ("Activity", "view-list-symbolic"),
            ("Protection", "security-high-symbolic"),
            ("Offline scan", "drive-harddisk-symbolic"),
            ("Investigate", "system-search-symbolic"),
            ("Network", "network-wired-symbolic"),
            ("Advanced", "preferences-system-symbolic"),
            ("Quick guide", "help-browser-symbolic"),
        ):
            if name == "Investigate":
                self.nav["Offline scan"].set_margin_bottom(5)
                outer, side = card(True, 0, 0, "side")
                put(navigation, outer)
                put(side, alloy.caption("TOOLS"))
            nav = Gtk.Button()
            nav.set_margin_start(5)
            nav.set_margin_end(5)
            line = box(gap=11)
            glyph = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
            glyph.set_pixel_size(21)
            put(line, glyph, label(name))
            nav.add(line)
            nav.get_accessible().set_name(name)
            if name == "Network":
                nav.set_no_show_all(True)
                line.show_all()
            if name == "Investigate":
                nav.set_tooltip_text("Review findings and save a private report. Ctrl+I opens the selected Activity row.")
            nav.connect("clicked", lambda _, n=name: self.show_page(n))
            put(side, nav)
            self.nav[name] = nav
        self.sidebar = label("Local protection", wrap=True, role="muted")
        side.pack_end(self.sidebar, False, False, 4)
        self.actions = []
        self.overview()
        self.activity_page()
        self.review_page()
        self.network_page()
        self.options = {}
        try:
            self.saved_settings = preferences.read(self.log)
        except (ValueError, OSError, RecursionError, sqlite3.Error):
            self.saved_settings = None
        if HOME_ONLY:
            self.nav["Advanced"].set_no_show_all(True)
        protection = [] if HOME_ONLY else OPTIONS[:6]
        self.settings_page("Protection", [BASH_INSPECTOR, *protection])
        self.settings_page("Advanced", OPTIONS[6:])
        self.guide()
        self.offline = offline_ui.Offline(self, HOME_ONLY)
        self.stack.add_named(scroll(self.offline.view), "Offline scan")
        footer = box(role="footer")
        self.spinner = Gtk.Spinner()
        self.spinner.set_no_show_all(True)
        self.result = label("Scans stay on this computer. HearthAV won’t upload your files.", wrap=True, role="muted")
        self.result.set_lines(2)
        self.result.set_ellipsize(Pango.EllipsizeMode.END)
        put(footer, style(Gtk.Box(valign=Gtk.Align.CENTER), "lamp"), self.spinner)
        footer.pack_start(self.result, True, True, 0)
        self.cancel = button("Cancel scan", self.cancel_scan)
        self.cancel.set_no_show_all(True)
        self.review_scan = button("Review Activity", self.show_results)
        self.review_scan.set_no_show_all(True)
        put(footer, self.cancel, self.review_scan)
        put(chrome, footer)
        self.show_page("Overview")
        self.sync_inspector()
        if not HOME_ONLY:
            self.offline.refresh()
        self.refresh()
        self.timer = GLib.timeout_add_seconds(3, self.refresh)

    def shortcut(self, _, event):
        if (self.inspector and event.keyval == Gdk.KEY_k and
                event.state & Gtk.accelerator_get_default_mod_mask() == Gdk.ModifierType.CONTROL_MASK):
            self.inspector.request(manual=True)
            return True
        if self.inspector and event.keyval == Gdk.KEY_Escape and self.inspector.pending is not None:
            return self.inspector.drawer.close_window()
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
        framed = name not in ("Overview", "Offline scan")
        getattr(self.workspace.get_style_context(), "add_class" if framed else "remove_class")("paper")
        self.stack.set_border_width(14 if framed else 0)
        for key, b in self.nav.items():
            getattr(b.get_style_context(), "add_class" if key == name else "remove_class")("current")
            b.get_accessible().set_description("Current page" if key == name else "")
        if name == "Network" and not self.job:
            self.result.set_text("Network changes apply to every account on this computer.")
        elif not self.job and self.result.get_text().startswith("Network changes apply"):
            self.result.set_text("Scans stay on this computer.")
        if name == "Offline scan":
            self.offline.refresh()
        if name == "Activity":
            self.refresh()
        elif name == "Investigate":
            self.load_review(ident)

    def overview(self):
        page = box(True, 12)
        self.stack.add_named(scroll(page), "Overview")
        stage = box(gap=12)
        put(page, stage)
        self.hero, frame = card(True, 0, 0, "hero")
        stage.pack_start(self.hero, True, True, 0)
        put(frame, alloy.caption("PROTECTION"))
        details = box(True, 12, pad=16)
        frame.pack_start(details, True, True, 0)

        self.title_line = label("Checking protection…", wrap=True, role="heading")
        bezel = box(gap=0, role="bezel")
        screen = box(gap=10, role="screen")
        bezel.pack_start(screen, True, True, 0)
        emblem = alloy.shield(148)
        emblem.set_margin_start(6)
        put(screen, emblem)
        readout = box(True, 9)
        readout.set_valign(Gtk.Align.CENTER)
        readout.set_margin_end(14)
        screen.pack_start(readout, True, True, 0)
        self.sub = label(wrap=True)
        self.metrics = label(wrap=True, role="measure")
        self.metrics.set_no_show_all(True)
        put(readout, style(label("■  FILE CHECKS", role="measure"), "glow"), self.sub, self.metrics)
        self.hero_hint = label(wrap=True, role="muted")
        put(details, self.title_line)
        details.pack_start(bezel, True, True, 0)
        put(details, self.hero_hint)
        self.network_shortcut = button("Open Network", lambda *_: self.show_page("Network"), True)
        self.watch = button("Start watching", self.toggle_watch)
        for control in (self.network_shortcut, self.watch):
            control.set_halign(Gtk.Align.START)
            control.set_no_show_all(True)
            put(details, control)

        panel, frame = card(True, 0, 0)
        put(stage, panel)
        put(frame, alloy.caption("SCAN OPTIONS"))
        actions = box(True, 8, pad=13)
        frame.pack_start(actions, True, True, 0)
        for title, description, icon, callback in (
            ("Quick scan", "Downloads, Desktop and ~/.local/bin if present. See Quick guide for custom folders.",
             "system-search", lambda *_: self.start("scan")),
            ("Scan a file…", "Choose one file to check before opening", "text-x-generic", lambda *_: self.pick(False)),
            ("Scan a folder…", "Choose a folder and its subfolders", "folder", lambda *_: self.pick(True)),
        ):
            action = style(Gtk.Button(), "scan")
            if not self.actions:
                style(action, "primary")
            heading = box(gap=8)
            put(heading, Gtk.Image.new_from_icon_name(icon+"-symbolic", Gtk.IconSize.BUTTON),
                label(title, role="smallhead"))
            action.add(heading)
            action.set_tooltip_text(description)
            action.get_accessible().set_name(title)
            action.get_accessible().set_description(description)
            action.connect("clicked", callback)
            self.actions.append(action)
            hint = label(description, role="muted", wrap=True)
            hint.set_max_width_chars(30)
            put(actions, action, hint)
        offline = button("Offline scan…", lambda *_: self.show_page("Offline scan"))
        offline.set_tooltip_text("Restart into a read-only scan before Linux mounts your system drive.")
        actions.pack_end(offline, False, False, 0)

        panel, frame = card(True, 0, 0)
        summary = box(gap=12, pad=15)
        put(frame, alloy.caption("ACTIVITY"), summary)
        copy = box(True, 5)
        self.attention = label("Recent activity", role="smallhead", wrap=True)
        self.summary = label(wrap=True, role="muted")
        put(copy, self.attention, self.summary)
        summary.pack_start(copy, True, True, 0)
        self.offline_link = button("Offline report", lambda *_: self.show_page("Offline scan"))
        self.offline_link.set_no_show_all(True)
        self.offline_link.get_child().set_line_wrap(True)
        review = button("View activity", self.show_results)
        review.set_valign(Gtk.Align.CENTER)
        put(summary, review)
        put(page, panel, self.offline_link)

    def guide(self):
        page = box(True, 14)
        self.stack.add_named(scroll(page), "Quick guide")
        put(page, label("Quick guide", role="heading"))
        for title, advice, action, handler in (
            ("Where do I start?", "Quick scan checks Downloads, Desktop and ~/.local/bin where available. "
             "It reads folder locations from ~/.config/user-dirs.dirs and defaults to ~/Downloads and ~/Desktop. "
             "A custom XDG_CONFIG_HOME does not redirect this lookup. "
             "It skips folders mapped to your whole home or the filesystem root. "
             "Use Scan a folder for Documents or another location. Large or locked files can be checked only in part. "
             "A home scan can trigger file traps. Review monitor alerts even if no files are flagged.",
             "Choose a scan", lambda *_: self.show_page("Overview")),
            ("I got a warning. What now?", "Leave unfamiliar files closed. Select the warning in Activity to see why it appeared. "
             "Quarantine moves an eligible file aside. Restore… puts it back. Only mark a warning safe if you’ve verified it.",
             "View activity", self.show_results),
            ("How do I get help?", "Select a warning, then Investigate to see related events. Save .txt… creates a report and "
             "separate instructions on this computer. Read both before sharing them with someone you trust.",
             "Investigate", lambda *_: self.show_page("Investigate")),
            ("Is the scanner working?", "A test checks the scanner using harmless examples. It won’t scan your folders. "
             "No scan can rule out every threat. Keep your system updated and back up important files.",
             "Test scanner", lambda *_: self.start("self-test")),
        ):
            panel, body = card(True, 7)
            control = button(action, handler)
            control.set_halign(Gtk.Align.START)
            put(body, label(title, role="smallhead"), label(advice, wrap=True), control)
            put(page, panel)
            if action == "Test scanner":
                self.actions.append(control)

    def show_results(self, *_):
        self.record_filter = None
        self.safe_list.set_active(False)
        self.limits.set_active(True)
        self.review_scan.hide()
        self.show_page("Activity")

    def activity_page(self):
        page = box(True, 12)
        self.stack.add_named(page, "Activity")
        top = box()
        self.activity = label("Activity", role="heading")
        top.pack_start(self.activity, True, True, 0)
        self.safe_list = Gtk.ToggleButton.new_with_label("Safe list")
        self.limits = Gtk.CheckButton.new_with_label("Include partial scans")
        self.limits.set_active(True)
        for b in (self.safe_list, self.limits):
            b.connect("toggled", self.refresh)
        put(top, self.limits, self.safe_list)
        put(page, top)
        put(page, label("Includes earlier scans and separate monitor alerts.", role="muted", wrap=True))
        self.rows = Gtk.ListStore(str, str, str)
        self.table = Gtk.TreeView(model=self.rows)
        self.table.set_headers_visible(True)
        self.table.get_accessible().set_name("Activity. Press Enter to investigate this finding.")
        self.table.connect("row-activated", self.open_case)
        for idx, heading in enumerate(("Time", "Type", "Finding")):
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 9)
            cell.set_property("xpad", 8)
            if idx == 2:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(heading, cell, text=idx)
            column.set_expand(idx == 2)
            self.table.append_column(column)
        self.table.get_selection().connect("changed", self.select)
        page.pack_start(scroll(self.table), True, True, 0)
        panel, inside = card(True, 8)
        self.advice = label(wrap=True, role="smallhead")
        self.detail = label(wrap=True, role="muted")
        self.detail.set_selectable(True)
        self.detail.set_lines(3)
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
        self.more = Gtk.Expander(label="Technical details")
        self.technical = label(wrap=True, role="muted")
        self.technical.set_selectable(True)
        self.more.add(self.technical)
        self.more.set_no_show_all(True)
        self.technical.show()
        put(inside, self.advice, self.detail, self.more, buttons)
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
                or status.get("watch_errors") or status.get("browser_gaps") or status.get("intrusion_trap_gap")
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
            f"{view['coverage_gaps']} with coverage gaps   ·   {view['approved_rows']} approved" + suffix
        )
        self.case_rows = rows
        focus = 0
        for i, item in enumerate(rows):
            if item["id"] == self.review_id:
                focus = i
            text = item["observation"]
            if item["coverage_gap"] and item["level"] in ("match", "review"):
                text = "Incomplete check   ·   " + text
            if item["approval_id"]:
                text = "Approved   ·   " + text
            self.review_rows.append([f"#{item['id']}", item["at"][5:-1].replace("T", " "),
                                     item["level"].capitalize(), text])
        if rows:
            self.case_table.get_selection().select_path(focus)
            self.case_table.scroll_to_cell(Gtk.TreePath.new_from_indices([focus]), None, True, 0.5, 0)
        else:
            self.review_advice.set_text("There’s nothing to investigate here. Check Activity for recent warnings.")
        if not self.job:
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
            guidance = investigation.advice(item)
            context = {
                "focus": "Timeline focus",
                "same_sha256": "Same file hash",
                "same_subject_and_pid_within_5s": "Same subject and PID within five seconds",
                "same_subject_only": "Same subject only",
                "time_only": "Close in time only",
            }[item["link"]]
        else:
            group = self.review["groups"][index]
            guidance = group["guidance"]
            by = "hash" if item["content"] else "subject"
            context = ("Single finding" if group["rows"] == 1 else
                       f"{group['rows']} grouped by {by}   ·   Rules  {group['rules']}")
        action = next((a for a in reversed(self.review["actions"]) if a["id"] == item["id"]), None)
        detail = f"#{item['id']}   ·   {context}   ·   {item['location_hint'].replace('_', ' ')}"
        if action:
            detail += "   ·   " + action["action"].replace("_", " ")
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
        voices.play("report-saved")
        folder = str(Path(paths["report"]).parent)
        self.result.set_text("Saved a local report and AI instructions. Review them before sharing.")
        dialog = themed_dialog(Gtk.Dialog(title="Reports saved", transient_for=self, modal=True))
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
        self.zone_warning, warning = card(True, 5, 14, "review")
        put(warning, label("An online task needs attention", role="smallhead"),
            label("Leave the task on hold. Ask an administrator to check it before starting it again. "
                  "Other apps can keep running.", wrap=True))
        self.zone_warning.set_no_show_all(True)
        warning.show_all()
        put(page, self.zone_warning)
        self.network_busy = self.network_ready = False
        self.network_feedback = False
        self.network_profile = None
        self.network_mode = None
        self.network_choices = {
            "balanced": ("Balanced", "Block unexpected incoming connections. Apps can go online unless a rule blocks them."),
            "public": ("Public Wi-Fi", "Use tighter limits on repeated remote login attempts when you travel."),
            "shadow": ("Preview for 24 hours", "HearthAV’s firewall stops blocking during the preview. "
                       "Other firewalls keep their settings. Some connections may be missing from the count."),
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
        self.network_end = button("End preview", lambda *_: self.network_command(["end-preview"]), True)
        self.network_end.set_no_show_all(True)
        row = box()
        row.pack_start(self.network_choice, True, True, 0)
        put(row, self.network_try)
        self.profile_row = row
        self.network_note = label(wrap=True, role="muted")
        header = box()
        self.network_heading = label("Choose a firewall profile", role="smallhead")
        header.pack_start(self.network_heading, True, True, 0)
        put(header, self.network_end)
        put(body, header, row, self.network_explain, self.network_note)
        self.network_controls = panel
        panel.set_no_show_all(True)
        body.show_all()
        put(page, panel)
        panel, body = card(True, 8)
        head = box()
        self.network_activity = label("Blocked connections", role="smallhead")
        head.pack_start(self.network_activity, True, True, 0)
        self.manage_apps = button("Manage apps", self.network_apps)
        self.manage_apps.set_no_show_all(True)
        put(head, self.manage_apps, button("View activity", lambda *_: self.show_page("Activity")))
        self.network_help = label(role="muted", wrap=True)
        put(body, head, self.network_help)
        put(page, panel)
        advanced = Gtk.Expander(label="Advanced · Firewall rules")
        editor = box(True, 8, pad=10)
        self.policy_text = Gtk.TextView(monospace=True)
        self.policy_text.get_accessible().set_name("Draft firewall policy in TOML")
        self.policy_text.get_buffer().set_text('profile = "balanced"\n')
        self.policy_text.set_size_request(-1, 130)
        self.policy_result = label(wrap=True, role="muted")
        self.policy_result.set_selectable(True)
        self.policy_checked = self.policy_revision = None
        self.policy_try = button("Try rules", self.policy_apply)
        self.policy_load_button = button("Load current rules", self.policy_load)
        self.policy_try.set_sensitive(False)
        self.policy_text.get_buffer().connect("changed", self.policy_changed)
        self.policy_text.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.policy_result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        actions = box(gap=6)
        put(actions, self.policy_load_button, button("Edit table", self.policy_table),
            button("Check rules", self.network_preview), self.policy_try)
        vpn = box(gap=10)
        self.vpn_button = button("Add VPN rule…", self.policy_vpn)
        put(vpn, self.vpn_button, label("Allow a VPN server or its DNS in Strict or Lockdown.", role="muted", wrap=True))
        put(editor, label("Load current rules before making live changes. Checking a draft keeps your connections unchanged.", wrap=True),
            actions, vpn, self.policy_text, self.policy_result)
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
        preview = profile == "shadow"
        self.zone_warning.set_visible(mode == "lsm" and net.get("zones_unavailable") is True)
        self.nav["Network"].set_visible(installed or bool(net) or data.get("managed") is not None)
        self.network_activity.set_text("Preview results" if preview else "Connection activity")
        self.network_help.set_text(
            "The count is an estimate. Some connections, including UDP traffic, may be missed. "
            "Check that your usual apps work when you try a blocking profile."
            if preview else "Check which program was running before allowing a connection. If you’re unsure, keep it blocked.")
        title = "Network protection is optional"
        detail = "The HearthAV firewall tools aren’t installed. You can still scan files and review activity."
        if mode == "unavailable" or (not mode and (installed or data.get("unified"))):
            title, detail = "Firewall status unavailable", "Previously applied rules may still be active. Ask your administrator to check the protection service."
        elif mode == "safe":
            title, detail = "Safe mode", "Kernel monitoring is off for recovery. Basic firewall rules may still apply."
        elif profile == "off":
            title = "No active profile reported"
            detail = ("Choose a profile below to try network protection." if net.get("control")
                      else "Firewall management is disabled. Previously applied rules may still be active.")
        elif isinstance(profile, str) and profile in self.network_choices:
            title = "Firewall · " + self.network_choices[profile][0]
            detail = ("HearthAV’s firewall is observing connections without blocking them."
                      if preview else "Network rules are active for everyone using this computer.")
            if net.get("pending"):
                title = "Temporary settings"
                detail = (detail + " " if preview else "") + "These changes will be undone unless an administrator confirms them."
        count = net.get("preview_count")
        if type(count) is int and 0 <= count < 1 << 64 and (preview or count):
            noun = "alert" if count == 1 else "alerts"
            detail += f" Preview recorded {count:,} connection {noun} for this account."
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
        managed = data.get("managed") is not None
        if managed:
            detail += " Your administrator manages these rules. Changes need a separate policy review."
        self.network_title.set_text(title)
        self.network_detail.set_text(detail)
        if mode in ("lsm", "cgroup", "firewall") and profile != self.network_profile:
            self.network_choice.set_active_id(profile if isinstance(profile, str) and profile in self.network_choices else "balanced")
            self.network_feedback = False
        self.network_mode = mode
        self.network_profile = profile
        self.manage_apps.set_visible(installed and not managed and mode == "lsm")
        self.network_controls.set_visible(installed and not managed and mode in ("lsm", "cgroup", "firewall"))
        self.network_advanced.set_visible(installed and not managed)
        self.network_ready = not managed and net.get("control") is True and not net.get("pending")
        editable = self.network_ready and not self.network_busy and profile != "shadow"
        self.network_choice.set_sensitive(editable)
        self.network_heading.set_text("Return to previous settings" if preview else "Choose a firewall profile")
        self.profile_row.set_visible(not preview)
        self.network_try.set_visible(not preview)
        self.network_choice.set_visible(not preview)
        self.network_explain.set_visible(not preview)
        self.network_try.set_sensitive(editable)
        self.apps_ready = installed and not managed and mode == "lsm" and not net.get("pending")
        self.manage_apps.set_sensitive(self.apps_ready and not self.network_busy)
        self.policy_load_button.set_sensitive(editable)
        self.vpn_button.set_sensitive(editable and bool(self.policy_revision))
        self.policy_try.set_sensitive(editable and bool(self.policy_revision) and self.policy_checked is not None)
        self.network_end.set_visible(profile == "shadow")
        self.network_end.set_sensitive(self.network_ready and not self.network_busy)
        if not self.network_busy and not self.network_feedback:
            if net.get("pending"):
                note = "Waiting for confirmation."
            elif preview:
                note = "End the preview to restore your previous settings. Administrator approval is required."
            elif self.network_ready:
                note = "Administrator approval is required. Test your connection before keeping any change."
            else:
                note = "Firewall changes require administrator setup."
            self.network_note.set_text(note)

    def network_read(self, args, finished, text=None, admin=False):
        """Read-only queries and local policy parsing, always off the GTK thread."""
        program = self.network_tool
        def worker():
            command = [program, *args]
            if admin:
                command = ["/usr/bin/pkexec", "--disable-internal-agent", *command]
            try:
                result = subprocess.check_output(command, input=text, text=True, timeout=60 if admin else 5,
                                                 stderr=subprocess.DEVNULL, cwd="/", env=_clean_env())
            except (OSError, subprocess.SubprocessError, UnicodeError):
                result = None
            GLib.idle_add(lambda: False if self.closed else finished(result))
        threading.Thread(target=worker, daemon=True).start()

    def network_question(self, title, explanation, action):
        dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=title))
        dialog.format_secondary_text(explanation)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button(action, Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        accepted = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return accepted

    def network_apps(self, *_):
        self.network_note.set_text("Checking managed apps…")
        self.network_read(["apps"], self.network_apps_ready)

    def network_apps_ready(self, raw):
        try:
            apps = json.loads(raw or "null")
            if type(apps) is not list or len(apps) > 32:
                raise ValueError()
            for row in apps:
                if (type(row) is not list or len(row) != 9 or type(row[0]) is not str
                        or not re.fullmatch("[0-9a-f]{64}", row[0]) or type(row[1]) is not str
                        or not re.fullmatch("[a-z0-9-]{1,32}", row[1]) or type(row[2]) is not int
                        or not 1 <= row[2] <= 65535 or not all(type(flag) is bool for flag in row[3:])):
                    raise ValueError()
        except (ValueError, TypeError, RecursionError):
            self.network_note.set_text("Could not check app permissions. Try again when monitoring is available.")
            return
        if not apps:
            self.network_note.set_text("No managed apps. An administrator can assign a separate group and destination to an app.")
            return
        self.network_note.set_text("Each permission applies only to the assigned destination.")
        dialog = themed_dialog(Gtk.Dialog(title="Managed apps", transient_for=self, modal=True))
        dialog.set_default_size(575, 310)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        pane = box(True, 12, pad=18)
        put(pane, label("A permission covers the app and its helpers in the same group. "
                        "It applies only in Strict mode. Block rules still take priority.", wrap=True, role="muted"))
        choice = []
        def choose(button, name, action, token, detail):
            choice.append((name, action, token, button.get_label(), detail))
            dialog.response(Gtk.ResponseType.OK)
        for token, name, port, auto, paused, permanent, retry, governed, unavailable in apps:
            card_box, body = card(True, 8)
            state = ("Paused" if paused else "Saved permission" if permanent else
                     "One retry available" if retry else "No exception")
            if governed:
                state += " · A firewall rule takes priority for this destination"
            elif unavailable:
                state += " · Permissions are unavailable for now"
            if auto:
                state += " · Pauses on a major alert"
            put(body, label(f"{name}  ·  TCP {port}", role="smallhead"), label(state, role="muted", wrap=True))
            row = box(gap=6)
            actions = []
            if self.network_profile == "strict" and not (paused or permanent or governed or unavailable):
                actions.extend([("Allow once", "once", "Allow one connection attempt in the next minute. Retry in the app."),
                                ("Always allow", "always", "Save this permission until you remove it or the app registration changes.")])
            if permanent or retry:
                actions.append(("Remove permission", "block", "Future requests will follow the usual firewall rules."))
            actions.append(("Resume", "resume", "Let this group run and use its current network permissions.") if paused
                           else ("Pause", "pause", "Pause this group and close its network connections. Unsaved transfers may be lost."))
            for title, action, detail in actions:
                item = Gtk.Button.new_with_label(title)
                item.connect("clicked", choose, name, action, token, detail)
                put(row, item)
            put(body, row)
            put(pane, card_box)
        dialog.get_content_area().pack_start(scroll(pane), True, True, 0)
        dialog.show_all()
        dialog.run()
        dialog.destroy()
        if choice:
            name, action, token, title, detail = choice[0]
            if self.network_question(f"{title} for {name}?", detail+" Administrator approval is required.", title):
                self.network_command(["app", action, token])

    def policy_draft(self):
        buf = self.policy_text.get_buffer()
        return buf.get_text(*buf.get_bounds(), False)

    def policy_changed(self, *_):
        self.policy_checked = None
        self.policy_try.set_sensitive(False)
        self.policy_result.set_text("Check the draft before trying it.")

    def policy_load(self, *_):
        before = self.policy_draft()
        if not self.network_question("Load the current rules?", "This replaces your draft with the shared firewall settings. "
                                     "The rules may contain private network addresses.", "Load rules"):
            return
        self.policy_result.set_text("Waiting for administrator approval…")
        def done(reply):
            revision, _, doc = (reply or "").partition("\n")
            if self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed while loading. It has been kept.")
            elif not re.fullmatch("[0-9a-f]{64}", revision) or not doc or len(doc.encode()) > 60000:
                self.policy_result.set_text("Rules could not be loaded. Your draft is unchanged.")
            else:
                self.policy_revision = revision
                self.vpn_button.set_sensitive(self.network_ready and not self.network_busy)
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("Current rules loaded. Signed feeds are kept separately.")
        self.network_read(["settings"], done, admin=True)

    def policy_vpn(self, *_):
        """Build an exact, local draft. Applying still needs a separate review and approval."""
        before, revision = self.policy_draft(), self.policy_revision
        if not revision or not self.network_ready or self.network_busy or self.network_profile == "shadow":
            return
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        dialog = themed_dialog(Gtk.Dialog(title="Add VPN rule", transient_for=self, modal=True, destroy_with_parent=True))
        dialog.set_default_size(470, -1)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Add to draft", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        body = box(True, 10, pad=16)
        put(body, label("Use the server details from your VPN provider. Never enter a password or key.", wrap=True))
        service = Gtk.ComboBoxText()
        for key, title in (("wireguard", "WireGuard"), ("openvpn-udp", "OpenVPN · UDP"),
                           ("openvpn-tcp", "OpenVPN · TCP"), ("dns", "VPN DNS · TCP and UDP")):
            service.append(key, title)
        address, port = Gtk.Entry(), Gtk.Entry()
        address.set_placeholder_text("IPv4 or IPv6 address")
        address.set_max_length(128)
        port.set_input_purpose(Gtk.InputPurpose.DIGITS)
        port.set_width_chars(7)
        port.set_max_width_chars(8)
        note = label(wrap=True, role="muted")
        for field in (address, port, service):
            field.connect("changed", lambda *_: note.set_text(""))
        fields = Gtk.Grid(column_spacing=14, row_spacing=6)
        for index, (title, field) in enumerate((("Service", service), ("Server IP address", address), ("Port", port))):
            caption = label(title)
            caption.set_mnemonic_widget(field)
            field.get_accessible().set_name(title)
            fields.attach(caption, 0, index, 1, 1)
            fields.attach(field, 1, index, 1, 1)
        address.set_hexpand(True)
        port.set_halign(Gtk.Align.START)
        def change(widget):
            kind = widget.get_active_id()
            port.set_sensitive(kind != "dns")
            port.set_text("53" if kind == "dns" else "")
            port.set_placeholder_text("Port")
        service.connect("changed", change)
        service.set_active_id("wireguard")
        put(body, fields, label("If applied, all apps on this computer can use the selected address and port. "
            "This rule can take priority over a threat list. Only add a server you trust.", wrap=True), note)
        dialog.get_content_area().pack_start(body, True, True, 0)

        def done(doc):
            if not dialog.get_visible():
                return
            if self.policy_revision != revision or self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed. The VPN rule was not added.")
            elif not doc or len(doc.encode()) > 60000:
                note.set_text("Check the draft for a conflicting block or a rule limit. Nothing was changed.")
                fields.set_sensitive(True)
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                return
            else:
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("VPN settings are in the draft. Connect your VPN, then check and try the rules.")
            dialog.destroy()

        def submit(widget, response):
            if response != Gtk.ResponseType.OK:
                dialog.destroy()
                return
            if not fields.get_sensitive():
                return
            try:
                ip = ipaddress.ip_address(address.get_text().strip())
                if (ip.is_multicast or ip.is_loopback or ip.is_unspecified or "%" in str(ip)
                        or getattr(ip, "ipv4_mapped", None) or str(ip) == "255.255.255.255"):
                    raise ValueError()
            except ValueError:
                note.set_text("Enter one server IP address, without a name, port or network range.")
                address.grab_focus()
                return
            value = port.get_text().strip()
            if not re.fullmatch("[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                note.set_text("Enter the port from your VPN settings, from 1 to 65535.")
                port.grab_focus()
                return
            fields.set_sensitive(False)
            dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
            note.set_text("Checking your draft…")
            self.network_read(["vpn-draft"], done, json.dumps([before, service.get_active_id(), str(ip), int(value)]))

        dialog.connect("response", submit)
        dialog.show_all()
        address.grab_focus()

    def policy_table(self, *_):
        before = self.policy_draft()
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def ready(raw):
            if self.policy_draft() != before:
                return
            try:
                rows = json.loads(raw or "null")
                if type(rows) is not list or len(rows) > 512:
                    raise ValueError()
                model = Gtk.ListStore(str, str, str, str, str)
                keys = ("direction", "action", "protocol", "port", "cidr")
                for rule in rows:
                    if type(rule) is not dict or set(rule) != set(keys):
                        raise ValueError()
                    model.append([str(rule[k] or "") for k in keys])
            except (ValueError, TypeError, RecursionError):
                self.policy_result.set_text("Check the draft syntax before opening the rule table.")
                return
            dialog = themed_dialog(Gtk.Dialog(title="Edit service rules", transient_for=self, modal=True))
            dialog.set_default_size(680, 390)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            dialog.add_button("Update draft", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            body = box(True, 10, pad=14)
            put(body, label("The first matching rule wins. Double-click a cell to edit. Leave the port or network blank to match any.", wrap=True))
            grid = Gtk.TreeView(model=model)
            grid.set_reorderable(True)
            for index, (title, options) in enumerate([("Direction", ("in","out")), ("Action", ("allow","deny")),
                    ("Protocol", ("tcp","udp")), ("Port", ()), ("Network", ())]):
                if options:
                    values = Gtk.ListStore(str)
                    for value in options:
                        values.append([value])
                    cell = Gtk.CellRendererCombo(model=values, text_column=0, has_entry=False, editable=True)
                else:
                    cell = Gtk.CellRendererText(editable=True)
                cell.connect("edited", lambda _, path, text, i=index: model.set_value(model.get_iter(path), i, text.strip()))
                column = Gtk.TreeViewColumn(title, cell, text=index)
                column.set_expand(True)
                grid.append_column(column)
            view = Gtk.ScrolledWindow()
            view.add(grid)
            body.pack_start(view, True, True, 0)
            def add(*_):
                if len(model) < 512:
                    it = model.append(["out","deny","tcp","",""])
                    grid.set_cursor(model.get_path(it), grid.get_column(3), True)
            def remove(*_):
                _, it = grid.get_selection().get_selected()
                if it is not None:
                    model.remove(it)
            actions = box()
            put(actions, button("Add rule", add), button("Remove selected", remove),
                label("Drag to reorder", role="muted"))
            put(body, actions)
            error = label(wrap=True)
            put(body, error)
            dialog.get_content_area().pack_start(body, True, True, 0)
            dialog.show_all()
            def checked(value):
                if not dialog.get_visible():
                    return
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                if not value or len(value.encode()) > 60000:
                    error.set_text("Check the port numbers and networks. Every rule needs at least one of them.")
                else:
                    if self.policy_draft() == before:
                        self.policy_text.get_buffer().set_text(value)
                    dialog.response(Gtk.ResponseType.CLOSE)
            while dialog.run() == Gtk.ResponseType.OK:
                result = []
                try:
                    for row in model:
                        if row[3] and not re.fullmatch("[0-9]{1,5}", row[3]):
                            raise ValueError()
                        result.append(dict(zip(keys, (row[0], row[1], row[2], int(row[3]) if row[3] else None, row[4] or None))))
                except ValueError:
                    error.set_text("Enter a port from 1 to 65535, or leave it blank.")
                    continue
                dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
                self.network_read(["render-rules"], checked, json.dumps([before, result]))
            dialog.destroy()
        self.network_read(["rules"], ready, before)

    def policy_apply(self, *_):
        doc = self.policy_draft()
        if not self.network_ready or not self.policy_revision or self.policy_checked != doc:
            return
        if self.network_question("Try these rules for 30 seconds?", "This replaces the shared manual rules for everyone. "
                                 "Some apps may lose network access. Keep a local console available.", "Try rules"):
            self.network_command(["edit", self.policy_revision, "--confirm", "30s"], doc)

    def network_preview(self, *_):
        text = self.policy_draft()
        if len(text.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def checked(reply):
            if self.policy_draft() != text:
                return
            self.policy_checked = text if reply else None
            self.policy_try.set_sensitive(bool(reply and self.policy_revision and self.network_ready and not self.network_busy))
            self.policy_result.set_text(reply or "Check the profile, network addresses and port numbers, then try again.")
        self.network_read(["diff", "-"], checked, text)

    def network_change(self, *_):
        profile = self.network_choice.get_active_id()
        if profile == "shadow" and self.network_mode != "lsm":
            self.network_note.set_text("Preview needs full kernel monitoring. Your current settings are unchanged.")
            return
        title, detail = self.network_choices[profile]
        prompt = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=f"Try {title} on this computer?"))
        advice = ("If you use a VPN, connect it and check its server and DNS rules first."
                  if profile in ("strict", "lockdown") else "Test your connection before keeping the change.")
        prompt.format_secondary_text(detail + "\n\nThis affects everyone using the computer. " + advice)
        prompt.add_button("Cancel", Gtk.ResponseType.CANCEL)
        prompt.add_button("Try settings", Gtk.ResponseType.OK)
        prompt.set_default_response(Gtk.ResponseType.CANCEL)
        accept = prompt.run() == Gtk.ResponseType.OK
        prompt.destroy()
        if accept:
            self.network_command(["profile", profile, "--confirm", "30s"])

    def network_command(self, args, text=None):
        ready = self.apps_ready if args[0] == "app" else self.network_ready
        if self.network_busy or not ready:
            return
        self.network_busy = True
        self.vpn_button.set_sensitive(False)
        self.network_action = args[1] if args[0] == "app" else ""
        self.policy_try.set_sensitive(False)
        self.manage_apps.set_sensitive(False)
        self.network_try.set_sensitive(False)
        self.network_end.set_sensitive(False)
        self.network_note.set_text("Waiting for administrator approval…")
        def worker():
            try:
                out = subprocess.check_output(["/usr/bin/pkexec", "--disable-internal-agent", self.network_tool, *args],
                                              input=text, text=True, stderr=subprocess.DEVNULL, timeout=60,
                                              cwd="/", env=_clean_env()).strip()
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
            dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                       text="Can you still connect?"))
            dialog.add_button("Undo changes", Gtk.ResponseType.CANCEL)
            dialog.add_button("Keep settings", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            # Match the daemon's suspend-aware clock. The daemon owns the deadline.
            deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + 29
            def countdown():
                seconds = max(0, int(deadline-time.clock_gettime(time.CLOCK_BOOTTIME)))
                dialog.format_secondary_text(f"Try a site or app you use. If you use a VPN, check a private site too. "
                    f"Settings revert in about {seconds} seconds unless you confirm.")
                if not seconds:
                    dialog.response(Gtk.ResponseType.CLOSE)
                return True
            countdown()
            timer = GLib.timeout_add(500, countdown)
            response = dialog.run()
            GLib.source_remove(timer)
            dialog.destroy()
            if response in (Gtk.ResponseType.OK, Gtk.ResponseType.CANCEL) and time.clock_gettime(time.CLOCK_BOOTTIME) < deadline:
                self.network_ready = True
                self.network_command(["confirm" if response == Gtk.ResponseType.OK else "rollback", token])
                return False
        self.network_feedback = True
        if reply == "confirmed":
            self.policy_revision = None
        app_result = {"once": "You have one minute to retry the connection in the app.",
                      "always": "Permission saved. You can remove it under Manage apps.",
                      "block": "Permission removed. Existing connections may stay open.",
                      "pause": "App paused. Use Manage apps to resume it.",
                      "resume": "App resumed."}.get(getattr(self, "network_action", ""))
        if app_result and reply != "updated":
            self.network_note.set_text("The change wasn’t confirmed. Reopen Manage apps to check its current permissions.")
            self.refresh()
            return False
        self.network_note.set_text({"updated": app_result or "Permission updated.",
            "confirmed": "Settings saved.", "restored": "Previous settings restored."}.get(
            reply, "Change not confirmed. Check the firewall status. Temporary changes expire after 30 seconds."))
        self.refresh()
        return False

    def audio_controls(self):
        panel, body = card(True, 10, 14)
        line = box()
        choices = box(gap=8)
        banks, cues = Gtk.ComboBoxText(), Gtk.ComboBoxText()
        for key, name in voices.BANKS.items():
            banks.append(key, name)
        banks.set_active_id(voices.selected())
        banks.get_accessible().set_name("Notification sounds")
        for key, name in voices.CUES.items():
            cues.append(key, name)
        cues.set_active(0)
        cues.get_accessible().set_name("Event to preview")
        for selector in (banks, cues):
            cell = selector.get_cells()[0]
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("width-chars", 14)
            choices.pack_start(selector, True, True, 0)
        instructions = "Sound changes apply immediately. Alerts always stay visible."
        detail = label(instructions, wrap=True, role="muted")
        index = style(label(role="edition"), "badge")
        line.pack_start(label("Notification sounds", role="smallhead"), True, True, 0)
        put(line, index)
        scope = alloy.Scope()

        def reset():
            scope.stop()
            test.set_label("▶  Play")
            test.get_accessible().set_name("Play sound preview")

        def preview(*_):
            if scope.handle:
                reset()
                detail.set_text("Preview stopped.")
                return

            def feedback(ok):
                reset()
                detail.set_text("Played " + cues.get_active_text() + "." if ok else
                                "No audio output. Check your sound service or install paplay, pw-play or aplay.")

            detail.set_text("Playing " + cues.get_active_text() + "…")
            test.set_label("■  Stop")
            test.get_accessible().set_name("Stop sound preview")
            scope.play(feedback)

        test = button("▶  Play", preview, True)
        test.set_size_request(92, -1)
        put(choices, test)

        def update(widget=None):
            detail.set_text("Preview stopped." if scope.handle else instructions)
            reset()
            if widget is banks:
                try:
                    voices.choose(banks.get_active_id())
                    detail.set_text("Sound preference saved. Alerts stay visible.")
                except (ValueError, OSError) as exc:
                    detail.set_text("Sound preference could not be saved. " + safe(exc))
                    with banks.handler_block(changed):
                        banks.set_active_id(voices.selected())
            enabled = banks.get_active_id() != "off"
            test.set_sensitive(enabled)
            cues.set_sensitive(enabled)
            cues.set_tooltip_text(cues.get_active_text())
            banks.set_tooltip_text(banks.get_active_text())
            index.set_text(f"{cues.get_active()+1:02d} / {len(voices.CUES)}")
            scope.load(banks.get_active_id(), cues.get_active_id())

        changed = banks.connect("changed", update)
        cues.connect("changed", update)
        scope.view.connect("unmap", lambda *_: reset())
        scope.view.connect("map", lambda *_: update())
        put(body, line, scope.view, choices, detail)
        return panel

    def settings_page(self, name, settings):
        page = box(True, 12)
        holder = box(True, 10)
        self.stack.add_named(holder, name)
        top = box()
        top.pack_start(label(name, role="heading"), True, True, 0)
        defaults = button("Use defaults", self.use_defaults)
        save = button("Save settings", self.save_settings, True)
        for control in (defaults, save):
            control.set_sensitive(self.saved_settings is not None)
        put(top, defaults, save)
        put(holder, top)
        holder.pack_start(scroll(page), True, True, 0)
        values = self.saved_settings or preferences.DEFAULTS
        if self.saved_settings is None:
            put(page, label(preferences.MISMATCH, wrap=True))
        if not HOME_ONLY:
            put(page, label("Save settings applies both pages. You can try the defaults before saving.",
                            role="muted", wrap=True))
        if name == "Advanced":
            self.scope = label(wrap=True, role="muted")
            self.model_info = label(wrap=True, role="muted")
            self.audit_info = label(wrap=True, role="muted")
            self.evidence = label(wrap=True, role="muted")
            self.shield_info = label(wrap=True, role="muted")
            self.probes = label(wrap=True, role="muted")
            self.kernel_summary = label(wrap=True, role="muted")
            panel, body = card(True, 7)
            put(body, self.scope, self.model_info, self.audit_info, self.evidence,
                self.shield_info, self.probes, self.kernel_summary)
            status = Gtk.Expander(label="Technical details and coverage")
            status.add(panel)
            put(page, status)
        if HOME_ONLY and name == "Advanced":
            defaults.hide()
            save.hide()
            defaults.set_no_show_all(True)
            save.set_no_show_all(True)
            return
        for key, title, desc in settings:
            if not SYSTEM_APP and key in ("auto_quarantine", "pause_process"):
                continue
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
                for value in CHOICE_LABELS.get(key, preferences.CHOICES[key]):
                    w.append_text(str(value))
                w.set_active(preferences.CHOICES[key].index(values[key]))
            else:
                w = Gtk.Switch(active=values[key])
            w.set_valign(Gtk.Align.CENTER)
            w.get_accessible().set_name(title)
            w.get_accessible().set_description(desc)
            w.set_sensitive(self.saved_settings is not None)
            if key == "bash_inspector":
                if not bash_inspector.available():
                    info = ("Build the HearthShell helpers to enable inspection."
                            if os.uname().machine == "x86_64" else "Requires a 64-bit Intel or AMD computer.")
                    w.set_sensitive(bool(self.saved_settings and values[key]))
                else:
                    if bash_inspector.wayland():
                        import bash_wayland
                        self.data_control = bash_wayland.available()
                        desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
                        self.gnome_setup = (not self.data_control and "gnome" in desktops
                                            and bash_inspector.session_watcher())
                    info = self.inspector_info()
                self.inspector_status = label(info, role="muted", wrap=True)
                put(copy, self.inspector_status)
                w.get_accessible().set_description(desc + " " + info)
                if self.gnome_setup:
                    import bash_gnome
                    self.gnome_active = None  # Wait for the initial presence check.
                    self.gnome_install = button("Install GNOME extension", self.install_extension)
                    self.gnome_install.set_halign(Gtk.Align.START)
                    self.gnome_install.set_no_show_all(True)
                    self.gnome_install.set_visible(not bash_gnome.installed())
                    put(copy, self.gnome_install)
                    self.gnome_watch = Gio.bus_watch_name(
                        Gio.BusType.SESSION, bash_gnome.BUS, Gio.BusNameWatcherFlags.NONE,
                        lambda *_: self.gnome_changed(True), lambda *_: self.gnome_changed(False))
            self.options[key] = w
            put(row, w)
            put(page, tile)
            if key == "bash_inspector":
                put(page, self.audio_controls())
                if not HOME_ONLY:
                    put(page, label("Run setup again to change whether file checks start at sign-in."
                                    if not SYSTEM_APP else "File check settings apply within about ten seconds.",
                                    wrap=True))

    def inspector_info(self):
        if self.gnome_active:
            return "GNOME background checks are active. You can close this window."
        if bash_inspector.wayland() and not self.data_control:
            fallback = "For now, return here after copying or press Ctrl+K."
            if self.gnome_setup:
                import bash_gnome
                if bash_gnome.installed():
                    return ("After signing back in, enable HearthAV Bash inspector in GNOME Extensions "
                            "and turn on this switch. If Extensions shows an error, remove the extension "
                            "there, reopen HearthAV and reinstall it. " + fallback)
                return ("For background checks, install the extension, sign out and back in, "
                        "then enable HearthAV Bash inspector in GNOME Extensions. " + fallback)
            return "This Wayland session doesn’t offer background clipboard access. " + fallback
        if bash_inspector.session_watcher():
            return "Checks copies across apps from sign-in, even with this window closed."
        return "Checks copies across apps while HearthAV is open. Press Ctrl+K for a manual check."

    def install_extension(self, *_):
        import bash_gnome

        def install():
            result = bash_gnome.install()
            GLib.idle_add(self.update_extension)
            return result

        self.background(install)

    def update_extension(self):
        import bash_gnome
        if not self.closed:
            self.gnome_install.set_visible(not self.gnome_active and not bash_gnome.installed())
            info = self.inspector_info()
            self.inspector_status.set_text(info)
            self.options["bash_inspector"].get_accessible().set_description(BASH_INSPECTOR[2] + " " + info)
        return False

    def gnome_changed(self, active):
        if self.closed or active == self.gnome_active:
            return
        self.gnome_active = active
        self.update_extension()
        if active and self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.sync_inspector()

    def sync_inspector(self):
        if self.closed:
            return False
        enabled = self.saved_settings and self.saved_settings["bash_inspector"] and bash_inspector.available()
        if enabled and not self.inspector and self.gnome_active is False:
            if bash_inspector.session_watcher() and (not bash_inspector.wayland() or self.data_control):
                try:
                    bash_inspector.launch()
                except GLib.Error:
                    self.result.set_text("Couldn’t start the Bash inspector. Reopen HearthAV to retry.")
            else:
                if self.data_control:
                    import bash_wayland
                    try:
                        self.inspector = bash_inspector.create(background=bash_wayland.Clipboard(),
                                                               lost=self.background_lost)
                    except OSError:
                        self.background_lost()
                        return False
                else:
                    self.inspector = bash_inspector.create(self.overlay if bash_inspector.wayland() else None)
                bash_inspector.watch_consent(self.inspector, self.inspector_stopped, self.log)
        elif not enabled and self.inspector:
            self.inspector.disable()
            self.inspector_stopped()
        return False

    def background_lost(self):
        if self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.data_control = False
        self.inspector_status.set_text(self.inspector_info())
        self.sync_inspector()

    def inspector_stopped(self):
        self.inspector.drawer.destroy()
        self.inspector = None
        self.options["bash_inspector"].set_active(False)

    def use_defaults(self, *_):
        for key, w in self.options.items():
            value = preferences.DEFAULTS[key]
            w.set_active(preferences.CHOICES[key].index(value) if key in preferences.CHOICES else value)
        self.result.set_text("Defaults selected on both pages. Choose Save settings to apply them.")

    def save_settings(self, *_):
        if self.saved_settings is None:
            self.result.set_text(preferences.MISMATCH)
            return
        changes = {
            k: preferences.CHOICES[k][w.get_active()] if k in preferences.CHOICES else w.get_active()
            for k, w in self.options.items()
        }
        folder = None
        if changes.get("pause_process") and not changes["watch_processes"]:
            self.result.set_text("Turn on Watch running apps before you allow HearthAV to pause them.")
            return
        if changes.get("pause_process") or changes.get("auto_quarantine"):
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
            GLib.idle_add(self.sync_inspector)
            if HERE == Path.home()/".local/share/hearthav-desktop":
                try:
                    bash_inspector.preview_startup(HERE, self.saved_settings["bash_inspector"])
                except (ValueError, OSError):
                    return "Settings saved. Couldn’t update Bash inspector startup at sign-in."
            return "Settings saved. Bash inspector " + ("on." if self.saved_settings["bash_inspector"] else "off.")

        self.background(save)

    def background(self, fn):
        if self.busy:
            return
        self.busy = True
        alloy.activity(self.spinner, True)

        def finish(msg):
            self.busy = False
            if not self.closed:
                self.result.set_text(msg)
                if not self.job:
                    alloy.activity(self.spinner, False)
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
                import web_reputation
                d = events.display_status()
                d["web_summary"] = web_reputation.summary()
                d["managed"] = guard.managed_status(d)
                history = self.log.recent(
                    250, flags[1], raw_paths=True, safe_only=flags[0], with_ids=True
                ) if load_rows else None
                latest = self.log.recent(1, True, with_ids=True)
                health = guard.health() if HERE == Path("/usr/lib/hearthav") else None
                state = guard.readiness(health) if health is not None else "portable"
                d["verifier_status"] = audit.verifier_status(d, health) if health is not None else None
                d["volume_policy"] = audit.downloads_policy()
                d["input_gate"] = (health or {}).get("interpreter_gate", {})
                hit = (
                    self.log.open_match_rule(d.get("started", 0))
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
            self.network_shortcut.hide()
            self.watch.set_visible(self.watcher is not None)
            self.metrics.hide()
            self.sub.set_text("HearthAV couldn’t check whether it’s watching for changes.")
            self.hero_hint.set_text("Check Activity for errors before relying on the scanner.")
            self.sidebar.set_text("Status unavailable")
            self.kernel_summary.set_text(core_alerts.coverage_summary({}))
            style(self.hero, "warning")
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
        self.kernel_summary.set_text(core_alerts.coverage_summary(d))
        counts = d.get("counts", {})
        title = "Background checks are off" if SYSTEM_APP else "Manual scans only"
        advice = ("Ask your administrator to check the background service." if SYSTEM_APP else
                  "Start watching to check for changes while this window stays open.")
        scope = "Choose a scan to check your files now."
        if HOME_ONLY:
            scope = "Choose a file or folder in your home folder. This checks files only."
            advice = "System folders, games on other drives and background checks are outside this scan."
        if self.watcher:
            title = "Stopping background checks…" if self.stopping else "Starting background checks…"
            advice = "You can still run a scan."
        quiet = False
        trap_gap = guard.intrusion_trap_gap(d)
        folders_changed = d["active"] and d.get("xdg_changed")
        if d["active"]:
            scope = "HearthAV is checking common folders for changes."
            advice = ("Closing this window stops background checks." if self.watcher else
                      "The background service runs separately from this window.")
            if d.get("report_incomplete"):
                title = "Monitor report incomplete"
                scope = "HearthAV can’t confirm which checks are running."
                advice = "Check Activity before relying on background checks."
            elif d.get("phase") in ("Scanner stopped", "Stopped"):
                title = "Background checks have stopped"
                scope = "New and changed files are not being checked."
                advice = "Check Activity and restart background checks."
            elif d.get("phase") != "Monitoring":
                title = "Getting ready to scan…"
                scope = "Waiting for the background scanner to start."
            elif d.get("on_demand") and not hit:
                title = "Limited background scanning"
                scope = "Only flagged or incomplete files get a full background scan."
                advice = "Choose Quick scan or select a folder to check for known threats."
            elif not d.get("engine"):
                title = "Getting ready to scan…"
                scope = "Loading the list of known threats. This can take a moment."
            elif not current_definitions(d.get("db_time")):
                title = "Threat list needs an update"
                advice = "Check your internet connection and the FreshClam updater before relying on scans."
            elif (d.get("coverage_errors") or d.get("profile_error") or d.get("config_error")
                  or d.get("browser", {}).get("state") == "partial" or d.get("browser", {}).get("gaps")):
                title = "Some checks couldn’t finish"
                advice = "Review Activity for errors. Advanced shows which checks are available."
            elif trap_gap:
                title = "Intrusion trap coverage incomplete"
                advice = "File scanning continues. Check Activity and open Advanced for details."
            elif folders_changed:
                title = "Folder locations changed"
                scope = "Background checks still use the earlier folder list shown in Advanced."
                advice = ("Scan new folders manually. Review the change before restarting the monitor "
                          "or ask your administrator.")
            else:
                title = (
                    "Checking files in the background"
                    if d.get("pending") or d.get("enumerating")
                    else "Background checks are on"
                )
                quiet = True
        volume = d.get("volume_policy")
        gate = d.get("input_gate", {})
        if (volume == "unavailable" or d.get("kernel_alerts") == "unavailable"
                or d.get("kernel_denials") == "unavailable"
                or (shield and shield["state"] in ("stale", "degraded"))
                or gate.get("state") in ("degraded", "unconfirmed")):
            title, quiet = "Some system checks are unavailable", False
            advice = "Check Advanced for details and ask your administrator for help."
        net = d.get("unified", {})
        network_hint = None
        if d["active"] and isinstance(net, dict) and (
                net.get("mode") in ("unavailable", "safe") or net.get("partial") is True):
            title, quiet = "Some system checks are unavailable", False
            network_hint = "Open Network to see which checks are running."
            if net.get("mode") == "unavailable":
                network_hint = "HearthAV has no service report for this account. Ask an administrator to check enrollment."
        elif quiet and self.zone_warning.get_visible():
            title, quiet = "An online task is on hold", False
            network_hint = "Monitoring continues. Check the task before starting it again."
        elif quiet and self.network_profile == "shadow":
            title, quiet = "Firewall preview is on", False
            network_hint = "HearthAV’s firewall isn’t blocking connections. You can end the preview at any time."
        if d.get("managed") == "unavailable":
            title, quiet = "Managed protection unavailable", False
            network_hint = "Keep unfamiliar files closed. Ask your administrator to check protection and recovery."
        if d["active"] and hit:
            title, quiet = "Review an urgent alert", False
            scope = "Check the warning in Activity immediately."
            advice = "Review all related activity and keep flagged files closed."
            if hit == "clamav.match":
                title = "Review a signature match"
                scope = "A file matched a signature. Keep it closed."
                advice = "Open Activity to review all warnings and quarantine the file if needed."
            network_hint = None
        decoy = d.get("deception")
        major = d["active"] and (hit == "deception.major" or
                                 isinstance(decoy, dict) and decoy.get("major_alert") is True)
        if major:
            title, quiet = "Critical · Intrusion traps triggered", False
            scope = "Review all warnings in Activity. Scans can trigger file traps."
            advice = ("Disconnect from the network immediately, run a full scan, and run an "
                      "offline scan from trusted recovery media.")
            network_hint = None
        if d.get("audit", {}).get("valid") is False:
            title, quiet = "Critical · Can’t verify activity", False
            scope = "Your saved history may have changed."
            advice = "Ask for help before trusting past decisions or changing settings."
            network_hint = None
        if boot == "alert":
            title, quiet = "Critical · Protection check failed", False
            scope = "HearthAV could not verify its own protection."
            advice = "Keep unfamiliar files closed and ask your administrator to check the boot guard."
            network_hint = None
        elif boot == "pending" and not hit and not major and d.get("audit", {}).get("valid") is not False:
            title, quiet = "Checking startup services", False
            advice = "Wait for these checks to finish before relying on protection."
            network_hint = None
        ordinary = quiet or (not SYSTEM_APP and not d["active"] and not d.get("managed")
                             and d.get("audit", {}).get("valid") is not False and boot == "portable")
        getattr(self.hero.get_style_context(), "remove_class" if ordinary else "add_class")("warning")
        self.title_line.set_text(title)
        self.sub.set_text(scope)
        self.hero_hint.set_text(advice)
        self.watch.set_visible(self.watcher is not None or
                               (not SYSTEM_APP and not HOME_ONLY and not d.get("managed")
                                and not Path("/usr/lib/hearthav").exists() and not d["active"]
                                and d.get("audit", {}).get("valid") is not False))
        watching = (self.watcher and not self.stopping and d.get("active")
                    and d.get("pid") == self.watcher.pid and d.get("phase") == "Monitoring")
        if (watching and not self.watch_ready and d.get("engine") and not trap_gap and not major and not folders_changed
                and current_definitions(d.get("db_time"))):
            self.watch_ready = True
            voices.play("activate")
        if watching and self.result.get_text().startswith("Starting checks."):
            self.result.set_text("Keep this window open to watch for changes.")
        self.watch.set_sensitive(not self.stopping)
        self.watch.set_label("Stop watching" if self.watcher else "Start watching")
        p = d.get("protections", {})
        response = (
            "Automatic response enabled"
            if SYSTEM_APP and (p.get("auto_quarantine") or p.get("pause_process"))
            else "Alerts only"
        )
        self.network_shortcut.set_visible(network_hint is not None)
        if network_hint:
            self.hero_hint.set_text(network_hint)
        mode = "Energy saver" if d.get("power", {}).get("economy") else "Normal power"
        if volume in ("ready", "unavailable") or (shield and shield["state"] != "off"):
            if volume in ("ready", "unavailable"):
                policy = "Noexec mount" if volume == "ready" else "Check mount"
            else:
                policy = "Downloads barrier" if shield["state"] == "active" else "Check barrier"
            response = policy if response == "Alerts only" else policy + "\nAuto response"
        self.sidebar.set_text((response + "\n" + mode) if d["active"] else
                              "Background checks off" if SYSTEM_APP else "Manual scans")
        if d.get("report_incomplete"):
            self.sidebar.set_text("Status unavailable")
        self.metrics.set_visible(bool(d["active"] and not d.get("report_incomplete")))
        self.metrics.set_text(f"{counts.get('checked', 0):,} files checked"
                              f"  ·  {d.get('pending', 0):,} waiting")
        if latest:
            at, kind, path, reason, _ = latest[0][:5]
            rule = latest[0][6].get("rule_id") if len(latest[0]) == 7 else None
            title, hint = finding(kind, rule)
            self.attention.set_text("Latest activity   ·   " + title)
            self.summary.set_text(f"{events.format_time(at)}   ·   {safe(Path(path).name)[:64]}\n"
                                  + hint)
            self.summary.set_tooltip_text(safe(reason))
        else:
            self.attention.set_text("No recent warnings")
            self.summary.set_text("Warnings and unfinished checks will appear here.")
            self.summary.set_tooltip_text(None)
        browser = d.get("browser", {})
        self.scope.set_text(
            (f"ClamAV {d['engine']}   ·   {d['signatures']:,} signatures   ·   Threat list dated "
             f"{events.format_time(d['db_time'])}\n" if d.get("engine") and d["active"] else "")
            + ("Folder locations changed. These are the earlier targets.\n" if folders_changed else "")
            + "File check targets    "
            + (", ".join(safe(path) for path in d.get("folders", [])) or "No report")
            + "\nBulk-change targets    "
            + (", ".join(safe(path) for path in d.get("bulk", [])) or "No report")
            + f"\n{d.get('startup',0)} startup entries    ·    {counts.get('limit',0)} scan limits    ·    {counts.get('error',0)} errors"
            + f"\nBrowser extensions    {safe(browser.get('state', 'unknown'))}    ·    "
            + f"{browser.get('files',0)} files    ·    {browser.get('gaps',0)} coverage gaps"
            + ("\n"+d["web_summary"] if d.get("web_summary") else "")
            + ("\nLearning paused while activity reports are incomplete." if d.get("learning_paused") else "")
            + (f"\n{counts['unknown']:,} incomplete inspections. Review Activity before opening these files."
               if counts.get("unknown") else "")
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
        if d["active"] and isinstance(decoy, dict) and (decoy.get("active") or trap_gap or major):
            state = "MAJOR ALERT" if major else "Incomplete" if trap_gap else "Active"
            lines.append(
                f"Intrusion traps    {state}    ·    {decoy.get('managed_decoys', 0)} decoys    ·    "
                f"{decoy.get('armed_cold_files', 0)} dormant files    ·    "
                f"{decoy.get('active_listeners', 0)} local listeners"
            )
        if d.get("verifier_status") and p.get("auto_quarantine"):
            lines.append("Independent quarantine scanner    " + (
                "Warm" if d["active"] and d["verifier_status"] == "warm" else
                "Readiness unconfirmed. A new check can take several seconds."))
        self.shield_info.set_text("\n".join(lines))
        if rows is not None and (rows != self.records or self.record_filter != flags):
            previous = self.selected() if self.record_filter == flags else None
            self.record_filter = flags
            self.rows.clear()
            self.records = rows
            index = 0
            for n, (at, kind, path, reason, sha, ident, decision) in enumerate(rows):
                if previous and previous[5] == ident:
                    index = n
                self.rows.append(
                    [events.format_time(at)[5:], finding(kind, decision.get("rule_id"))[0],
                     safe(Path(path).name or path) + "   ·   " + safe(reason)]
                )
            if rows:
                self.table.get_selection().select_path(index)
            else:
                self.more.hide()
                self.detail.set_tooltip_text(None)
                self.advice.set_text("No saved decisions" if show_safe else "Nothing to review here")
                self.detail.set_text(
                    "Warnings you mark safe will appear here."
                    if show_safe
                    else "Warnings and scan problems appear here. Go to Overview to start a scan."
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
            guidance = finding(kind, decision.get("rule_id"))[1]
            if kind in ("match", "review") and incomplete([(kind, reason)]):
                guidance = audit.PARTIAL_FILE_ADVICE + " " + guidance
            self.advice.set_text("Choose Undo safe to get warnings again." if marked else guidance)
            self.detail.set_text(f"{safe(path)}\n{safe(reason)}")
            self.detail.set_tooltip_text(self.detail.get_text())
            self.technical.set_text(f"#{ident}   " + ("SHA-256  " + sha + "\n" if sha else "") + info)
            self.more.show()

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
            if decision.get("rule_id") == "clamav.match":
                effect += " ClamAV matched a signature. Verify the file independently before proceeding."
            elif decision.get("rule_id") == "deception.major":
                effect += " Verify what triggered the intrusion traps. A clean file scan cannot explain this alert."
            else:
                effect += " Verify the cause of this urgent alert independently before proceeding."
        msg = f"{effect}   •   {safe(path)}   •   {reason}" + (f"   •   SHA-256  {sha}" if sha else "")
        if not self.confirm(title, msg, "Mark safe" if mark else "Undo safe"):
            return

        def change():
            self.log.decide(ident, decision["review_token"], mark)
            return f"Moved #{ident} to Safe list." if mark else f"Decision reversed for #{ident}."

        self.background(change)

    def confirm(self, title, message, action):
        dialog = themed_dialog(Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=title,
        ))
        dialog.format_secondary_text(safe(message))
        for child in dialog.get_message_area().get_children():
            if isinstance(child, Gtk.Label):
                alloy.keep_name(child)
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
            f"{path}   ·   {reason}. HearthAV will move the file to a private folder and turn off its "
            "permission to run. This can’t stop a program already running. Use Restore… to move it back.",
            "Quarantine",
        ):
            def move():
                vault.isolate(Path(path), sha)
                voices.play("quarantined")
                return "File moved to quarantine. Choose Restore… in Activity to get it back."
            self.background(move)

    def restore(self, *_):
        try:
            notices = set()
            entries = list(vault.items(notices=notices))
            message = " ".join(sorted(notices))
            if not entries:
                self.result.set_text(message or "Quarantine is empty.")
                self.result.set_tooltip_text(message or None)
                return
            dialog = themed_dialog(Gtk.Dialog(title="Quarantined files", transient_for=self, modal=True))
            dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Review", Gtk.ResponseType.OK)
            box = dialog.get_content_area()
            box.set_border_width(18)
            if message:
                box.add(label(message, wrap=True))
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
                def move():
                    path = vault.restore(key)
                    voices.play("restored-file")
                    return "Restored  " + safe(path)
                self.background(move)
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.result.set_text("Restore failed. " + safe(exc))

    def pick(self, folder):
        action = Gtk.FileChooserAction.SELECT_FOLDER if folder else Gtk.FileChooserAction.OPEN
        dialog = Gtk.FileChooserDialog(
            title="Choose a folder to scan" if folder else "Choose a file to scan", transient_for=self, action=action
        )
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Scan", Gtk.ResponseType.OK)
        target = dialog.get_filename() if dialog.run() == Gtk.ResponseType.OK else None
        dialog.destroy()
        if target and HOME_ONLY and not Path(target).is_relative_to(Path.home()):
            self.result.set_text("On SteamOS, choose a file or folder inside your home folder.")
        elif target:
            self.start("scan", target)

    def toggle_watch(self, *_):
        if self.watcher:
            self.stopping = True
            self.watcher.terminate()
            self.watch.set_sensitive(False)
            self.result.set_text("Stopping background checks…")
            return
        if SYSTEM_APP or HOME_ONLY or Path("/usr/lib/hearthav").exists():
            return
        try:
            self.watcher = subprocess.Popen(
                [str(HERE / "hearthav"), "monitor"], stdin=subprocess.DEVNULL,
                cwd="/", env=_clean_env(include_home=True),
            )
        except OSError as exc:
            self.result.set_text("Couldn’t start background checks. " + safe(exc))
            return
        self.watch.set_label("Stop watching")
        self.result.set_text("Starting checks. Keep this window open to watch for changes.")
        GLib.timeout_add(500, self.check_watcher)
        self.refresh()

    def check_watcher(self):
        if self.closed:
            return False
        if self.watcher.poll() is None:
            return True
        self.result.set_text("Background checks stopped." if self.stopping else
                             "Background checks stopped unexpectedly. Check Activity and try Test scanner in Quick guide.")
        if self.watch_ready or not self.stopping:
            voices.play("deactivate" if self.stopping else "protection-lost")
        self.watch_ready = False
        self.watcher = None
        self.stopping = False
        self.refresh()
        return False

    def start(self, *args):
        if self.job or self.busy or self.offline_busy:
            self.result.set_text("Please wait for the current task to finish.")
            return
        # Have a reader before launching the child. A delayed reader for
        # a failed launch must never pick up a later job from self.job.
        job = None

        def read_started_job():
            ready.wait()
            if job is not None:
                self.read(job)

        try:
            ready = threading.Event()
            threading.Thread(target=read_started_job, daemon=True).start()
        except (OSError, RuntimeError):
            self.result.set_text("Couldn’t prepare the scanner. Wait for other tasks to finish, then try again.")
            return
        try:
            job = self.job = subprocess.Popen(
                [str(HERE / "hearthav"), *args],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                cwd="/", env=_clean_env(include_home=True),
            )
        except OSError as exc:
            self.result.set_text("Couldn’t start the scanner. " + safe(exc))
            return
        finally:
            ready.set()
        self.testing = args[0] == "self-test"
        self.home_scan = args[0] == "scan" and covers_home(args[1:])
        if not self.testing:
            voices.play("scan-start")
        alloy.activity(self.spinner, True)
        self.review_scan.hide()
        self.result.set_text("Testing the scanner with harmless files…" if self.testing else
                             "Scanning your home can trigger file traps. Check Activity for separate alerts." if self.home_scan else
                             "Getting the scanner ready. The first scan may take a minute…")
        for action in self.actions:
            action.set_sensitive(False)
        self.cancel.set_label("Stop test" if self.testing else "Stop scan")
        self.cancel.show()

    def read(self, job):
        last = ""
        warning_seen = gap_seen = False
        with job.stdout:
            for line in job.stdout:
                # A worker or history failure can leave a diagnostic instead
                # of a summary. Keep evidence flags without collecting paths.
                if line.startswith(("[MATCH] ", "[REVIEW] ")):
                    warning_seen = True
                elif line.startswith(("[ERROR] ", "[LIMIT] ")):
                    gap_seen = True
                last = safe(line.strip())[:240]
                if last.startswith("Checked ") and last.endswith("…"):
                    GLib.idle_add(self.result.set_text, last)
        GLib.idle_add(self.done, job.wait(), last, warning_seen, gap_seen)

    def done(self, code, last, warning_seen=False, gap_seen=False):
        if self.closed:
            return False
        self.job = None
        self.cancel.hide()
        if not self.busy:
            alloy.activity(self.spinner, False)
        for action in self.actions:
            action.set_sensitive(True)
        self.result.set_tooltip_text(last)
        show_results = False
        if code < 0:
            message = "Test stopped." if self.testing else "Scan stopped. Some files may still need checking."
        elif code == 2 and last == "HearthAV · " + LOW_SCAN_MEMORY:
            message = LOW_SCAN_MEMORY
        elif self.testing:
            message = ("Test passed. The scanner recognized the harmless examples." if code == 0 else
                       "Scanner test failed. Check for updates and run setup again before relying on scans.")
        elif code == 0:
            count = re.match(r"Checked ([0-9,]+) files? ", last)
            checked = count[1] if count else ""
            message = ("Checked " + checked + (" file. " if checked == "1" else " files. ") if checked else "")
            if self.home_scan:
                show_results = True
                message += "No new file warnings. Home scans can trigger traps. Check separate alerts."
            else:
                message += "No new warnings for the files checked."
        elif code == 1:
            show_results = True
            message = "Something needs review. Keep flagged files closed and check Activity."
        elif last == "No regular files inspected.":
            message = "No files checked. Choose a file or folder that contains files you can read."
        elif code == 2 and last.startswith("Checked "):
            show_results = True
            if warning_seen or re.search(r"[1-9][0-9]* (signature hits|heuristic flags)", last):
                message = "Warnings found and scan incomplete. Keep flagged files closed and check Activity."
            elif last.startswith("Checked 0 files "):
                message = "No files checked. Scan incomplete. Check Activity for details before trying again."
            else:
                message = "Scan incomplete. Check Activity for files that couldn’t be fully checked."
        else:
            message = "Couldn’t finish the scan. " + last
        if code and not self.testing and not show_results and (warning_seen or gap_seen):
            show_results = True
            if warning_seen:
                message += " Warnings found. Keep flagged files closed."
            message += " Check Activity for saved findings."
        if code < 0:
            cue = "scan-stopped"
        elif self.testing:
            cue = "test-failed" if code else "setup-ready"
        elif not code:
            cue = "scan-finished"
        elif re.search(r"[1-9][0-9]* signature hits", last):
            cue = "match"
        else:
            cue = "review" if code == 1 else "incomplete"
        if not (SYSTEM_APP and show_results and cue in ("match", "review")):
            voices.play(cue)
        self.review_scan.set_visible(show_results)
        self.result.set_text(message)
        self.refresh()
        return False

    def cancel_scan(self, *_):
        if self.job and self.job.poll() is None:
            self.job.terminate()

    def before_close(self, *_):
        if self.offline_busy:
            self.result.set_text("Wait for offline preparation to finish before closing.")
            return True
        if self.job or self.watcher:
            return not self.confirm("Stop checks and close HearthAV?",
                                    "Closing this window stops the checks you started here. "
                                    "You can start them again from Overview.", "Stop and close")
        return False

    def shutdown(self, *_):
        if self.gnome_watch:
            Gio.bus_unwatch_name(self.gnome_watch)
        if self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
        self.cancel_scan()
        if self.watcher:
            self.watcher.terminate()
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
