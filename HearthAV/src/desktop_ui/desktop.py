# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop console. Heavy reads and scanning stay out of the GTK event loop."""
import importlib.util
import os
import re
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, Gdk, Gio
import audit
import core_alerts
import desktop_status
import events
import guard
import preferences
from scanner import HERE, DESKTOP_INSTALL, LOW_SCAN_MEMORY, covers_home, current_definitions, incomplete, response_root, safe

import alloy
import bash_inspector
import hearth_immune
import voices
import offline_ui

import desktop_widgets
import desktop_review
import desktop_network
import desktop_processes
import desktop_settings


def _load_isolated_ui_modules():
    """When tests run desktop.py with mocked gi in sys.modules, bind sibling mixins to that mock."""
    here = Path(__file__).resolve().parent
    loaded = {}
    saved = {}
    names = ("desktop_widgets", "desktop_review", "desktop_network", "desktop_processes", "desktop_settings")
    try:
        for name in names:
            saved[name] = sys.modules.get(name)
        for name in names:
            spec = importlib.util.spec_from_file_location(name, here / f"{name}.py")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            loaded[name] = mod
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old
    return (
        loaded["desktop_widgets"],
        loaded["desktop_review"],
        loaded["desktop_network"],
        loaded["desktop_processes"],
        loaded["desktop_settings"],
    )


if getattr(desktop_widgets, "Gtk", None) is not Gtk or getattr(desktop_widgets, "alloy", None) is not alloy:
    desktop_widgets, desktop_review, desktop_network, desktop_processes, desktop_settings = _load_isolated_ui_modules()

ICON = desktop_widgets.ICON
CSS = desktop_widgets.CSS
SIGNALS = desktop_widgets.SIGNALS
SYSTEM_APP = desktop_widgets.SYSTEM_APP
GUIDED_APP = desktop_widgets.GUIDED_APP
HOME_ONLY = desktop_widgets.HOME_ONLY
BASH_INSPECTOR = desktop_widgets.BASH_INSPECTOR
PROTECTION = desktop_widgets.PROTECTION
ADVANCED = desktop_widgets.ADVANCED
CHOICE_LABELS = desktop_widgets.CHOICE_LABELS
FINDINGS = desktop_widgets.FINDINGS
SEVERITY = desktop_widgets.SEVERITY
LOCATIONS = desktop_widgets.LOCATIONS
probe_rescue_status = desktop_widgets.probe_rescue_status
_read_dashboard_log = desktop_widgets._read_dashboard_log
_clean_env = desktop_widgets._clean_env
style = desktop_widgets.style
label = desktop_widgets.label
themed_dialog = desktop_widgets.themed_dialog
button = desktop_widgets.button
box = desktop_widgets.box
card = desktop_widgets.card
put = desktop_widgets.put
scroll = desktop_widgets.scroll
set_class = desktop_widgets.set_class
status_tag = desktop_widgets.status_tag
scan_facts = desktop_widgets.scan_facts
_finding_kind_for_advice = desktop_widgets._finding_kind_for_advice
finding = desktop_widgets.finding
severity_column = desktop_widgets.severity_column
evidence_source = desktop_widgets.evidence_source
intent_question = desktop_widgets.intent_question
review_guidance = desktop_widgets.review_guidance
local_time = desktop_widgets.local_time
table_time = desktop_widgets.table_time


class Window(
    desktop_review.ReviewAndActivityMixin,
    desktop_network.NetworkPageMixin,
    desktop_processes.ProcessesPageMixin,
    desktop_settings.SettingsPageMixin,
    Gtk.Window,
):
    def __init__(self):
        super().__init__(title="HearthAV")
        self.set_name("hearth")
        display = self.get_display()
        monitor = (display.get_primary_monitor() or display.get_monitor(0)) if display else None
        area = monitor.get_workarea() if monitor is not None else None
        width = area.width if area is not None and area.width else 980
        height = area.height if area is not None and area.height else 740
        self.set_default_size(min(980, width), min(680, max(440, height - 60)))
        self.set_position(Gtk.WindowPosition.CENTER)
        try:
            self.set_icon_from_file(str(ICON))
        except GLib.Error:
            pass
        from desktop_appearance import Appearance
        self.log = events.Log()
        self.records = self.visible_records = self.job = self.watcher = None
        self.exporting = False
        self._context_target = "Advanced"
        self.watcher_error = ""
        self.watcher_starting_service = False
        self.home_scan = False
        self.scan_attention = False
        self.record_filter = None
        self.managed = False
        self.stopping = False
        self.connect("delete-event", self.before_close)
        self.loading = self.closed = self.busy = False
        self.connect("destroy", self.shutdown)
        self.connect("key-press-event", self.shortcut)
        self.watch_ready = False
        self.offline_busy = False
        chrome = box(True, 0, "console")
        self.appearance = Appearance(chrome)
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
        root = box(gap=12, role="workspace")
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
        # A wide activity table must not push controls on other pages off the screen.
        self.stack.set_homogeneous(False)
        self.workspace = box(gap=0)
        self.workspace.pack_start(self.stack, True, True, 0)
        root.pack_start(self.workspace, True, True, 0)
        self.nav = {}
        self.unsaved_marks = {}
        for name, icon in (
            ("Overview", "go-home-symbolic"),
            ("Activity", "view-list-symbolic"),
            ("Protection", "security-high-symbolic"),
            ("Offline scan", "drive-harddisk-symbolic"),
            ("Investigate", "system-search-symbolic"),
            ("Processes", "utilities-system-monitor-symbolic"),
            ("Network", "network-wired-symbolic"),
            ("Advanced", "preferences-system-symbolic"),
            ("Appearance", "applications-graphics-symbolic"),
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
            if name == "Activity":
                self.alert_count = label(role="tag")
                self.alert_count.set_no_show_all(True)
                line.pack_end(self.alert_count, False, False, 0)
            if name in ("Protection", "Advanced"):
                mark = label("◆", role="caution")
                mark.set_tooltip_text("Unsaved changes")
                mark.set_no_show_all(True)
                self.unsaved_marks[name] = mark
                line.pack_end(mark, False, False, 0)
            nav.add(line)
            nav.get_accessible().set_name(name)
            if name == "Network":
                nav.set_no_show_all(True)
                line.show_all()
            if name == "Investigate":
                nav.set_tooltip_text("Review findings and save a private report. Ctrl+I opens the selected Activity row.")
            else:
                nav.set_tooltip_text({
                    "Overview": "Protection status, quick scans, and live background monitoring.",
                    "Activity": "View alerts, review warnings, and quarantine or restore files.",
                    "Protection": "Configure live monitoring, Bash inspector, and automatic actions.",
                    "Offline scan": "Run a pre-boot or Debian Live Rescue scan outside your OS.",
                    "Processes": "Inspect running processes with plain-English explanations on request.",
                    "Network": "Inspect and control HearthWall firewall and network policy.",
                    "Advanced": "Power mode, scan schedule, and technical coverage details.",
                    "Appearance": "Choose a theme, customize sounds and preview event cues.",
                    "Quick guide": "How HearthAV works and scanner self-test.",
                }.get(name, name))
            nav.connect("clicked", lambda _, n=name: self.show_page(n))
            put(side, nav)
            self.nav[name] = nav
        self.sidebar = label("Local protection", wrap=True, role="muted")
        side.pack_end(self.sidebar, False, False, 4)
        self.actions = []
        self.overview()
        self.activity_page()
        self.review_page()
        self.processes_page()
        self.network_page()
        self.options = {}
        self.settings_views = {}
        self.setting_pages = {}
        self.dirty_bars = {}
        self.updating_settings = False
        self.saving_settings = False
        self.process_draft = {}
        try:
            self.saved_settings = preferences.read(self.log)
        except (ValueError, OSError, RecursionError, sqlite3.Error):
            self.saved_settings = None
        if HOME_ONLY:
            self.nav["Advanced"].set_no_show_all(True)
        protection = [] if HOME_ONLY else PROTECTION
        self.settings_page("Protection", [BASH_INSPECTOR, *protection])
        self.settings_page("Advanced", ADVANCED)
        for key, control in self.options.items():
            control.connect("changed" if key in preferences.CHOICES else "notify::active", self.settings_changed)
        self.settings_changed()
        self.stack.add_named(self.appearance.view, "Appearance")
        self.guide()
        self.offline = offline_ui.Offline(self, HOME_ONLY)
        self.stack.add_named(scroll(self.offline.view), "Offline scan")
        footer = box(role="footer")
        self.spinner = Gtk.Spinner()
        self.spinner.set_no_show_all(True)
        self.result = label("Scans stay on this computer. HearthAV won’t upload your files.", wrap=True, role="muted")
        self.result.set_lines(2)
        self.result.set_ellipsize(Pango.EllipsizeMode.END)
        self.lamp = label("…", role="lamp")
        self.lamp.get_accessible().set_name("Checking protection")
        put(footer, self.lamp, self.spinner)
        footer.pack_start(self.result, True, True, 0)
        self.footer_progress = Gtk.ProgressBar()
        self.footer_progress.set_show_text(True)
        self.footer_progress.set_size_request(150, -1)
        self.footer_progress.set_valign(Gtk.Align.CENTER)
        self.footer_progress.set_no_show_all(True)
        self.cancel = button("Cancel scan", self.cancel_scan)
        self.cancel.set_no_show_all(True)
        self.review_scan = button("Review Activity", self.show_results)
        self.review_scan.set_no_show_all(True)
        put(footer, self.footer_progress, self.cancel, self.review_scan)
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
        elif not self.job and self.result.get_text().startswith(("Network changes apply", "Save a private report")):
            self.result.set_text("Scans stay on this computer.")
        if name == "Offline scan":
            self.offline.refresh()
        if name == "Activity":
            self.table.grab_focus()
            self.refresh()
        elif name == "Investigate":
            self.load_review(ident)

    def overview(self):
        page = box(True, 9)
        self.stack.add_named(scroll(page), "Overview")
        stage = box(gap=12)
        put(page, stage)
        self.hero, frame = card(True, 0, 0, "hero")
        stage.pack_start(self.hero, True, True, 0)
        put(frame, alloy.caption("PROTECTION"))
        details = box(True, 9, pad=13)
        frame.pack_start(details, True, True, 0)

        self.title_line = label("Checking protection…", wrap=True, role="heading")
        bezel = box(gap=0, role="bezel")
        screen = box(gap=10, role="screen")
        bezel.pack_start(screen, True, True, 0)
        emblem = alloy.portrait(124)
        put(screen, emblem)
        readout = box(True, 9)
        readout.set_valign(Gtk.Align.CENTER)
        readout.set_margin_top(9)
        readout.set_margin_bottom(9)
        readout.set_margin_end(14)
        screen.pack_start(readout, True, True, 0)
        self.sub = label(wrap=True)
        self.metrics = label(wrap=True, role="measure")
        self.metrics.set_no_show_all(True)
        self.signal = style(label("CHECKING…", role="measure", wrap=True), "signal")
        put(readout, self.signal, self.sub, self.metrics)
        self.hero_hint = label(wrap=True, role="muted")
        heading = box(gap=9)
        self.state_icon = style(Gtk.Image(pixel_size=25), "state")
        put(heading, self.state_icon)
        heading.pack_start(self.title_line, True, True, 0)
        put(details, heading)
        details.pack_start(bezel, True, True, 0)
        put(details, self.hero_hint)
        self.checklist = box(True, 6, role="checklist")
        self.checklist.set_no_show_all(True)
        self.first_step = label(wrap=True, role="smallhead")
        self.crisis_review = button("Review activity", self.show_results)
        self.crisis_recovery = button("Open offline scan", lambda *_: self.show_page("Offline scan"), True)
        self.crisis_dismiss = button("Dismiss false alarm…", self.dismiss_major_alert)
        for n, item in enumerate((self.first_step, self.crisis_review, self.crisis_recovery), 1):
            row = box(gap=10)
            put(row, label(f"{n:02d}", role="number"))
            row.pack_start(item, True, True, 0)
            row.show_all()
            put(self.checklist, row)
        self.crisis_dismiss_row = box(gap=10)
        self.crisis_dismiss_row.set_no_show_all(True)
        put(self.crisis_dismiss_row, label("04", role="number"))
        self.crisis_dismiss_row.pack_start(self.crisis_dismiss, True, True, 0)
        self.crisis_dismiss.show()
        put(self.checklist, self.crisis_dismiss_row)
        put(details, self.checklist)
        self.network_shortcut = button("Open Network", lambda *_: self.show_page("Network"), True)
        self.context_shortcut = button("Open details", self._open_context_shortcut)
        self.alert_shortcut = style(button("Review alerts", self.show_attention), "safe")
        self.watch = button("Start watching", self.toggle_watch)
        shortcuts = box(gap=8)
        put(details, shortcuts)
        for control in (self.network_shortcut, self.context_shortcut, self.alert_shortcut, self.watch):
            control.set_halign(Gtk.Align.START)
            control.set_no_show_all(True)
            put(shortcuts, control)

        panel, frame = card(True, 0, 0)
        put(stage, panel)
        put(frame, alloy.caption("SCAN OPTIONS"))
        actions = box(True, 6, pad=11)
        frame.pack_start(actions, True, True, 0)
        for title, description, icon, callback in (
            ("Quick scan", "Downloads, Desktop and ~/.local/bin if present.",
             "system-search", lambda *_: self.start("scan")),
            ("Scan a file…", "Check a file before opening it.", "text-x-generic", lambda *_: self.pick(False)),
            ("Scan a folder…", "Include files in subfolders.", "folder", lambda *_: self.pick(True)),
        ):
            action = style(Gtk.Button(), "scan")
            if not self.actions:
                style(action, "primary")
            heading = box(gap=8)
            put(heading, Gtk.Image.new_from_icon_name(icon+"-symbolic", Gtk.IconSize.BUTTON),
                label(title, role="smallhead"))
            action.add(heading)
            explanation = description + (" See Quick guide for custom folders." if title == "Quick scan" else "")
            action.set_tooltip_text(explanation)
            action.get_accessible().set_name(title)
            action.get_accessible().set_description(explanation)
            action.connect("clicked", callback)
            self.actions.append(action)
            hint = label(description, role="muted", wrap=True)
            hint.set_max_width_chars(28)
            put(actions, action, hint)
        offline = button("Offline scan…", lambda *_: self.show_page("Offline scan"))
        offline.set_tooltip_text("Restart into a read-only scan before Linux mounts your system drive.")
        actions.pack_end(offline, False, False, 0)

        strip = Gtk.Box(spacing=7, homogeneous=True)
        self.posture = {}
        for name in ("Files", "Bash", "Network", "Threat list", "Integrity", "Recovery"):
            chip = style(Gtk.Button(), "posture")
            words = box(True, 2)
            caption = label(name)
            value = label("Checking…", role="value")
            for item in (caption, value):
                item.set_xalign(.5)
                item.set_line_wrap(True)
            put(words, caption, value)
            chip.add(words)
            chip.connect("clicked", lambda _, n=name: self.open_posture(n))
            chip.get_accessible().set_name(name + " · Checking")
            strip.pack_start(chip, True, True, 0)
            self.posture[name] = chip, value
        put(page, strip)

        panel, frame = card(True, 0, 0)
        summary = self.activity_row = box(gap=12, pad=11)
        self.scan_progress_box = box(True, 6, pad=11)
        self.scan_progress_box.set_no_show_all(True)
        self.scan_progress_label = label("Preparing scan…", role="smallhead", wrap=True)
        self.scan_progress = Gtk.ProgressBar()
        self.scan_progress.set_show_text(True)
        put(self.scan_progress_box, self.scan_progress_label, self.scan_progress)
        self.scan_progress_label.show()
        self.scan_progress.show()
        self.scan_report = box(gap=12, pad=11)
        self.scan_report.set_no_show_all(True)
        self.scan_badge = label(role="tag")
        self.scan_badge.set_valign(Gtk.Align.START)
        self.scan_count = label(role="smallhead", wrap=True)
        self.scan_hint = label(wrap=True, role="muted")
        findings = box(True, 4)
        put(findings, self.scan_count, self.scan_hint)
        put(self.scan_report, self.scan_badge)
        self.scan_report.pack_start(findings, True, True, 0)
        self.scan_badge.show()
        findings.show_all()
        put(frame, alloy.caption("ACTIVITY"), self.scan_progress_box, self.scan_report, summary)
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

    def show_signal(self, state):
        symbol, description, icon = SIGNALS[state]
        for widget in (self.signal, self.lamp):
            for role in SIGNALS:
                set_class(widget, role, role == state)
            widget.get_accessible().set_name(description)
        self.signal.set_text(symbol + "  " + description.upper())
        self.lamp.set_text(symbol)
        self.lamp.set_tooltip_text(description + " · " + self.title_line.get_text())
        self.state_icon.set_from_icon_name(icon, Gtk.IconSize.DIALOG)
        for role in ("calm", "caution", "critical"):
            set_class(self.hero, role, role == {"attention": "caution", "critical": "critical"}.get(state, "calm"))

    def _open_context_shortcut(self, *_):
        target = getattr(self, "_context_target", "Advanced") or "Advanced"
        self.show_page(target)
        if target == "Advanced" and hasattr(self, "coverage"):
            self.coverage.set_expanded(True)

    def open_posture(self, name):
        if name == "Network":
            self.show_page("Network")
        elif name == "Recovery":
            self.show_page("Offline scan")
        elif name == "Bash":
            self.show_page("Protection")
            self.options["bash_inspector"].grab_focus()
            self.settings_views["Protection"].get_vadjustment().set_value(0)
        elif name == "Files" and self.watch.get_visible():
            self.watch.grab_focus()
            if not self.job:
                self.result.set_text(self.posture[name][0].get_tooltip_text())
        else:
            self.show_page("Advanced")
            self.coverage.set_expanded(True)
            self.coverage.grab_focus()
            self.settings_views["Advanced"].get_vadjustment().set_value(0)
            if not self.job:
                self.result.set_text(self.posture[name][0].get_tooltip_text())

    def chip(self, name, value, help_text, role=None):
        button, readout = self.posture[name]
        status_tag(readout, value, role)
        button.set_tooltip_text(help_text)
        button.get_accessible().set_name(f"{name} · {value}")
        button.get_accessible().set_description(help_text)

    def network_readout(self, data):
        """Keep the Overview and Advanced readouts consistent with Network."""
        net = data.get("unified") if data.get("active") else None
        if (self.network_mode in ("safe", "unavailable") or (isinstance(net, dict) and net.get("partial"))
                or core_alerts.defense_gap(net, "wall")):
            return "Check", "caution"
        if isinstance(net, dict) and self.network_mode in ("lsm", "cgroup", "firewall"):
            if self.network_profile == "off":
                return "No profile", None
            if self.network_profile == "shadow":
                return "Preview", "caution"
            if net.get("pending"):
                return "Temporary", "caution"
            if self.network_profile in self.network_choices:
                return self.network_choices[self.network_profile][0], "safe"
        return ("No report" if self.nav["Network"].get_visible() else "Optional"), None

    def update_posture(self, data, boot):
        live = data["active"] and data.get("phase") == "Monitoring" and not data.get("report_incomplete")
        if not data["active"]:
            self.chip("Files", "Manual", "Only files you choose are scanned. Check Overview for scan options.")
        elif not live:
            self.chip("Files", "Check", "Background checks haven’t reported that they’re ready.", "caution")
        elif not data.get("folders"):
            self.chip("Files", "No report", "The monitor hasn’t reported any watched folders.", "caution")
        elif data.get("on_demand") or not data.get("engine") or data.get("coverage_errors") or data.get("xdg_changed"):
            self.chip("Files", "Limited", "Some background checks are limited. Review the monitored folders.", "caution")
        else:
            self.chip("Files", "Watching", "Watching selected folders only. See the folders in Advanced.", "safe")
        if not self.saved_settings:
            self.chip("Bash", "Check", preferences.MISMATCH, "caution")
        elif not self.saved_settings["bash_inspector"]:
            self.chip("Bash", "Off", "Clipboard checks are opt-in. Turn them on in Protection.")
        elif self.gnome_active or self.inspector:
            limited = bool(self.inspector and self.inspector.window)
            self.chip("Bash", "In app" if limited else "Active", self.inspector_info(),
                      "caution" if limited else "safe")
        else:
            self.chip("Bash", "Enabled", "Enabled in Protection. Copy ls -la to check that the drawer opens.")
        value, role = self.network_readout(data)
        self.chip("Network", value, self.network_detail.get_text(), role)
        if not live or not data.get("engine"):
            self.chip("Threat list", "Unknown", "No live scanner report. Check the threat list before relying on a scan.")
        elif current_definitions(data.get("db_time")):
            self.chip("Threat list", "Current", "The reported list is within the 72-hour age limit.", "safe")
        else:
            self.chip("Threat list", "Check date", "The list is stale or its date is invalid. Check FreshClam.", "caution")
        valid = data.get("audit", {}).get("valid")
        if valid is False or boot == "alert":
            self.chip("Integrity", "Failed", "Activity history or the startup check failed. Review the recovery steps.", "danger")
        elif live and valid is True and boot != "pending":
            self.chip("Integrity", "Verified", "The monitor verified activity history. See Advanced for boot guard status.", "safe")
        else:
            self.chip("Integrity", "Unknown", "No current verification of activity history. See Advanced for details.")
        if "Recovery" in self.posture:
            rescue = data.get("rescue_status")
            if isinstance(rescue, tuple) and len(rescue) == 3:
                self.chip("Recovery", rescue[0], rescue[2], rescue[1])
            elif HOME_ONLY:
                self.chip("Recovery", "N/A", "Offline host boot scans are unavailable in the SteamOS sandbox.")
            else:
                self.chip("Recovery", "Check", "Open Offline scan to check Debian Live Rescue readiness.")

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
            ("How do I get help?", "Select a finding in Activity, choose Export… and pick a private folder. "
             "Check the report for sensitive details before sharing. Choose Investigate to review related events.",
             "Open Activity", self.show_results),
            ("Is the scanner working?", "A test checks the scanner using harmless examples. It won’t scan your folders. "
             "No scan can rule out every threat. Keep your system updated and back up important files.",
             "Test scanner", lambda *_: self.start("self-test")),
            ("Can I change the look or mute a sound?", "Open Appearance to choose a theme or picture. "
             "In Sound effects, pick an event and choose Silent for just that event. "
             "Your choices save immediately. Visual warnings stay on.",
             "Open Appearance", lambda *_: self.show_page("Appearance")),
        ):
            panel, body = card(True, 7)
            control = button(action, handler)
            control.set_halign(Gtk.Align.START)
            put(body, label(title, role="smallhead"), label(advice, wrap=True), control)
            put(page, panel)
            if action == "Test scanner":
                self.actions.append(control)

    def background(self, fn, *, complete=None):
        if self.busy:
            self.result.set_text("Wait for the current task to finish, then try again.")
            return
        self.busy = True
        alloy.activity(self.spinner, True)

        def finish(value=None, error=None):
            self.busy = False
            if not self.closed:
                if not self.job:
                    alloy.activity(self.spinner, False)
                if error:
                    self.result.set_text(error)
                elif complete is not None:
                    complete(value)
                else:
                    self.result.set_text(value)
                self.refresh()
            return False

        def work():
            try:
                value = fn()
            except Exception as exc:
                GLib.idle_add(finish, None, "Operation failed. " + safe(exc))
            else:
                GLib.idle_add(finish, value)

        try:
            threading.Thread(target=work, daemon=False).start()
        except (OSError, RuntimeError):
            self.saving_settings = False
            self.settings_changed()
            finish(error="Couldn’t start the task. Wait for other tasks to finish, then try again.")

    def refresh(self, *_):
        if self.closed or self.loading:
            return True
        self.loading = True
        flags = self.safe_list.get_active(), self.limits.get_active()
        attention_only = self.needs_attention.get_active()
        # Building all 250 decision records takes hundreds of SQL calls. Skip that
        # work while the table is hidden, after populating the initial snapshot.
        load_rows = self.records is None or self.stack.get_visible_child_name() == "Activity"

        def work():
            if self.closed:
                return
            try:
                import web_reputation
                d = events.display_status()
                d["managed"] = guard.managed_status(d)
                d["web_summary"] = web_reputation.summary(managed=d["managed"] is not None)
                d["rescue_status"] = probe_rescue_status()
                if self.closed:
                    return
                match_since = d.get("started", 0) if d.get("counts", {}).get("match") else None
                d["attention_counts"], history, latest, hit = _read_dashboard_log(
                    self.log,
                    limit=250,
                    flags=flags,
                    load_rows=load_rows,
                    attention_only=attention_only,
                    match_since=match_since,
                )
                health = guard.health() if HERE == Path("/usr/lib/hearthav") else None
                state = guard.readiness(health) if health is not None else "portable"
                d["verifier_status"] = audit.verifier_status(d, health) if health is not None else None
                d["volume_policy"] = audit.downloads_policy()
                d["input_gate"] = (health or {}).get("interpreter_gate", {})
                shield = guard.shield_status() if HERE == Path("/usr/lib/hearthav") else None
                if not self.closed:
                    GLib.idle_add(self.apply_status, flags, history, latest, d, state, hit, shield, attention_only)
            except sqlite3.ProgrammingError:
                if not self.closed:
                    GLib.idle_add(self.refresh_failed, "Activity database closed unexpectedly.")
            except Exception as exc:
                if not self.closed:
                    GLib.idle_add(self.refresh_failed, safe(exc))

        try:
            threading.Thread(target=work, daemon=True).start()
        except (OSError, RuntimeError):
            self.loading = False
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
            for tag in self.coverage_tags.values():
                status_tag(tag, "No report")
            for field in (self.scope, self.engine_info, self.shield_info, self.traps_info, self.model_info,
                          self.audit_info, self.probes, *self.defense_details.values()):
                field.set_text("No current report.")
            self.title_line.set_text("Status unavailable")
            self.show_signal("attention")
            self.alert_shortcut.hide()
            self.checklist.hide()
            self.hero_hint.show()
            self.alert_count.hide()
            for name in self.posture:
                self.chip(name, "Unknown", "HearthAV could not refresh the status.", "caution")
            self.result.set_text(msg)
        return False

    def coverage_status(self, data, boot, shield, major):
        """Use the live report, not a saved preference, to claim a check is active."""
        running = data["active"] and data.get("phase") == "Monitoring" and not data.get("report_incomplete")
        engine = running and data.get("engine")
        checks = data.get("protections", {})
        valid = data.get("audit", {}).get("valid")
        for tag in self.coverage_tags.values():
            status_tag(tag, "No report")

        def tag(name, value, role=None):
            status_tag(self.coverage_tags[name], value, role)

        if engine:
            if current_definitions(data.get("db_time")):
                tag("engine", "Current", "safe")
            else:
                tag("engine", "Check date", "caution")
        elif running and data.get("on_demand"):
            tag("engine", "On demand", "caution")
        if valid is False or boot == "alert":
            tag("integrity", "Failed", "danger")
        elif boot == "pending":
            tag("integrity", "Starting", "caution")
        elif valid is True and running:
            tag("integrity", "Verified", "safe")
        if running:
            if data.get("coverage_errors") or data.get("xdg_changed") or data.get("browser", {}).get("gaps"):
                tag("folders", "Check coverage", "caution")
            elif data.get("folders"):
                tag("folders", "Watching", "safe")
            models = data.get("baseline", {})
            if data.get("learning_paused"):
                tag("learning", "Paused", "caution")
            elif not checks.get("learn"):
                tag("learning", "Off")
            elif models:
                ready = all(m["ready"] for m in models.values())
                tag("learning", "Ready" if ready else "Learning", "safe" if ready else None)
            if checks.get("watch_processes"):
                tag("apps", "Watching", "safe")
            else:
                tag("apps", "Off")
        if major:
            tag("traps", "Alert", "danger")
        elif guard.intrusion_trap_gap(data):
            tag("traps", "Incomplete", "caution")
        elif running and guard.intrusion_trap_gap(data) is False:
            tag("traps", "Active", "safe")
        barrier = (shield or {}).get("state")
        if (barrier in ("stale", "degraded") or data.get("volume_policy") == "unavailable"
                or data.get("kernel_alerts") == "unavailable" or data.get("kernel_denials") == "unavailable"
                or data.get("input_gate", {}).get("state") in ("degraded", "unconfirmed")):
            tag("kernel", "Check coverage", "caution")
        elif barrier == "active":
            tag("kernel", "Barrier active", "safe")
        elif data.get("volume_policy") == "ready":
            tag("kernel", "Noexec mount", "safe")
        elif barrier == "off":
            tag("kernel", "Barrier off")
        tag("network", *self.network_readout(data))
        net = data.get("unified") if data.get("active") and not data.get("report_incomplete") else None
        for key, detail in self.defense_details.items():
            detail.set_text(core_alerts.defense_detail(net, key))
            if isinstance(net, dict) and isinstance(net.get(key), dict):
                if core_alerts.defense_gap(net, key):
                    tag(key, "Check coverage", "caution")
                else:
                    tag(key, core_alerts.defense_summary(net, key))

    def apply_status(self, flags, rows, latest, d, boot, hit, shield=None, attention_only=False):
        self.loading = False
        if self.closed:
            return False
        if (flags != (self.safe_list.get_active(), self.limits.get_active()) or
                attention_only != (self.needs_attention.get_active() is True) or
                (rows is None and self.stack.get_visible_child_name() == "Activity")):
            self.refresh()
            return False
        show_safe = flags[0]
        if (not show_safe and not attention_only and rows is not None
                and self.stack.get_visible_child_name() == "Activity"):
            self.scan_attention = False
            self.review_scan.hide()
        self.managed = d.get("managed") is not None
        self._last_status_data = d
        decoy = d.get("deception")
        ack_fn = getattr(self, "_deception_acknowledged", None)
        decoy_ack = callable(ack_fn) and ack_fn(d, decoy) is True
        view = desktop_status.select_dashboard_status(
            d,
            boot,
            hit,
            shield,
            system_app=SYSTEM_APP,
            guided_app=GUIDED_APP,
            home_only=HOME_ONLY,
            has_watcher=self.watcher is not None,
            stopping=bool(self.stopping),
            watcher_pid=self.watcher.pid if self.watcher is not None else None,
            zone_warning_visible=bool(self.zone_warning.get_visible()),
            network_profile=self.network_profile,
            scan_attention=bool(self.scan_attention),
            decoy_acknowledged=decoy_ack,
        )
        self.update_alert_count(view.pending, view.urgent, show_safe, attention_only)
        self.allow.set_label("Undo safe…" if show_safe else "Mark safe…")
        self.network_status(d)
        self.update_posture(d, boot)
        self.kernel_summary.set_text(core_alerts.coverage_summary(d))
        counts = d.get("counts", {})
        major = view.major_trap
        self.title_line.set_text(view.title)
        self.show_signal(view.severity)
        self.sub.set_text(view.scope)
        self.hero_hint.set_text(view.hero_hint)
        self.hero_hint.set_visible(not view.crisis)
        self.checklist.set_visible(view.crisis)
        if view.crisis:
            self.first_step.set_text(view.first_step)
            self.crisis_review.set_label(view.crisis_review_label)
            self.crisis_recovery.set_label(view.crisis_recovery_label)
            self.crisis_dismiss_row.set_visible(view.show_crisis_dismiss)
            if view.show_crisis_dismiss:
                self.crisis_dismiss_row.show_all()
        self.alert_shortcut.set_visible(view.show_alert_shortcut)
        self.watch.set_visible(view.watch_visible)
        if view.watching and not self.watch_ready and view.quiet:
            self.watch_ready = True
            voices.play("activate")
        if view.watching and self.result.get_text().startswith("Starting checks."):
            self.result.set_text("Keep this window open to watch for changes.")
        self.watch.set_sensitive(not self.stopping)
        self.watch.set_label("Stop watching" if self.watcher else "Start watching")
        self.network_shortcut.set_visible(view.show_network_shortcut)
        if hasattr(self, "context_shortcut"):
            self.context_shortcut.set_visible(view.show_context_shortcut)
            if view.show_context_shortcut and view.context_action is not None:
                self.context_shortcut.set_label(view.context_action[0])
                self._context_target = view.context_action[1]
        self.sidebar.set_text(view.sidebar_text)
        p = d.get("protections", {})
        folders_changed = bool(d.get("active") and d.get("xdg_changed"))
        volume = d.get("volume_policy")
        gate = d.get("input_gate", {})
        trap_gap = guard.intrusion_trap_gap(d)
        self.metrics.set_visible(bool(d["active"] and not d.get("report_incomplete")))
        apps = "Watching apps" if p.get("watch_processes") and d.get("phase") == "Monitoring" else "App checks off"
        self.metrics.set_text(f"{counts.get('checked', 0):,} files checked"
                              f"  ·  {d.get('pending', 0):,} waiting\n{apps}")
        self.activity_row.set_visible(bool(latest) or not self.scan_report.get_visible())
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
        self.coverage_status(d, boot, shield, major)
        self.engine_info.set_text(
            (f"ClamAV {safe(d['engine'])}   ·   {d['signatures']:,} signatures\nThreat list dated "
             f"{events.format_time(d['db_time'])}" if d.get("engine") and d["active"] else
             "No running engine report. Check for threat list updates before scanning.")
            + f"\n{counts.get('limit',0)} scan limits    ·    {counts.get('error',0)} errors"
            + ("\nCheck the date, internet connection and FreshClam updater."
               if d.get("engine") and not current_definitions(d.get("db_time")) else ""))
        self.scope.set_text(
            ("Folder locations changed. These are the earlier targets.\n" if folders_changed else "")
            + "File check targets    "
            + (", ".join(safe(path) for path in d.get("folders", [])) or "No report")
            + "\nBulk-change targets    "
            + (", ".join(safe(path) for path in d.get("bulk", [])) or "No report")
            + f"\n{d.get('startup',0)} startup entries"
            + f"\nBrowser extensions    {safe(browser.get('state', 'unknown'))}    ·    "
            + f"{browser.get('files',0)} files    ·    {browser.get('gaps',0)} coverage gaps"
            + ("\n"+d["web_summary"] if d.get("web_summary") else "")
            + ("\nLearning paused while activity reports are incomplete." if d.get("learning_paused") else "")
            + (f"\n{counts['unknown']:,} incomplete inspections. Review Activity before opening these files."
               if counts.get("unknown") else "")
        )
        models = d.get("baseline", {})
        descriptions = []
        if p.get("learn"):
            for kind, item in models.items():
                detail = "Ready" if item["ready"] else "Learning"
                factors = (item.get("last") or {}).get("factors", [])
                descriptions.append(
                    f"{kind.capitalize()} profile    {detail}    ·    {item['samples']:,} samples"
                    + ("    ·    Recent factors    " + ", ".join(factors) if factors else "")
                )
        imm = d.get("immune")
        if isinstance(imm, dict) and imm.get("active"):
            ml = imm.get("ml_sentinel")
            if isinstance(ml, dict):
                imm_mode = "Containment only" if imm.get("readonly_home") else "Active"
                frozen_txt = "    ·    Calibration frozen" if ml.get("frozen") else ""
                descriptions.append(
                    f"HearthImmune liquid sentinel    {imm_mode}    ·    "
                    f"{int(ml.get('nnz_weights', 0))} weights ({int(ml.get('model_bytes', 0))} B)    ·    "
                    f"{int(ml.get('total_ticks', 0)):,} ticks    ·    "
                    f"{float(ml.get('wakeup_skip_pct', 0.0)):.1f}% skipped{frozen_txt}"
                )
            else:
                descriptions.append("HearthImmune    Active")
        elif p.get("immune_heal"):
            descriptions.append(
                "HearthImmune    Enabled" if hearth_immune.available()
                else "HearthImmune    Helper unavailable"
            )
        self.model_info.set_text(
            "\n".join(descriptions) if descriptions else "Learning off or unavailable"
        )
        verified = d.get("audit", {}).get("valid")
        history = "verified" if verified is True else "failed" if verified is False else "unconfirmed"
        guard_state = "not installed" if boot == "portable" else boot
        self.audit_info.set_text(
            f"Activity history    {history}\nBoot guard    {guard_state}"
            + ("\nAsk your administrator to check protection before relying on it." if self.managed and
               (boot == "alert" or verified is False) else "")
            + ("\nGuard log for administrators\njournalctl -u hearthav-guard.service" if SYSTEM_APP else ""))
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
        self.traps_info.set_text("The monitor has not reported current trap coverage.")
        if d["active"] and isinstance(decoy, dict) and (decoy.get("active") or trap_gap or major):
            state = "MAJOR ALERT" if major else "Incomplete" if trap_gap else "Active"
            lines.append(f"Intrusion traps    {state}")
            self.traps_info.set_text(
                f"{decoy.get('managed_decoys', 0)} decoys    ·    "
                f"{decoy.get('armed_cold_files', 0)} dormant files    ·    "
                f"{decoy.get('active_listeners', 0)} local listeners"
            )
        if d.get("verifier_status") and p.get("auto_quarantine"):
            lines.append("Independent quarantine scanner    " + (
                "Warm" if d["active"] and d["verifier_status"] == "warm" else
                "Readiness unconfirmed. A new check can take several seconds."))
        self.shield_info.set_text("\n".join(lines))
        selection_filter = flags, attention_only
        if rows is not None and (rows != self.records or self.record_filter != selection_filter):
            self.record_filter = selection_filter
            self.records = rows
            self._apply_activity_filter()
        return False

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

    def _drain_watcher_stderr(self, proc):
        """Capture bounded diagnostic output from the foreground monitor."""
        lines = []
        total = 0
        try:
            with proc.stderr:
                for line in proc.stderr:
                    text = safe(line.strip())
                    if not text:
                        continue
                    total += len(text)
                    lines.append(text)
                    if total > 4096:
                        break
        except OSError:
            pass
        if lines:
            self.watcher_error = lines[-1][:220]

    def _start_user_service(self):
        """Restart the installed per-user systemd monitor when present."""
        env = _clean_env(include_home=True)
        try:
            subprocess.run(["/usr/bin/systemctl", "--user", "reset-failed", "hearthav-desktop.service"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           cwd="/", env=env, timeout=10, check=False)
            res = subprocess.run(["/usr/bin/systemctl", "--user", "start", "hearthav-desktop.service"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, errors="replace", cwd="/", env=env, timeout=15, check=False)
            ok = res.returncode == 0
            detail = safe((res.stderr or res.stdout or "").strip())[:200]
        except (OSError, subprocess.SubprocessError) as exc:
            ok, detail = False, safe(exc)
        GLib.idle_add(self._user_service_started, ok, detail)

    def _user_service_started(self, ok, detail):
        self.watcher_starting_service = False
        if self.closed:
            return False
        if ok:
            self.result.set_text("Starting background protection service…")
            self.refresh()
        else:
            self._launch_foreground_watcher(fallback_note=detail)
        return False

    def _launch_foreground_watcher(self, fallback_note=""):
        self.watcher_error = ""
        cmd = [str(HERE / "hearthav"), "monitor"]
        if not os.access(HERE / "hearthav", os.X_OK):
            cmd = ["/usr/bin/python3", "-IB", str(HERE / "hearthav"), "monitor"]
        try:
            self.watcher = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, text=True, errors="replace",
                cwd="/", env=_clean_env(include_home=True),
            )
        except OSError as exc:
            self.watch.set_sensitive(True)
            self.result.set_text("Couldn’t start background checks. " + safe(exc))
            return
        try:
            threading.Thread(target=self._drain_watcher_stderr, args=(self.watcher,), daemon=True).start()
        except (OSError, RuntimeError):
            with self.watcher.stderr:
                pass
        self.watch.set_sensitive(True)
        self.watch.set_label("Stop watching")
        self.result.set_text("Starting checks. Keep this window open to watch for changes.")
        GLib.timeout_add(500, self.check_watcher)
        self.refresh()

    def toggle_watch(self, *_):
        if self.watcher:
            self.stopping = True
            self.watcher.terminate()
            self.watch.set_sensitive(False)
            self.result.set_text("Stopping background checks…")
            return
        if self.watcher_starting_service or SYSTEM_APP or HOME_ONLY or Path("/usr/lib/hearthav").exists():
            return
        unit = Path.home() / ".config/systemd/user/hearthav-desktop.service"
        if GUIDED_APP and unit.is_file() and Path("/usr/bin/systemctl").is_file():
            self.watcher_starting_service = True
            self.watch.set_sensitive(False)
            self.result.set_text("Starting background protection service…")
            try:
                threading.Thread(target=self._start_user_service, daemon=True).start()
            except (OSError, RuntimeError):
                self.watcher_starting_service = False
                self.watch.set_sensitive(True)
                self.result.set_text("Couldn’t start background protection service. Try again in a moment.")
            return
        self._launch_foreground_watcher()

    def check_watcher(self):
        if self.closed:
            return False
        if self.watcher is None:
            return False
        if self.watcher.poll() is None:
            return True
        detail = self.watcher_error.removeprefix("HearthAV · ").strip()
        already_active = (not self.stopping) and ("already active" in detail.lower())
        if self.stopping:
            self.result.set_text("Background checks stopped.")
        elif already_active:
            self.result.set_text("Background checks are already active.")
        elif detail:
            self.result.set_text("Background checks stopped: " + detail)
        else:
            self.result.set_text("Background checks stopped unexpectedly. Check Activity and try Test scanner in Quick guide.")
        if not already_active and (self.watch_ready or not self.stopping):
            voices.play("deactivate" if self.stopping else "protection-lost")
        self.watch_ready = False
        self.watcher = None
        self.watcher_error = ""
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
        self.scan_report.hide()
        self.activity_row.show()
        self.scan_attention = False
        initial_msg = ("Testing the scanner with harmless files…" if self.testing else
                       "Scanning your home can trigger file traps. Check Activity for separate alerts." if self.home_scan else
                       "Getting the scanner ready. The first scan may take a minute…")
        self.result.set_text(initial_msg)
        self.update_scan_progress(5 if not self.testing else 20, "Running scanner self-test…" if self.testing else "Loading threat list…")
        for action in self.actions:
            action.set_sensitive(False)
        self.cancel.set_label("Stop test" if self.testing else "Stop scan")
        self.cancel.show()

    def update_scan_progress(self, percent, detail=""):
        if self.closed:
            return False
        self.scan_progress_box.show()
        if detail:
            self.scan_progress_label.set_text(detail)
        if percent is None:
            for bar in (self.scan_progress, self.footer_progress):
                bar.set_text("Scanning…")
                alloy.activity(bar, True)
        else:
            clamped = max(0, min(100, int(percent)))
            for bar in (self.scan_progress, self.footer_progress):
                alloy.activity(bar, False)
                bar.set_fraction(clamped / 100.0)
                bar.set_text(f"{clamped}%")
        # Stopping the pulse hides no-show-all widgets. Keep progress in the
        # footer when the user leaves Overview to change appearance mid-scan.
        self.footer_progress.show()
        return False

    def read(self, job):
        last = ""
        warning_seen = gap_seen = False
        code = 2
        try:
            with job.stdout:
                for line in job.stdout:
                    # A worker or history failure can leave a diagnostic instead
                    # of a summary. Keep evidence flags without collecting paths.
                    if line.startswith(("[MATCH] ", "[REVIEW] ")):
                        warning_seen = True
                    elif line.startswith(("[ERROR] ", "[LIMIT] ")):
                        gap_seen = True
                    text = safe(line.strip())[:240]
                    if not text:
                        continue
                    if text.startswith("Progress: "):
                        body = text[len("Progress: "):]
                        match = re.match(r"([0-9]{1,3})%\s*·\s*(.*)", body)
                        if match:
                            pct, detail = int(match.group(1)), match.group(2)
                            GLib.idle_add(self.update_scan_progress, pct, detail)
                            GLib.idle_add(self.result.set_text, f"{pct}% · {detail}")
                        else:
                            detail = body.removeprefix("… · ").strip()
                            GLib.idle_add(self.update_scan_progress, None, detail)
                            GLib.idle_add(self.result.set_text, detail)
                        continue
                    last = text
                    if last.startswith("Checked ") and last.endswith("…"):
                        GLib.idle_add(self.update_scan_progress, None, last)
                        GLib.idle_add(self.result.set_text, last)
        except Exception as exc:
            if not last:
                last = safe(exc)[:240]
            gap_seen = True
        finally:
            try:
                code = job.wait()
            except Exception as exc:
                if not last:
                    last = safe(exc)[:240]
                code = 2
            GLib.idle_add(self.done, code, last, warning_seen, gap_seen)

    def done(self, code, last, warning_seen=False, gap_seen=False):
        if self.closed:
            return False
        self.job = None
        self.cancel.hide()
        for bar in (self.scan_progress, self.footer_progress):
            alloy.activity(bar, False)
        self.scan_progress_box.hide()
        self.footer_progress.hide()
        if not self.busy:
            alloy.activity(self.spinner, False)
        for action in self.actions:
            action.set_sensitive(True)
        self.result.set_tooltip_text(last)
        show_results = False
        fact, details = scan_facts(last)
        hit = bool(re.search(r"Threats:\s*[1-9][0-9]*|[1-9][0-9]* signature hits", last))
        warning = warning_seen or hit or bool(re.search(r"Needs review:\s*[1-9][0-9]*|[1-9][0-9]* heuristic flags", last))
        sampled = bool(re.search(r"Sampled \(size/archive budget\):\s*[1-9][0-9]*", last))
        self.scan_report.hide()
        if code < 0:
            message = "Test stopped." if self.testing else "Scan stopped. Some files may still need checking."
        elif code == 2 and last == "HearthAV · " + LOW_SCAN_MEMORY:
            message = LOW_SCAN_MEMORY
        elif self.testing:
            message = ("Test passed. The scanner recognized the harmless examples." if code == 0 else
                       "Scanner test failed. Check for updates and run setup again before relying on scans.")
        elif code == 0:
            message = (fact + ". " if fact else "")
            if sampled:
                message += "No threats found (some large files or archives were sampled within size limits)."
            elif self.home_scan:
                show_results = True
                message += "No new file warnings. Home scans can trigger traps. Check separate alerts."
            else:
                message += "No threats found for the files checked. Keep your system and backups up to date."
        elif code == 1:
            show_results = True
            message = "Something needs review. Keep flagged files closed and check Activity."
        elif last == "No regular files inspected.":
            message = "No files checked. Choose a file or folder that contains files you can read."
        elif code == 2 and last.startswith("Checked "):
            show_results = True
            if warning:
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
        if not self.testing and code in (0, 1, 2) and fact:
            if code == 0:
                title, tone = "No threats found", "safe"
                if sampled:
                    hint = "Large files or deep archives were sampled within normal size limits. Keep your system and backups up to date."
                elif self.home_scan:
                    hint = "Home scans can trigger traps. Review separate alerts in Activity."
                else:
                    hint = "Only selected files were checked. Keep your system and backups up to date."
                if not sampled:
                    details.append("No new warnings")
            else:
                title, tone = ("Scan incomplete" if code == 2 else "Review scan"), ("danger" if hit else "caution")
                hint = ("Keep flagged files closed. Review the findings in Activity." if warning or code == 1 else
                        "Check the reasons in Activity, then retry the missed checks.")
                if code == 2 and warning:
                    hint += " Retry any missed checks."
            status_tag(self.scan_badge, title, tone)
            self.scan_count.set_text("  ·  ".join([fact, *details]))
            self.scan_hint.set_text(hint)
            self.scan_report.show()
        if code < 0:
            cue = "scan-stopped"
        elif self.testing:
            cue = "test-failed" if code else "setup-ready"
        elif not code:
            cue = "scan-finished"
        elif hit:
            cue = "match"
        else:
            cue = "review" if code == 1 else "incomplete"
        if not (SYSTEM_APP and show_results and cue in ("match", "review")):
            voices.play(cue)
        self.scan_attention = bool(code and show_results)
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
        if self.saving_settings:
            self.result.set_text("Wait for settings to finish saving before closing.")
            return True
        if self.dirty and not self.confirm(
                "Discard unsaved settings?", "Closing discards protection changes. Your theme and sounds are saved.",
                "Discard changes", tone="caution"):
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
        if hasattr(self, "_proc_cancel_scan"):
            self._proc_cancel_scan()
        if self.watcher:
            self.watcher.terminate()
        GLib.source_remove(self.timer)
        self.closed = True
        try:
            self.log.close()
        except (OSError, sqlite3.Error):
            pass
        if Gtk.main_level():
            Gtk.main_quit()


def run(*, activity=False, processes=False):
    GLib.set_prgname("hearthav")
    window = Window()
    # Gtk.Stack ignores a selection while the requested child is hidden.
    window.show_all()
    if processes:
        window.show_page("Processes")
    elif activity:
        window.show_page("Activity")
    Gtk.main()
