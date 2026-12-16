# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop console. Heavy reads and scanning stay out of the GTK event loop."""
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, GdkPixbuf
import events
import guard
import preferences
import vault
from scanner import HERE, STALE, safe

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
#hearth .badge { color:#b24926; font-size:9pt; font-weight:bold; }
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
        "Pause one matching native download for five seconds, then resume it.",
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
            ("Protection", "security-high-symbolic"),
            ("Advanced", "preferences-system-symbolic"),
        ):
            nav = Gtk.Button()
            line = box(gap=12)
            glyph = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
            put(line, glyph, label(name))
            nav.add(line)
            nav.connect("clicked", lambda _, n=name: self.show_page(n))
            put(side, nav)
            self.nav[name] = nav
        self.sidebar = label("Local protection", wrap=True, role="muted")
        side.pack_end(label("HearthAV    3.0", role="muted"), False, False, 4)
        side.pack_end(self.sidebar, False, False, 4)
        self.actions = [
            button("Quick scan", lambda *_: self.start("scan"), True),
            button("Scan file…", lambda *_: self.pick(False)),
            button("Scan folder…", lambda *_: self.pick(True)),
            button("Self-test", lambda *_: self.start("self-test")),
        ]
        self.overview()
        self.activity_page()
        self.options = {}
        self.settings_page("Protection", OPTIONS[:7])
        self.settings_page("Advanced", OPTIONS[7:])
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

    def show_page(self, name):
        self.stack.set_visible_child_name(name)
        for key, b in self.nav.items():
            getattr(b.get_style_context(), "add_class" if key == name else "remove_class")("current")
        if name == "Activity":
            self.refresh()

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
        put(buttons, self.isolate, self.allow, button("Restore…", self.restore))
        put(inside, self.detail, buttons)
        put(page, panel)

    def settings_page(self, name, settings):
        page = box(True, 12)
        holder = box(True, 10)
        self.stack.add_named(holder, name)
        top = box()
        top.pack_start(label(name, role="heading"), True, True, 0)
        put(top, button("Save settings", self.save_settings, True))
        put(holder, top)
        holder.pack_start(scroll(page), True, True, 0)
        try:
            values = preferences.read()
        except (ValueError, OSError, RecursionError):
            values = preferences.DEFAULTS
            put(
                page,
                label(
                    "Settings file is invalid. Review preferences.json before making changes.", wrap=True
                ),
            )
        if name == "Advanced":
            self.scope = label(wrap=True, role="muted")
            self.model_info = label(wrap=True, role="muted")
            self.audit_info = label(wrap=True, role="muted")
            panel, body = card(True, 7)
            put(
                body,
                label("Coverage and learning", role="smallhead"),
                self.scope,
                self.model_info,
                self.audit_info,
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
                        "Optional for new signature detections in ~/Downloads during an installed desktop session. Pausing does not terminate an application.",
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
        changes = {
            k: preferences.CHOICES[k][w.get_active()] if k in preferences.CHOICES else w.get_active()
            for k, w in self.options.items()
        }
        if any(changes[k] for k in ("pause_process", "auto_quarantine")) and not self.confirm(
            "Allow automatic responses?",
            "Enabled actions can move files or briefly interrupt a matching "
            "download. Signature matches can be false positives. Restore files from Activity.",
            "Save settings",
        ):
            return
        self.background(
            lambda: (
                preferences.save(changes, self.log)
                and "Settings saved. The monitor will pick them up shortly."
            )
        )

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

        def work():
            try:
                d = events.status()
                history = self.log.recent(
                    250, flags[1], raw_paths=True, safe_only=flags[0], with_ids=True
                )
                latest = self.log.recent(1, False)
                state = (
                    guard.readiness(guard.health()) if HERE == Path("/usr/lib/hearthav") else "portable"
                )
                hit = (
                    self.log.open_matches(d.get("started", 0))
                    if d.get("counts", {}).get("match")
                    else False
                )
                GLib.idle_add(self.apply_status, flags, history, latest, d, state, hit)
            except Exception as exc:
                GLib.idle_add(self.refresh_failed, safe(exc))

        threading.Thread(target=work, daemon=True).start()
        return True

    def refresh_failed(self, msg):
        self.loading = False
        if not self.closed:
            self.title_line.set_text("Status unavailable")
            self.result.set_text(msg)
        return False

    def apply_status(self, flags, rows, latest, d, boot, hit):
        self.loading = False
        if self.closed:
            return False
        if flags != (self.safe_list.get_active(), self.limits.get_active()):
            self.refresh()
            return False
        show_safe = flags[0]
        self.activity.set_text("Safe list" if show_safe else "Activity")
        self.allow.set_label("Undo safe…" if show_safe else "Mark safe…")
        self.limits.set_sensitive(not show_safe)
        counts = d.get("counts", {})
        title = "Monitor inactive"
        quiet = False
        if d["active"]:
            if not d.get("engine"):
                title = "Loading protection…"
            elif time.time() - d["db_time"] > STALE:
                title = "Signature update overdue"
            elif d.get("coverage_errors") or d.get("profile_error") or d.get("config_error"):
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
        mode = "Energy saver" if d.get("power", {}).get("economy") else "Normal power"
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
        self.scope.set_text(
            "File checks    "
            + (", ".join(safe(path) for path in d.get("folders", [])) or "No report")
            + "\nBulk changes    "
            + (", ".join(safe(path) for path in d.get("bulk", [])) or "No report")
            + f"\n{d.get('startup',0)} startup entries    ·    {counts.get('limit',0)} scan limits    ·    {counts.get('error',0)} errors"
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
        self.learning.set_text(
            "    ·    ".join(x.split("samples")[0] + "samples" for x in descriptions)
            if p.get("learn") and d["active"]
            else "Check Advanced for coverage and learning status."
        )
        if rows != self.records:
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


def run():
    GLib.set_prgname("hearthav")
    window = Window()
    window.show_all()
    Gtk.main()
