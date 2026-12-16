# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop view. Closing the window leaves the session monitor running."""
import html
import sqlite3
import subprocess
import threading
import time
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango
import events
import vault
import guard
from pathlib import Path
from scanner import HERE, STALE, safe


def label(text="", *, wrap=False):
    w = Gtk.Label(label=text, xalign=0)
    w.set_line_wrap(wrap)
    if wrap:
        w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(85)
    return w


def button(title, fn, primary=False):
    w = Gtk.Button.new_with_label(title)
    if primary:
        w.get_style_context().add_class("suggested-action")
    w.connect("clicked", fn)
    return w


class Window(Gtk.Window):
    def __init__(self):
        super().__init__(title="HearthAV")
        self.set_default_size(925, 670)
        self.set_icon_name("security-high")
        self.set_position(Gtk.WindowPosition.CENTER)
        self.log = events.Log()
        self.records = None
        self.job = None
        self.connect("destroy", self.shutdown)
        bar = Gtk.HeaderBar(title="HearthAV", show_close_button=True)
        bar.set_subtitle("Local antivirus for Linux")
        self.set_titlebar(bar)
        self.actions = [button("Self-test", lambda *_: self.start("self-test")),
                        button("Scan folder…", lambda *_: self.pick(True)),
                        button("Scan file…", lambda *_: self.pick(False), True)]
        bar.pack_start(self.actions[0])
        bar.pack_end(self.actions[2])
        bar.pack_end(self.actions[1])
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, border_width=22)
        self.add(box)
        top = Gtk.Box(spacing=18)
        box.pack_start(top, False, False, 0)
        self.icon = Gtk.Image()
        self.icon.set_pixel_size(44)
        top.pack_start(self.icon, False, False, 0)
        values = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        top.pack_start(values, True, True, 0)
        self.title_line, self.sub, self.counts = label(), label(wrap=True), label(wrap=True)
        for w in (self.title_line, self.sub, self.counts):
            values.pack_start(w, False, False, 0)
        expander = Gtk.Expander(label="What is monitored?")
        self.scope = label(wrap=True)
        self.scope.set_margin_top(8)
        expander.add(self.scope)
        box.pack_start(expander, False, False, 0)
        box.pack_start(Gtk.Separator(), False, False, 0)
        hdr = Gtk.Box(spacing=8)
        self.activity = label()
        hdr.pack_start(self.activity, True, True, 0)
        self.safe_list = Gtk.ToggleButton.new_with_label("Safe list")
        self.safe_list.connect("toggled", self.refresh)
        self.allow = button("Mark safe…", self.decide)
        self.allow.set_sensitive(False)
        self.limits = Gtk.CheckButton.new_with_label("Include scan limits")
        self.limits.connect("toggled", self.refresh)
        self.isolate = button("Quarantine…", self.quarantine)
        self.isolate.set_sensitive(False)
        hdr.pack_end(button("Restore…", self.restore), False, False, 0)
        hdr.pack_end(self.isolate, False, False, 0)
        hdr.pack_end(self.allow, False, False, 0)
        hdr.pack_end(self.safe_list, False, False, 0)
        hdr.pack_end(self.limits, False, False, 8)
        box.pack_start(hdr, False, False, 0)
        self.rows = Gtk.ListStore(str, str, str)
        self.table = Gtk.TreeView(model=self.rows)
        for idx, heading in enumerate(("Time", "Type", "Finding")):
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 7)
            if idx == 2:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            col = Gtk.TreeViewColumn(heading, cell, text=idx)
            col.set_expand(idx == 2)
            self.table.append_column(col)
        self.table.get_selection().connect("changed", self.select)
        scroll = Gtk.ScrolledWindow()
        scroll.set_shadow_type(Gtk.ShadowType.IN)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_height(160)
        scroll.add(self.table)
        box.pack_start(scroll, True, True, 0)
        self.detail = label(wrap=True)
        self.detail.set_selectable(True)
        self.detail.set_lines(6)
        self.detail.set_ellipsize(Pango.EllipsizeMode.END)
        box.pack_start(self.detail, False, False, 0)
        bottom = Gtk.Box(spacing=10)
        self.spinner = Gtk.Spinner()
        self.result = label("Alert-only mode. Files stay in place unless you quarantine them.", wrap=True)
        bottom.pack_start(self.spinner, False, False, 0)
        bottom.pack_start(self.result, True, True, 0)
        self.cancel = button("Cancel scan", self.cancel_scan)
        self.cancel.set_no_show_all(True)
        bottom.pack_end(self.cancel, False, False, 0)
        box.pack_end(bottom, False, False, 0)
        self.refresh()
        self.timer = GLib.timeout_add_seconds(3, self.refresh)

    def refresh(self, *_):
        show_safe = self.safe_list.get_active()
        self.activity.set_markup("<b>Marked safe</b>" if show_safe else "<b>Recent activity</b>")
        self.allow.set_label("Undo safe…" if show_safe else "Mark safe…")
        self.limits.set_sensitive(not show_safe)
        rows = self.log.recent(-1 if show_safe else 250, self.limits.get_active(), raw_paths=True,
                               safe_only=show_safe, with_ids=True)
        d = events.status()
        counts = d.get("counts", {})
        title, icon = "Monitor inactive", "dialog-warning"
        if d["active"]:
            title, icon = d["phase"], "security-high"
            if not d.get("engine"):
                icon = "view-refresh"
            elif time.time()-d["db_time"] > STALE:
                title, icon = "Signature update overdue", "dialog-warning"
            elif d.get("coverage_errors"):
                title, icon = "Some folders could not be watched", "dialog-warning"
            elif counts.get("match") and self.log.open_matches(d.get("started", 0)):
                title, icon = "Review ClamAV detections", "dialog-warning"
            elif d["pending"] or d["enumerating"]:
                title = "Monitoring and scanning"
            else:
                title = "Monitor running"
        if d.get("audit", {}).get("valid") is False:
            title, icon = "Critical · Activity record damaged", "dialog-error"
        if HERE == Path("/usr/lib/hearthav"):
            boot = guard.readiness(guard.health())
            if boot == "alert":
                title, icon = "Critical · Check the HearthAV guard journal", "dialog-error"
            elif boot == "pending" and icon == "security-high":
                title, icon = "Checking startup services", "view-refresh"
        self.icon.set_from_icon_name(icon, Gtk.IconSize.DIALOG)
        self.title_line.set_markup(f'<span size="x-large" weight="bold">{html.escape(title)}</span>')
        if d.get("engine"):
            self.sub.set_text(f"ClamAV {d['engine']}   ·   {d['signatures']:,} signatures   ·   "
                              f"Database from {events.format_time(d['db_time'])}")
        else:
            self.sub.set_text("Waiting for the local scanner and its signature database.")
        self.counts.set_text(f"Session    {counts.get('checked',0):,} file checks   ·   "
                             f"{d.get('pending',0):,} pending   ·   {counts.get('limit',0)} limits   ·   "
                             f"{counts.get('error',0)} errors")
        self.scope.set_text("File scans   " + ", ".join(safe(p) for p in d.get("folders", [])) +
                            "\nBulk changes only   " + ", ".join(safe(p) for p in d.get("bulk", [])) +
                            f"\n{d.get('startup',0)} startup entries and {d.get('checked_processes',0)} "
                            "visible processes at the last check. Files may run before an alert appears.")
        if rows != self.records:
            previous = self.selected()
            self.rows.clear()
            self.records = rows
            index = 0
            for n, (at, kind, path, reason, sha, ident, decision) in enumerate(rows):
                if previous and previous[5] == ident:
                    index = n
                self.rows.append([events.format_time(at)[5:], kind.capitalize(), f"#{ident}  {reason}"])
            if rows:
                self.table.get_selection().select_path(index)
            else:
                self.detail.set_text("No detections marked safe." if show_safe else
                                     "No events in this view. Choose Safe list to review or undo decisions.")
        return True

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
                info = (f"Marked via {decision['actor'].upper()} on {events.format_time(decision['marked_at'])}"
                        f"   ·   Silenced repeats  {decision['suppressed_observations']}\n" + info)
            self.detail.set_text(f"#{ident}   {safe(path)}\n{reason}\n" +
                                 ("SHA-256  " + sha + "\n" if sha else "") + info)

    def decide(self, *_):
        row = self.selected()
        if not row:
            return
        _, kind, path, reason, sha, ident, decision = row
        if not decision["scope"]:
            return
        mark = not decision["marked_safe"]
        title = f"Mark detection #{ident} safe?" if mark else f"Undo safe decision #{ident}?"
        effect = decision["effect"] if mark else "This finding will return to activity and can alert again."
        if mark and kind == "match":
            effect += " ClamAV matched a signature. Verify the file independently before proceeding."
        msg = f"{effect}   •   {safe(path)}   •   {reason}" + (f"   •   SHA-256  {sha}" if sha else "")
        if not self.confirm(title, msg, "Mark safe" if mark else "Undo safe"):
            return
        try:
            self.log.decide(ident, decision["review_token"], mark)
            self.result.set_text(f"Moved #{ident} to Safe list. Choose Undo safe to reverse." if mark
                                 else f"Decision reversed for #{ident}.")
        except (ValueError, sqlite3.Error) as exc:
            self.result.set_text("Decision failed. " + safe(exc))
        self.refresh()

    def confirm(self, title, message, action):
        dialog = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                                   buttons=Gtk.ButtonsType.NONE, text=title)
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
        if self.confirm("Move this file to quarantine?",
                        f"{path}   ·   {reason}. This moves the file and removes execute permission. "
                        "It cannot stop a program already running.", "Quarantine"):
            try:
                code = vault.isolate(Path(path), sha)
                self.result.set_text("Quarantined. Restore ID  " + code)
                self.isolate.set_sensitive(False)
            except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
                self.result.set_text("Quarantine failed. " + safe(exc))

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
            if ok and self.confirm("Restore this file and its permissions?",
                                   info["path"] + "   ·   Restore only if you trust this file.", "Restore"):
                self.result.set_text("Restored  " + safe(vault.restore(key)))
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.result.set_text("Restore failed. " + safe(exc))

    def pick(self, folder):
        action = Gtk.FileChooserAction.SELECT_FOLDER if folder else Gtk.FileChooserAction.OPEN
        dialog = Gtk.FileChooserDialog(title="Choose a local scan target", transient_for=self, action=action)
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Scan", Gtk.ResponseType.OK)
        target = dialog.get_filename() if dialog.run() == Gtk.ResponseType.OK else None
        dialog.destroy()
        if target:
            self.start("scan", target)

    def start(self, *args):
        if self.job:
            return
        self.job = subprocess.Popen([str(HERE / "hearthav"), *args], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace")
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
        self.log.close()
        Gtk.main_quit()


def run():
    GLib.set_prgname("hearthav")
    window = Window()
    window.show_all()
    Gtk.main()
