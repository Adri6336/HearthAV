#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""HearthAV Rescue kiosk. This user owns neither the drives nor the scan workers."""
import json
import os
from pathlib import Path
import re
import sys
import threading

import gi
gi.require_version("GdkPixbuf", "2.0")
gi.require_version("Gdk", "3.0")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import alloy
import offline_report as reports
import voices
from gi.repository import Gtk, Gdk, GLib, Pango

EXTRA = b"""
#hearth .screen .meter {font:bold 17pt Monospace;}
#hearth progressbar trough, #hearth progressbar progress {min-height:12px;}
#hearth .session {font:bold 10pt Monospace;letter-spacing:1px;}
#hearth button.playing {background:#ffdebd;border-color:@hearth_copper;}
"""


def box(parent=None, vertical=False, gap=10, pad=0, role="", grow=False):
    b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
                spacing=gap, border_width=pad)
    if role:
        alloy.style(b, role)
    if parent:
        parent.pack_start(b, grow, True, 0)
    return b


def label(parent, text, role="", grow=False):
    item = alloy.keep_name(Gtk.Label(label=text, xalign=0))
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(72)
    if role:
        alloy.style(item, role)
    parent.pack_start(item, grow, True, 0)
    return item


def button(parent, text, action, primary=False):
    b = Gtk.Button(label=text)
    b.connect("clicked", lambda _: action())
    if primary:
        alloy.style(b, "primary")
    parent.add(b)
    return b


def send(action):
    print(action, flush=True)


class Rescue:
    def __init__(self):
        self.desktop = self.busy = self.saved = self.saving = False
        self.doc = None
        self.win = Gtk.Window(title="HearthAV Rescue")
        self.win.set_name("hearth")
        self.win.set_decorated(False)
        self.win.connect("delete-event", lambda *_: True)
        self.win.connect("key-press-event", self.shortcut)
        provider = Gtk.CssProvider()
        provider.load_from_data(alloy.STYLE + EXTRA)
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(screen, provider,
                                                     Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        layout = box(vertical=True, gap=0)
        self.win.add(layout)
        session = box(vertical=True, gap=3)
        self.mode = label(session, "INITIALIZING", "badge")
        alloy.style(self.mode, "session")
        self.mode.set_xalign(1)
        self.mode.set_line_wrap(False)
        label(session, "DEBIAN LIVE    /    AMD64", "edition").set_xalign(1)
        layout.add(alloy.header("Rescue", session))
        layout.add(alloy.rail())
        strip = box(layout, gap=10, pad=6, role="footer")
        self.telemetry_strip = label(
            strip,
            "THERMAL: CPU —   /   NVMe —   /   POWER: —   /   GOVERNOR: H10b_tri_domain_pid",
            "edition",
            grow=True,
        )
        self.telemetry_strip.set_line_wrap(False)
        display = self.win.get_display()
        monitor = display.get_monitor(0) if display is not None else None
        width = monitor.get_geometry().width if monitor is not None else 1280
        compact = width < 975
        mid = box(layout, gap=10 if compact else 18, pad=12 if compact else 18, grow=True)
        if width > 1150:
            mid.set_halign(Gtk.Align.CENTER)
            mid.set_size_request(1110, -1)
        rail = box(mid, True, gap=0, role="side")
        rail.set_size_request(156 if compact else 185, -1)
        rail.add(alloy.caption("CONTROL"))
        self.nav = []
        for i, name in enumerate(("Select drive", "Scan activity", "Report", "Sound", "Help")):
            b = button(rail, f"0{i+1}    {name}", lambda n=i: self.show(n))
            b.get_child().set_xalign(0)
            b.get_accessible().set_name(name)
            self.nav.append(b)
        box(rail, grow=True)
        rail.add(alloy.caption("POLICY" if compact else "SCAN POLICY"))
        label(rail, "Read-only target\nNetwork isolated\nTemporary session", "muted")
        self.stack = Gtk.Stack()
        self.stack.set_hhomogeneous(False)
        self.stack.set_vhomogeneous(False)
        mid.pack_start(self.stack, True, True, 0)
        self.choose(compact)
        self.activity()
        self.results()
        self.sound(compact)
        self.help()
        layout.add(alloy.rail())
        bottom = box(layout, role="footer")
        self.footer = label(bottom, "Starting Debian Live…", grow=True)
        if not compact:
            shortcuts = label(bottom, "F1 Help   /   F2 Scan   /   F3 Report", "edition")
            shortcuts.set_line_wrap(False)
        self.restart = button(bottom, "Restart…", lambda: self.leave("reboot"))
        self.power = button(bottom, "Shut down…", lambda: self.leave("poweroff"))
        self.win.fullscreen()
        self.win.show_all()
        self.show(0)
        self.controls()
        threading.Thread(target=self.listen, daemon=True).start()

    def shortcut(self, _, event):
        if event.keyval == Gdk.KEY_F1:
            self.show(4)
        elif event.keyval == Gdk.KEY_F2:
            self.show(1 if self.busy else 0)
            if not self.busy:
                self.start.grab_focus()
        elif event.keyval == Gdk.KEY_F3:
            self.show(2)
            if self.save.get_visible() and self.save.get_sensitive():
                self.save.grab_focus()
        else:
            return False
        return True

    def page(self, title):
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        outer = box(vertical=True, gap=0, role="panel")
        outer.add(alloy.caption(title))
        scroll.add(outer)
        self.stack.add_named(scroll, str(len(self.stack.get_children())))
        return outer

    def show(self, index):
        self.stack.set_visible_child_name(str(index))
        for i, b in enumerate(self.nav):
            context = b.get_style_context()
            (context.add_class if i == index else context.remove_class)("current")

    def choose(self, compact):
        page = self.page("01   VOLUME SELECTION")
        body = box(page, True, pad=10 if compact else 18, gap=8 if compact else 14)
        hero = box(box(body, role="bezel"), gap=14, role="screen", grow=True)
        hero.add(alloy.shield(108 if compact else 132))
        text = box(hero, True, pad=8 if compact else 12, gap=6 if compact else 10, grow=True)
        text.set_valign(Gtk.Align.CENTER)
        label(text, "Scan outside your OS", "heading")
        label(text, "Open one Linux volume read-only. Inspect files, review warnings and decide when to restart.")
        self.return_hint = alloy.style(label(text, "", "measure"), "glow")
        label(body, "Choose a partition", "smallhead")
        pick = box(body)
        self.combo = Gtk.ComboBoxText()
        self.combo.get_accessible().set_name("Choose a partition")
        pick.pack_start(self.combo, True, True, 0)
        self.combo.connect("changed", self.volume_changed)
        self.refresh = button(pick, "Refresh", lambda: send("refresh"))
        self.detail = label(body, "", "muted")
        self.lvm = Gtk.Expander(label="Advanced · LVM volume name")
        body.add(self.lvm)
        advanced = box(vertical=True, gap=6, pad=6)
        self.lvm.add(advanced)
        line = box(advanced)
        label(line, "Logical volume", grow=True)
        self.lv = Gtk.Entry(text="", max_length=127)
        self.lv.set_placeholder_text("Auto-detect (data/root, ubuntu-vg/ubuntu-lv, *-vg/root)")
        self.lv.get_accessible().set_name("Logical volume if using LVM")
        line.add(self.lv)
        label(advanced, "Leave blank to auto-detect the Linux root logical volume (Pop!_OS data/root, "
                        "Ubuntu ubuntu-vg/ubuntu-lv, Debian *-vg/root), or enter group/volume explicitly. "
                        "Plain ext4, btrfs, and xfs volumes ignore this field.", "muted")
        mode_row = box(body)
        label(mode_row, "Scan mode", "smallhead")
        self.scan_mode = Gtk.ComboBoxText()
        self.scan_mode.get_accessible().set_name("Scan mode")
        self.scan_mode.append("full", "Full Deep · Forensic-First + ClamAV-Last")
        self.scan_mode.append("quick", "Quick Forensic · Battery Saver")
        self.scan_mode.set_active(0)
        mode_row.pack_start(self.scan_mode, True, True, 0)
        actions = box(body)
        self.start = button(actions, "Start read-only scan", self.begin, True)
        button(actions, "How it works", lambda: self.show(4))
        self.disks = {}

    def activity(self):
        page = self.page("02   SCAN ACTIVITY")
        body = box(page, True, pad=20, gap=16)
        self.stage = label(body, "Ready when you are", "heading")
        self.note = label(body, "Choose a drive to begin.")
        self.bar = Gtk.ProgressBar()
        self.bar.set_show_text(True)
        self.bar.set_text("0%")
        body.add(self.bar)
        led = box(box(body, role="bezel"), role="screen", grow=True)
        led.set_homogeneous(True)
        self.meters = {}
        for key, name in (("submitted","FILES CHECKED"), ("bytes","GiB SEEN"), ("time","ELAPSED")):
            cell = box(led, True, gap=5, pad=12, grow=True)
            label(cell, name, "measure")
            self.meters[key] = alloy.style(label(cell, "—", "glow"), "meter")
        counts = box(body, gap=18)
        counts.set_homogeneous(True)
        for key, name in (("matches","Matches"), ("reviews","For review"), ("gaps","Gaps")):
            cell = box(counts, True, gap=3, grow=True)
            label(cell, name, "smallhead")
            self.meters[key] = label(cell, "—", "number")
        self.engine = label(body, "Definitions are bundled with this live image.", "muted")
        actions = box(body)
        self.stop = button(actions, "Stop scan", self.cancel)
        self.open = button(actions, "View report", lambda: self.show(2))

    def results(self):
        page = self.page("03   SESSION REPORT")
        body = box(page, True, pad=17, gap=12)
        self.title = label(body, "No report yet", "heading")
        self.summary = label(body, "Start a scan to see findings here.")
        self.facts = label(body, "", "muted")
        actions = box(body)
        self.save = button(actions, "Save for HearthAV", self.deliver, True)
        self.saved_text = label(actions, "", "muted", True)
        self.groups = Gtk.ComboBoxText()
        self.groups.get_accessible().set_name("Report category")
        self.groups.connect("changed", self.details)
        body.add(self.groups)
        self.findings = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                                     left_margin=10, right_margin=10, top_margin=8, bottom_margin=8)
        self.findings.get_accessible().set_name("Findings in the selected category")
        scroll = Gtk.ScrolledWindow()
        scroll.set_min_content_height(195)
        scroll.add(self.findings)
        body.add(scroll)
        self.boundary_notice = label(body, reports.FIRMWARE_BOUNDARY_NOTICE, "muted")

    def sound(self, compact):
        body = box(self.page("04   NOTIFICATIONS"), True, pad=10 if compact else 18, gap=8 if compact else 12)
        controls = box(body)
        label(controls, "First Light", "heading", grow=True)
        self.mute = Gtk.CheckButton(label="Silence all sounds")
        self.mute.set_active(voices.selected() == "off")
        controls.add(self.mute)
        self.scope = alloy.Scope()
        self.cue = "offline-ready"
        self.scope.view.connect("map", lambda *_: self.load_sample())
        self.scope.view.connect("unmap", lambda *_: self.playing(None))
        body.add(self.scope.view)
        self.family = label(body, "", "tag")
        self.family.set_halign(Gtk.Align.START)
        self.samples = box(body, True, gap=8)
        self.sample_buttons = {}
        self.playing_cue = None
        for row in (("offline-ready", "scan-start"), ("match", "review"), ("scan-finished", "report-saved")):
            buttons = box(self.samples, gap=8)
            buttons.set_homogeneous(True)
            for name in row:
                cue = button(buttons, "▶  "+voices.CUES[name], lambda n=name: self.preview(n))
                cue.get_accessible().set_name("Preview " + voices.CUES[name] + " · " + voices.family(name)[0])
                self.sample_buttons[name] = cue
        self.audio = label(body, "", "muted")
        label(body, "Original vocal synth cues for this session. Alerts also appear on screen.", "muted")
        self.mute_handler = self.mute.connect("toggled", self.toggle_mute)

    def load_sample(self):
        muted = self.mute.get_active()
        self.samples.set_sensitive(not muted)
        self.scope.load("off" if muted else "light", self.cue)
        family, tone = voices.family(self.cue)
        self.family.set_text(family)
        alloy.tone(self.family, tone)
        self.audio.set_text("Sounds muted." if muted else "Selected  ·  " + voices.CUES[self.cue])

    def toggle_mute(self, toggle):
        self.playing(None)
        try:
            voices.choose("off" if toggle.get_active() else "light")
        except (OSError, ValueError):
            with toggle.handler_block(self.mute_handler):
                toggle.set_active(voices.selected() == "off")
            self.load_sample()
            self.audio.set_text("Could not save the sound setting for this session.")
            return
        self.load_sample()

    def playing(self, name):
        self.playing_cue = name
        for key, cue in self.sample_buttons.items():
            context = cue.get_style_context()
            active = key == name
            (context.add_class if active else context.remove_class)("playing")
            cue.set_label(("■  " if active else "▶  ") + voices.CUES[key])
            cue.get_accessible().set_name(("Stop " if active else "Preview ") + voices.CUES[key]
                                          + " · " + voices.family(key)[0])

    def preview(self, name):
        if self.playing_cue == name:
            self.scope.stop()
            self.playing(None)
            self.audio.set_text("Stopped  ·  " + voices.CUES[name])
            return
        if self.cue != name:
            self.cue = name
            self.load_sample()
        self.playing(name)
        self.audio.set_text("Playing  ·  " + voices.CUES[name])

        def done(ok):
            self.playing(None)
            self.audio.set_text("Played  ·  "+voices.CUES[name] if ok else
                                "Playback unavailable. Check mute and the default audio device.")
        self.scope.play(done)

    def help(self):
        body = box(self.page("05   FIELD GUIDE"), True, pad=20, gap=12)
        label(body, "Using HearthAV Rescue", "heading")
        for name, desc in (
            ("Unlocking", "For LUKS, enter the disk passphrase in the isolated HearthAV unlock screen. "
             "Use a US keyboard layout. Characters stay hidden unless you toggle Show passphrase. Press Enter to submit."),
            ("Coverage", "Choose one ext4, btrfs, or xfs partition, plain or inside LUKS or simple single-disk linear LVM. "
             "Separate partitions, firmware and memory are outside this scan. Links are skipped. "
             "Review gaps for unreadable files, limits and dated definitions."),
            ("Firmware boundary", reports.FIRMWARE_BOUNDARY_NOTICE),
            ("Reading the report", "Matches deserve investigation. Reviews are indicators, not proof. "
             "Recognized files have matching hashes and indicators. No files are removed or repaired."),
            ("Returning", "When launched by HearthAV, save the latest report before restarting. "
             "The encrypted copy travels via the prepared EFI partition. "
             "USB results disappear when you leave. Remove the USB drive after shutdown.")):
            label(body, name, "smallhead")
            label(body, desc)

    def volume_changed(self, combo):
        kind = self.disks.get(combo.get_active_id())
        self.lvm.set_expanded(kind in ("crypto_LUKS", "LVM2_member"))
        self.controls()

    def controls(self):
        locked = self.busy or self.saved or self.saving
        path = self.combo.get_active_id()
        kind = self.disks.get(path)
        encrypted = kind == "crypto_LUKS"
        self.detail.set_text("An isolated HearthAV unlock screen will ask for your LUKS passphrase."
                             if encrypted else "Regular files only. Changes to the disk are blocked." if kind
                             else "No supported partition detected. Connect a Linux drive and refresh.")
        self.start.set_label("Unlock and scan" if encrypted else "Start read-only scan")
        self.start.set_sensitive(bool(kind) and not locked)
        self.lv.set_sensitive(kind in ("crypto_LUKS", "LVM2_member") and not locked)
        self.refresh.set_sensitive(not locked)
        self.combo.set_sensitive(not locked)
        self.power.set_sensitive(not self.busy and not self.saving)
        self.restart.set_sensitive(not self.busy and not self.saving)
        self.stop.set_sensitive(self.busy)
        self.open.set_sensitive(bool(self.doc))
        self.save.set_visible(self.desktop)
        self.save.set_sensitive(bool(self.doc) and not locked)
        self.groups.set_sensitive(bool(self.doc))
        mode_widget = getattr(self, "scan_mode", None)
        if mode_widget is not None:
            mode_widget.set_sensitive(not locked)

    def confirm(self, title, prompt, action):
        d = Gtk.MessageDialog(transient_for=self.win, modal=True, text=title, secondary_text=prompt)
        d.set_name("hearth")
        alloy.style(d, "dialog")
        d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, action, Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.CANCEL)
        answer = d.run()
        d.destroy()
        return answer == Gtk.ResponseType.OK

    def leave(self, action):
        name = "Restart" if action == "reboot" else "Shut down"
        warning = ("You will lose the unsaved session report." if self.doc and not self.saved
                   else "The saved report will appear in HearthAV on the next normal boot." if self.saved
                   else "The live session will end.")
        if self.confirm(name+" this computer?", warning, name):
            send(action)

    def deliver(self):
        self.saving = True
        self.controls()
        self.saved_text.set_text("Encrypting and saving…")
        send("save")

    def begin(self):
        if self.doc and not self.confirm("Replace the current report?", "Only the latest scan is kept.", "Replace"):
            return
        raw_lv = self.lv.get_text().strip() if self.lv.get_sensitive() else ""
        lv = raw_lv or "auto"
        if lv != "auto" and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,62}/[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,62}", lv):
            self.lvm.set_expanded(True)
            self.lv.grab_focus()
            self.footer.set_text("Enter the logical volume as group/volume, or leave blank to auto-detect.")
            return
        self.doc = None
        self.busy = True
        self.bar.set_fraction(0)
        self.bar.set_text("Preparing…")
        alloy.activity(self.bar, True)
        for heading in (self.title, self.stage):
            heading.get_style_context().remove_class("badge")
            alloy.tone(heading, None)
        self.title.set_text("Scan in progress")
        self.summary.set_text("Return to Scan activity for live counts.")
        self.facts.set_text("")
        self.groups.remove_all()
        self.findings.get_buffer().set_text("")
        for meter in self.meters.values():
            meter.set_text("—")
        self.stage.set_text("Checking drive")
        self.note.set_text("Verifying device identity and read-only access…")
        self.footer.set_text("Scanning   /   "+self.combo.get_active_id())
        self.controls()
        self.show(1)
        voices.play("scan-start")
        mode_widget = getattr(self, "scan_mode", None)
        mode = mode_widget.get_active_id() if mode_widget is not None else "full"
        if mode in ("quick", "full"):
            send("scan " + self.combo.get_active_id() + " " + lv + " " + mode)
        else:
            send("scan " + self.combo.get_active_id() + " " + lv)

    def cancel(self):
        send("stop")
        self.stage.set_text("Stopping safely")
        self.stop.set_sensitive(False)

    def listen(self):
        # On a slow framebuffer, the progress animation can keep GTK busy
        # indefinitely. Dispatch broker messages at normal event priority.
        for line in sys.stdin.buffer:
            GLib.idle_add(self.event, json.loads(line), priority=GLib.PRIORITY_DEFAULT)
        GLib.idle_add(Gtk.main_quit, priority=GLib.PRIORITY_DEFAULT)

    def event(self, data):
        event = data["event"]
        if event == "drives":
            self.desktop = data["desktop"]
            self.mode.set_text("HEARTHAV   /   ONE BOOT" if self.desktop else "USB   /   LIVE SESSION")
            self.return_hint.set_text("ENCRYPTED REPORT RETURN" if self.desktop else "IN-MEMORY REPORT")
            self.combo.remove_all()
            self.disks = {}
            kinds = {"ext4": "Linux ext4", "btrfs": "Linux Btrfs", "xfs": "Linux XFS",
                     "crypto_LUKS": "Encrypted LUKS", "LVM2_member": "LVM"}
            for path, kind, size in data["disks"]:
                self.disks[path] = kind
                self.combo.append(path, f"{path}  /  {kinds.get(kind, kind)}  /  {size:g} GiB")
            self.combo.set_active(0)
            self.footer.set_text("Ready   /   First Light   ·   Read-only scanning")
            self.controls()
            voices.play("offline-ready")
        elif event == "stage":
            lbl = reports.text(data.get("label", data.get("stage", "Scanning")), 160)
            cw = data.get("clamav_workers", 0)
            stage_widget = getattr(self, "stage", None)
            note_widget = getattr(self, "note", None)
            if stage_widget is not None:
                stage_widget.set_text(lbl)
            if note_widget is not None:
                note_widget.set_text(
                    "ClamAV unloaded (0 MiB RAM) during forensic stages." if not cw
                    else f"Stage 7 lazy ClamAV active ({cw} isolated worker{'s' if cw != 1 else ''})."
                )
        elif event == "telemetry":
            strip = getattr(self, "telemetry_strip", None)
            if strip is not None:
                cpu = f"{data['cpu_temp_c']:.0f}°C" if data.get("cpu_temp_c") is not None else "—"
                nvme = f"{data['nvme_temp_c']:.0f}°C" if data.get("nvme_temp_c") is not None else "—"
                if data.get("on_ac"):
                    pwr = "AC"
                elif data.get("battery_soc_pct") is not None:
                    pwr = f"DC {data['battery_soc_pct']}%"
                else:
                    pwr = "DC"
                gov = reports.text(str(data.get("governor", "H10b_tri_domain_pid")), 40)
                strip.set_text(f"THERMAL: CPU {cpu}   /   NVMe {nvme}   /   POWER: {pwr}   /   GOVERNOR: {gov}")
        elif event == "checkpoint":
            reason = reports.text(str(data.get("reason", "low_battery")), 80)
            stage_widget = getattr(self, "stage", None)
            note_widget = getattr(self, "note", None)
            footer_widget = getattr(self, "footer", None)
            if stage_widget is not None:
                stage_widget.set_text("Pausing safely (checkpoint)")
            if note_widget is not None:
                note_widget.set_text(f"Low battery or high temperature ({reason}). Preserving partial results.")
            if footer_widget is not None:
                footer_widget.set_text("Auto-checkpoint triggered   ·   Preserving partial results")
        elif event == "unlock":
            self.stage.set_text("Unlocking the drive")
            self.note.set_text("Enter your disk passphrase in the HearthAV unlock window. Input stays hidden.")
            self.bar.set_text("Waiting for disk unlock…")
        elif event == "starting":
            workers = data.get("workers", 1)
            ready = data.get("ready", 0)
            pct = data.get("percent")
            self.stage.set_text("Loading signatures")
            self.note.set_text(f"Starting {workers} isolated scan workers ({ready} of {workers} ready). This can take a few minutes.")
            if pct is not None:
                alloy.activity(self.bar, False)
                self.bar.set_fraction(max(0.0, min(1.0, pct / 100.0)))
                self.bar.set_text(f"Loading signatures  ·  {pct}%")
        elif event == "scanning":
            self.stage.set_text("Scanning read-only")
            self.note.set_text("Inspecting regular files. You can stop and review partial results.")
            self.engine.set_text("ClamAV {engine}    /    Database {database}    /    {signatures:,} signatures"
                                 .format(**data["scanner"]))
            alloy.activity(self.bar, False)
            self.bar.set_fraction(0.0)
            self.bar.set_text("0%  ·  Starting scan")
        elif event == "progress":
            if data["stopping"]:
                self.stage.set_text("Finishing active files")
            self.update_counts(data["counts"], data["elapsed"])
            pct = data.get("percent")
            if pct is not None:
                clamped = max(0, min(99, int(pct)))
                submitted = data["counts"].get("submitted", 0)
                alloy.activity(self.bar, False)
                self.bar.set_fraction(clamped / 100.0)
                self.bar.set_text(f"{clamped}%  ·  {submitted:,} files checked")
        elif event == "result":
            self.doc = data["doc"]
            self.busy = False
            alloy.activity(self.bar, False)
            complete = self.doc["status"] == "complete"
            self.bar.set_fraction(1.0 if complete else self.bar.get_fraction())
            self.bar.set_text("100%  ·  Complete" if complete else "Scan stopped")
            self.update_counts(self.doc)
            self.report()
            self.controls()
            self.show(2)
        elif event == "saved":
            self.saved = True
            self.saving = False
            self.controls()
            self.saved_text.set_text("Saved. Restart to read the report on your desktop.")
            self.footer.set_text("Encrypted report saved   /   Ready to restart")
            voices.play("report-saved")
        elif event == "error":
            msg = reports.text(data.get("message", "An error occurred."), 360)
            self.busy = self.saving = False
            alloy.activity(self.bar, False)
            self.bar.set_fraction(0.0)
            self.bar.set_text("Stopped")
            self.stage.set_text("Scan could not finish")
            alloy.tone(self.stage, "caution")
            self.note.set_text(msg)
            self.footer.set_text(msg)
            self.saved_text.set_text(msg)
            self.controls()

    def update_counts(self, counts, elapsed=None):
        for key, meter in self.meters.items():
            if key in counts:
                value = counts[key]
                meter.set_text(f"{value/2**30:.2f}" if key == "bytes" else f"{value:,}")
        if elapsed is not None:
            self.meters["time"].set_text(f"{elapsed//60:02d}:{elapsed%60:02d}")

    def report(self):
        d = self.doc
        verdict = reports.verdict(d)
        self.stage.set_text(verdict)
        self.title.set_text(verdict)
        self.note.set_text("The scan has ended. Open the report to review details.")
        self.footer.set_text(verdict)
        matches, gaps = d.get("matches", 0), d.get("gaps", 0)
        for heading in (self.title, self.stage):
            alloy.report_tone(heading, d)
        submitted = d.get("submitted", 0)
        self.summary.set_text(f"{d['device']}    /    {submitted:,} {'file' if submitted == 1 else 'files'} checked    /    "
                              f"{matches:,} {'match' if matches == 1 else 'matches'}    /    "
                              f"{d.get('reviews', 0):,} for review    /    {gaps:,} {'gap' if gaps == 1 else 'gaps'}")
        self.facts.set_text(reports.text(d["message"], 400) or
                            f"{d['finished_utc']}    /    {d['bytes']/2**30:.2f} GiB seen    /    "
                            f"{d['symlinks']:,} links skipped    /    No files removed")
        boundary_widget = getattr(self, "boundary_notice", None)
        if boundary_widget is not None:
            eb = d.get("epistemic_boundary") if isinstance(d.get("epistemic_boundary"), dict) else {}
            notice = reports.text(eb.get("firmware_boundary") or reports.FIRMWARE_BOUNDARY_NOTICE, 600)
            not_checked = eb.get("not_checked")
            if isinstance(not_checked, list) and not_checked:
                notice += " Not checked: " + ", ".join(reports.text(str(x), 80) for x in not_checked[:6]) + "."
            boundary_widget.set_text(notice)
        self.saved_text.set_text("Send this report to your account before restarting." if self.desktop else
                                 "USB session only. Results disappear at shutdown.")
        self.groups.remove_all()
        categories = (("matches","Possible threats"), ("reviews","Review"), ("gaps","Coverage gaps"),
                      ("reference","Recognized Pop!_OS files"), ("sources","Recognized HearthAV build files"))
        for key, name in categories:
            self.groups.append(key, f"{name}   /   {d.get(key, 0):,}")
        self.groups.set_active_id(next((key for key, _ in categories if d.get(key)), "matches"))
        voices.play("match" if d.get("matches") else "scan-stopped" if d["status"] == "cancelled" else
                    "incomplete" if d.get("gaps") or d["status"] != "complete" else
                    "review" if d.get("reviews") else "scan-finished")

    def details(self, combo):
        group = combo.get_active_id()
        if not group or not self.doc:
            return
        items = self.doc.get("first_"+group, [])
        rows = ["  /  ".join((reports.text(i["path"].removeprefix("root"), 1024),
                              reports.text(i["reason"], 1024))) for i in items]
        if len(items) < self.doc.get(group, 0):
            rows.append(f"Showing {len(items)} retained examples.")
        self.findings.get_buffer().set_text("\n\n".join(rows) or "No entries recorded in this group.")


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit("The interface must run unprivileged.")
    window = Rescue()
    Gtk.main()
