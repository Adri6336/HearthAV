#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Live Session 8 GTK 3 viewer for the HearthAV research tracker."""
import json
from pathlib import Path
import sys

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk, Pango

LAB = Path(__file__).resolve().parents[1]
STATE = LAB / "state"


class Viewer(Gtk.Window):
    """Keep local evidence visible without importing anything from the antivirus."""

    def __init__(self):
        super().__init__(title="HearthAV Research · Desktop appearance and sound")
        self.set_default_size(965, 640)
        self.connect("destroy", Gtk.main_quit)
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14, margin=18)
        self.add(root)
        self.headline = Gtk.Label(xalign=0)
        self.phase = Gtk.Label(xalign=0, wrap=True, max_width_chars=90)
        header = Gtk.Box(spacing=10)
        header.pack_start(self.headline, True, True, 0)
        preview = Gtk.Button(label="Try themes and sounds…")
        preview.set_tooltip_text("Open a temporary profile with the actual Appearance panel.")
        preview.connect("clicked", self.try_panel)
        header.add(preview)
        root.add(header)
        root.add(self.phase)
        counts = Gtk.Box(spacing=10, homogeneous=True)
        root.add(counts)
        self.metrics = {}
        for key, title in (("themes", "Themes"), ("banks", "Banks"), ("cues", "Events"),
                           ("combinations", "Pairs"), ("unique_wavs", "Clips"), ("invalid", "Failed")):
            cell = Gtk.Frame(label=title)
            count = Gtk.Label(margin=10)
            cell.add(count)
            self.metrics[key] = count
            counts.add(cell)
        tabs = Gtk.Notebook()
        root.pack_start(tabs, True, True, 0)
        self.pages = {}
        for name, path in (("Notebook", LAB / "LAB_NOTEBOOK.md"),
                           ("Metrics", LAB / "DEFENSE_METRICS_SPEC.md"),
                           ("Design evidence", LAB / "LITERATURE_REVIEW.md"),
                           ("KVM measurements", STATE / "benchmarks.json"),
                           ("Events", STATE / "events.jsonl")):
            body = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                                wrap_mode=Gtk.WrapMode.WORD_CHAR, left_margin=14,
                                right_margin=14, top_margin=12, bottom_margin=12)
            scroll = Gtk.ScrolledWindow()
            scroll.add(body)
            tabs.append_page(scroll, Gtk.Label(label=name))
            self.pages[path] = body.get_buffer()
        self.footer = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.MIDDLE)
        root.add(self.footer)
        self.stamps = {}
        self.refresh()
        GLib.timeout_add_seconds(1, self.refresh)

    def try_panel(self, *_):
        try:
            Gio.Subprocess.new([sys.executable, "-IB", str(LAB / "gui/preview.py")], Gio.SubprocessFlags.NONE)
        except GLib.Error as exc:
            self.footer.set_text(str(exc))

    def refresh(self):
        try:
            file = STATE / "STATE.json"
            if file.stat().st_mtime_ns != self.stamps.get(file):
                data = json.loads(file.read_text(encoding="utf-8"))
                self.headline.set_text(f"{data['program']}   ·   {data['status']}")
                self.phase.set_text(data["current_phase"])
                self.footer.set_text(f"{data['branch']}   ·   {data['vm_lab']['runs_completed']} KVM measurements"
                                     f"   ·   {data['updated_at']}")
                stats = data.get("kpis", {})
                for key, cell in self.metrics.items():
                    cell.set_text(f"{stats.get('baseline', {}).get(key, '–')}  →  "
                                  f"{stats.get('current', {}).get(key, '–')}")
                self.stamps[file] = file.stat().st_mtime_ns
            for page, buffer in self.pages.items():
                if page.is_file() and page.stat().st_mtime_ns != self.stamps.get(page):
                    self.stamps[page] = page.stat().st_mtime_ns
                    buffer.set_text(page.read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError) as exc:
            self.footer.set_text(str(exc))
        return GLib.SOURCE_CONTINUE


if __name__ == "__main__":
    window = Viewer()
    window.show_all()
    if "--check" in sys.argv:
        GLib.timeout_add(400, window.destroy)
    Gtk.main()
