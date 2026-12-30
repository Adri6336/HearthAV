#!/usr/bin/env python3
"""Read both local study trackers on a GTK 3 desktop. This viewer never executes a fixture."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import study_tracker as tracker

CSS = b"""
.study {background-color:#f4f6f8; color:#192d41;}
.study label {color:#1c3348;}
.study label.small {color:#516779; font-size:10pt;}
.study label.title {font-weight:700; font-size:19pt;}
.study label.section {font-weight:600; font-size:12pt;}
.study label.value {color:#09685e; font-size:19pt; font-weight:700;}
.study label.bad {color:#a5341e;}
.study label.good {color:#09685e; font-weight:600;}
.study .card {background-color:#fff; border:1px solid #dce3e9; border-radius:8px; padding:14px;}
.study .stamp {font-family:monospace; font-size:10pt;}
.study .top {background-color:#182e43;}
.study .top label {color:white;}
.study .top label.small {color:#cbdce7;}
.study .top combobox label {color:#192d41;}
.study notebook {border:1px solid #dce3e9; background-color:white;}
.study notebook header {background-color:#ebeff3;}
.study notebook tab {padding:8px 13px;}
.study notebook tab:checked {box-shadow:inset 0 -3px #168173;}
.study row {padding:9px; background-color:#f9fafb;}
.study row:selected {background-color:#e1f1ed; box-shadow:inset 3px 0 #168173;}
.study list {background-color:#f9fafb;}
.study viewport {background-color:white;}
"""


def box(spacing=8, *, horizontal=False, margin=0, style=None):
    widget = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL if horizontal else Gtk.Orientation.VERTICAL,
                     spacing=spacing, margin=margin)
    if style:
        widget.get_style_context().add_class(style)
    return widget


def add(parent, widget, expand=False):
    parent.pack_start(widget, expand, True, 0)
    return widget


def label(text, style="body", *, wrap=False, selectable=False):
    item = Gtk.Label(label=str(text), xalign=0, yalign=0.5, selectable=selectable)
    item.get_style_context().add_class(style)
    if wrap:
        item.set_line_wrap(True)
        item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        item.set_max_width_chars(80)
    return item


def scroll(child):
    view = Gtk.ScrolledWindow()
    view.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    view.add(child)
    return view


def clear(parent):
    for child in parent.get_children():
        parent.remove(child)


def detail(card):
    body = box(11, margin=20)
    heading = box(horizontal=True)
    add(heading, label(card["id"], "title"))
    style = {"ACCEPTED": "good", "REJECTED": "bad"}.get(card["status"], "small")
    add(heading, label(f"{card['status']}   /   {card['cycle']}", style))
    add(body, heading)
    add(body, label(card["title"], "section", wrap=True))
    for key, title in (("conclusion", "Decision"), ("hypothesis", "Hypothesis"),
                       ("null_hypothesis", "Null hypothesis"), ("acceptance_criteria", "Decision rule"),
                       ("problem", "Problem"), ("mechanism", "Method"), ("peer_review", "Review")):
        if card.get(key):
            add(body, label(title, "good"))
            add(body, label(card[key], wrap=True, selectable=True))
    if card.get("commit_sha"):
        add(body, label(card["commit_sha"], "stamp", selectable=True))
    return body


def hypotheses(cards, selected):
    area = box(0, horizontal=True)
    listing, pane = Gtk.ListBox(), box()
    listing.set_selection_mode(Gtk.SelectionMode.SINGLE)
    listing.set_size_request(276, -1)
    for card in cards:
        item = box(3)
        add(item, label(f"{card['id']}     {card['status']}", "good" if card["status"] == "ACCEPTED" else "small"))
        title = label(card["title"], wrap=True)
        title.set_max_width_chars(30)
        title.set_lines(2)
        title.set_ellipsize(Pango.EllipsizeMode.END)
        title.set_tooltip_text(card["title"])
        add(item, title)
        listing.add(item)

    def choose(_list, row):
        if row:
            clear(pane)
            add(pane, scroll(detail(cards[row.get_index()])), True)
            pane.show_all()

    listing.connect("row-selected", choose)
    add(area, scroll(listing))
    add(area, Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))
    add(area, pane, True)
    listing.select_row(listing.get_row_at_index(min(selected, len(cards) - 1)))
    return area, listing


def trials(cycles):
    pane = box(12, margin=16)
    for row in cycles:
        item = box(8, style="card")
        add(item, label(f"{row['cycle_id']}   /   {row['boots']} boots   /   Linux {row['vm_kernel']}", "small"))
        add(item, label(row["description"], "section"))
        add(item, label(row["summary"], wrap=True, selectable=True))
        add(item, label(row["limits"], "small", wrap=True))
        add(item, label(row["evidence"], "stamp", selectable=True))
        add(pane, item)
    return scroll(pane)


def history(state, events):
    pane = box(10, margin=18)
    add(pane, label("Review history", "section"))
    for agent in state["agents"]:
        add(pane, label(f"{agent['role']}    {agent['revision'][:8]}    {agent['branch']}",
                        "small", wrap=True, selectable=True))
    add(pane, Gtk.Separator())
    for row in reversed(events):
        stamp = row["timestamp"].replace("T", " ").replace("Z", " UTC")
        add(pane, label(f"{stamp}   {row['actor']}   {row.get('revision', '')[:8]}", "stamp"))
        add(pane, label(row["message"], wrap=True, selectable=True))
        add(pane, Gtk.Separator())
    return scroll(pane)


class Viewer:
    def __init__(self, window):
        self.window = window
        self.stamp = None
        self.listing = self.tabs = None
        window.set_title("HearthAV · Research notebooks")
        window.set_default_size(1060, 760)
        window.set_size_request(865, 590)
        window.connect("destroy", Gtk.main_quit)
        styles = Gtk.CssProvider()
        styles.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), styles,
                                                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        root = box(0, style="study")
        window.add(root)
        bar = add(root, box(style="top"))
        line = add(bar, box(12, horizontal=True, margin=14))
        add(line, label("HearthAV", "section"))
        add(line, label("Research notebooks", "small"), True)
        self.menu = add(line, Gtk.ComboBoxText())
        for key, title in (("hearthproof", "HearthProof v1"), ("unified", "Unified Threat Detection v1")):
            self.menu.append(key, title)
        self.body = add(root, box(12, margin=18), True)
        self.status = add(root, label("", "small"))
        self.status.set_margin_start(18)
        self.status.set_margin_bottom(10)
        self.menu.connect("changed", lambda *_: self.refresh())
        self.menu.set_active(0)

    def refresh(self):
        key = self.menu.get_active_id()
        home = tracker.PROGRAMS[key]
        try:
            signature = (key, *(p.stat().st_mtime_ns for p in
                                 [home / "state" / name for name in ("STATE.json", *tracker.FILES)]))
            if signature == self.stamp:
                return True
            state, register, bench, log = tracker.load(home)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.status.set_text(f"Waiting for a complete snapshot · {str(exc)[:95]}")
            if self.stamp and self.stamp[0] != key:
                clear(self.body)
            self.stamp = None
            return True
        same = self.stamp and self.stamp[0] == key
        tab = self.tabs.get_current_page() if same else 0
        row = self.listing.get_selected_row() if same else None
        selected = row.get_index() if row else 0
        clear(self.body)
        self.stamp = signature
        header = add(self.body, box(horizontal=True))
        add(header, label(state["program"], "title"), True)
        add(header, label(f"{state['current_phase']}   /   {state['status']}", "good"))
        add(self.body, label(state["scope"], "small", wrap=True))
        stats = add(self.body, box(12, horizontal=True))
        stats.set_homogeneous(True)
        for metric in state["kpis"]:
            tile = add(stats, box(4, style="card"), True)
            add(tile, label(metric["label"], "small"))
            add(tile, label(metric["current"], "value"))
            prefix = "Before · " if key == "hearthproof" else ""
            add(tile, label(prefix + metric["baseline"], "small"))
        tabs = self.tabs = add(self.body, Gtk.Notebook(), True)
        panel, self.listing = hypotheses(register["hypotheses"], selected)
        tabs.append_page(panel, label("Hypotheses"))
        tabs.append_page(trials(bench["cycles"]), label("Recorded trials"))
        tabs.append_page(history(state, log), label("Activity"))
        self.body.show_all()
        tabs.set_current_page(tab)
        self.status.set_text(f"Local files   /   Baseline {state['git']['baseline'][:8]}   /   "
                             f"{state['vm_lab']['retained_boots']} retained VM boots   /   "
                             f"Read at {datetime.now(timezone.utc):%H:%M:%S} UTC")
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="open every page offscreen, then exit")
    parser.add_argument("--program", choices=tracker.PROGRAMS, default="hearthproof")
    args = parser.parse_args()
    if not Gtk.init_check()[0]:
        raise SystemExit("A GTK display is required. Use scripts/study_tracker.py for a text summary.")
    window = Gtk.OffscreenWindow() if args.smoke else Gtk.Window()
    view = Viewer(window)
    view.menu.set_active_id(args.program)
    window.show_all()
    if args.smoke:
        for key in tracker.PROGRAMS:
            view.menu.set_active_id(key)
            if not view.stamp or view.stamp[0] != key:
                raise RuntimeError(view.status.get_text())
            for row in view.listing.get_children():
                view.listing.select_row(row)
            for tab in range(3):
                view.tabs.set_current_page(tab)
                while Gtk.events_pending():
                    Gtk.main_iteration_do(False)
                if not window.get_pixbuf() or view.tabs.get_current_page() != tab:
                    raise RuntimeError("could not display notebook page")
        print("Rendered both notebooks, all hypotheses and all six pages.")
    else:
        GLib.timeout_add_seconds(1, view.refresh)
        Gtk.main()


if __name__ == "__main__":
    main()
