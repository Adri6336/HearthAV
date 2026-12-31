#!/usr/bin/env python3
"""Read both local study trackers on a GTK 3 desktop. This viewer never executes a fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import zlib

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import study_tracker as tracker
import paired_baselines as baselines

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


def comparison_row(title, report):
    """Show the outcome of the audit separately from the hypothesis decision."""
    sources = report["metadata"]["sources"]
    audit = report["S1"]
    parser = audit["metrics"]["AM-23"]
    scanner = report["rv_a_05"]
    sides = ("before", "after")
    misses = [mid for mid, pair in audit["metrics"].items() if pair["after"]["misses"]]
    verdicts = sorted(set(audit["verdicts"]["after"]["global_72_verdict"]))
    return [
        (title, "section"),
        (" → ".join(sources[s]["commit"][:8] for s in sides), "stamp"),
        (" → ".join(scanner[s].title() for s in sides), "good" if scanner["after"] == "PASS" else "bad"),
        (" → ".join(f"{parser[s]['median']:.2f}" for s in sides), "bad" if parser["after"]["misses"] else "good"),
        (" → ".join(str(len(parser[s]["vetoes"])) for s in sides), "bad" if parser["after"]["vetoes"] else "body"),
        (", ".join(misses) or "None", "body"),
        (", ".join(v.removeprefix("EPISTEMICALLY_").capitalize() for v in verdicts),
         "bad" if "FALSIFIED" in verdicts else "small"),
    ]


def comparison_table(cards, followups):
    grid = Gtk.Grid(column_spacing=16, row_spacing=8)
    headings = ("Study", "Git revisions", "RV-A-05", "AM-23 (ms)", "AM-23 vetoes", "Missed targets", "Overall")
    row = 0
    for title, reports in (("Hypothesis decisions", cards), ("Product follow-ups", followups)):
        if not reports:
            continue
        group = label(title, "section")
        group.set_margin_top(8)
        grid.attach(group, 0, row, len(headings), 1)
        row += 1
        for column, heading in enumerate(headings):
            grid.attach(label(heading, "small"), column, row, 1, 1)
        row += 1
        for name, report in reports:
            for column, (value, style) in enumerate(comparison_row(name, report)):
                grid.attach(label(value, style, selectable=True), column, row, 1, 1)
            row += 1
    return grid


def read_comparisons(snapshot):
    """Read Git and regrade the recorded observations without touching GTK."""
    followups = baselines.parser_reports(snapshot[0]["git"]["baseline"])
    followups.extend(baselines.product_reports())
    return baselines.card_reports([snapshot]), followups


class Viewer:
    def __init__(self, window):
        self.window = window
        self.stamp = None
        self.listing = self.tabs = None
        self.reader = ThreadPoolExecutor(max_workers=1, thread_name_prefix="study-archive")
        self.pending = None
        self.comparison_count = 0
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

    def show_comparisons(self, _tabs, page, _number, snapshot):
        if page != self.comparisons:
            return
        pane = self.comparison_body
        clear(pane)
        add(pane, label("Checking the recorded source comparisons…", "small"))
        pane.show_all()
        if self.pending is not None:
            self.pending.cancel()
        self.comparison_count = None
        self.pending = self.reader.submit(read_comparisons, snapshot)
        self.pending.add_done_callback(lambda job: GLib.idle_add(self.render_comparisons, pane, job))

    def render_comparisons(self, pane, job):
        # The user may have changed programme or refreshed while Git was busy.
        if pane is not self.comparison_body or job is not self.pending or not self.stamp:
            return GLib.SOURCE_REMOVE
        self.comparison_count = 0
        clear(pane)
        try:
            cards, followups = job.result()
        except (OSError, EOFError, ValueError, KeyError, AttributeError, TypeError,
                subprocess.SubprocessError, zlib.error) as exc:
            add(pane, label("Comparison evidence could not be verified", "bad"))
            add(pane, label("A complete Git checkout and the original comparison files are required. "
                            + str(exc)[:160], wrap=True, selectable=True))
        else:
            sample = dict(followups)["Integration"]
            static, live = sample["S0"], sample["S1"]
            add(pane, label(f"Archived source audits   ·   S0 covers {len(static['metrics'])}/72   ·   "
                            f"S1 covers {len(live['metrics'])}/72   ·   {len(live['unmeasured'])} unmeasured",
                            "small"))
            add(pane, comparison_table(cards, followups))
            add(pane, label("Integration   ·   " + baselines.hardening_summary(sample),
                            "body", wrap=True, selectable=True))
            for message in baselines.target_losses(cards + followups):
                add(pane, label(message, "bad", wrap=True, selectable=True))
            add(pane, label("Before → after. RV-A-05 checks the scanner. AM-23 shows the median of six "
                            "run maxima and the number of vetoes. Its target is 100 ms and its veto is "
                            "250 ms. Missed targets and overall verdicts refer to the later revision.",
                            "small", wrap=True))
            self.comparison_count = len(cards) + len(followups)
        pane.show_all()
        return GLib.SOURCE_REMOVE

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
        self.comparison_body = box(9, margin=14)
        self.comparisons = scroll(self.comparison_body)
        self.comparisons.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        tabs.append_page(self.comparisons, label("Comparisons"))
        tabs.connect("switch-page", self.show_comparisons, (state, register, bench, log))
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
            for tab in range(view.tabs.get_n_pages()):
                view.tabs.set_current_page(tab)
                if view.tabs.get_nth_page(tab) == view.comparisons:
                    view.pending.result(timeout=60)
                    while view.comparison_count is None:
                        Gtk.main_iteration_do(True)
                while Gtk.events_pending():
                    Gtk.main_iteration_do(False)
                if not window.get_pixbuf() or view.tabs.get_current_page() != tab:
                    raise RuntimeError("could not display notebook page")
            snapshot = tracker.load(tracker.PROGRAMS[key])
            followups = baselines.parser_pairs(snapshot[0]["git"]["baseline"])
            expected = len(baselines.pairs(snapshot)) + len(followups) + len(baselines.PRODUCT_PAIRS)
            if view.comparison_count != expected:
                raise RuntimeError("could not display verified comparisons")
        print("Rendered both notebooks, all hypotheses, verified comparisons and all eight pages.")
    else:
        GLib.timeout_add_seconds(1, view.refresh)
        Gtk.main()
    view.reader.shutdown(wait=False, cancel_futures=True)


if __name__ == "__main__":
    main()
