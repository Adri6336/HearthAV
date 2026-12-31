# SPDX-License-Identifier: GPL-2.0-only
"""Activity table, investigation review, decision, quarantine, and restore views for desktop."""
import json
import os
import sqlite3
import stat
import tempfile
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, Gdk
import alloy
import audit
import events
import investigation
import vault
import voices
from scanner import incomplete, safe
from desktop_widgets import (
    LOCATIONS, SEVERITY, box, button, card, evidence_source, finding,
    intent_question, label, local_time, put, review_guidance, scroll,
    set_class, severity_column, style, table_time, themed_dialog,
)


class ReviewAndActivityMixin:
    """Activity feed, case review, report export, and quarantine/restore actions."""

    def update_alert_count(self, pending, urgent, show_safe, attention_only):
        self.needs_attention.set_label(f"Needs attention ({pending:,})")
        self.alert_count.set_visible(bool(pending))
        self.alert_count.set_text(str(pending) if pending < 100 else "99+")
        alloy.tone(self.alert_count, "danger" if urgent else "caution")
        noun = "alert" if pending == 1 else "alerts"
        self.nav["Activity"].get_accessible().set_name(f"Activity · {pending:,} {noun}" if pending else "Activity")
        self.activity_scope.set_text(
            "Reversing a safe decision allows future warnings again." if show_safe else
            "Latest 250 unsilenced alerts. Some files may already be quarantined." if attention_only else
            "Recent scans and separate monitor alerts.")

    def show_results(self, *_):
        had_incomplete = bool(self.scan_attention)
        self.scan_attention = False
        self.record_filter = None
        self.all_activity.set_active(True)
        if had_incomplete:
            self.limits.set_active(True)
        self.review_scan.hide()
        self.show_page("Activity")

    def show_attention(self, *_):
        self.needs_attention.set_active(True)
        self.show_page("Activity")

    def change_filter(self, control):
        if isinstance(control, Gtk.RadioButton) and not control.get_active():
            return
        self.limits.set_visible(self.all_activity.get_active())
        self.rows.clear()
        self.records = self.visible_records = self.record_filter = None
        self.advice.set_text("Loading activity…")
        self.refresh()

    def _apply_activity_filter(self, *_):
        rows = self.records
        if rows is None:
            return
        query = (self.activity_search.get_text().strip().lower()
                 if hasattr(self, "activity_search") else "")
        previous = self.selected()
        filtered = []
        for row in rows:
            _at, kind, path, reason, _sha, _ident, decision = row
            if query:
                rule = decision.get("rule_id") or ""
                title = finding(kind, rule)[0]
                haystack = f"{path} {rule} {reason} {title}".lower()
                if query not in haystack:
                    continue
            filtered.append(row)
        self.visible_records = filtered
        self.rows.clear()
        index = 0
        for n, (at, kind, path, reason, _sha, ident, decision) in enumerate(filtered):
            if previous and previous[5] == ident:
                index = n
            quarantined = bool(decision.get("quarantined"))
            badge_level = "quarantined" if quarantined else kind
            badge_title = "Quarantined" if quarantined else finding(kind, decision.get("rule_id"))[0]
            self.rows.append(
                [table_time(events.format_time(at)), badge_title,
                 safe(Path(path).name or path) + "   ·   " + safe(reason), badge_level]
            )
        show_safe = self.safe_list.get_active()
        attention_only = self.needs_attention.get_active()
        if filtered:
            self.table.get_selection().select_path(index)
        else:
            self.select(None)
            if query:
                self.advice.set_text("No matching entries")
                self.detail.set_text("No activity rows match your filter. Clear the search box to view all entries.")
            else:
                self.advice.set_text("No saved decisions" if show_safe else "Nothing to review here")
                self.detail.set_text(
                    "Warnings you mark safe will appear here."
                    if show_safe
                    else "No unresolved matches or review alerts. All activity includes quarantined items and errors."
                    if attention_only
                    else "Warnings and scan problems appear here. Go to Overview to start a scan."
                )

    def activity_page(self):
        page = box(True, 12)
        self.stack.add_named(page, "Activity")
        top = box()
        self.activity = label("Activity", role="heading")
        top.pack_start(self.activity, True, True, 0)
        self.needs_attention = Gtk.RadioButton.new_with_label_from_widget(None, "Needs attention")
        self.all_activity = Gtk.RadioButton.new_with_label_from_widget(self.needs_attention, "All activity")
        self.safe_list = Gtk.RadioButton.new_with_label_from_widget(self.needs_attention, "Safe list")
        self.all_activity.set_active(True)
        self.limits = Gtk.CheckButton.new_with_label("Include partial scans")
        self.limits.set_active(False)
        tabs = box(gap=0, role="linked")
        for b in (self.needs_attention, self.all_activity, self.safe_list):
            b.set_mode(False)
            b.connect("toggled", self.change_filter)
            put(tabs, b)
        self.needs_attention.set_tooltip_text("Signature matches and review alerts in saved history that are not silenced or resolved.")
        self.limits.connect("toggled", self.change_filter)
        put(top, tabs)
        put(page, top)
        scope = box(gap=8)
        self.activity_scope = label("Includes earlier scans and separate monitor alerts.", role="muted", wrap=True)
        self.activity_search = Gtk.SearchEntry()
        self.activity_search.set_placeholder_text("Path, rule, or reason…")
        self.activity_search.set_width_chars(24)
        self.activity_search.get_accessible().set_name("Filter activity by path, rule, or reason")
        self.activity_search.connect("search-changed", self._apply_activity_filter)
        scope.pack_start(self.activity_scope, True, True, 0)
        put(scope, self.activity_search, self.limits)
        put(page, scope)
        self.rows = Gtk.ListStore(str, str, str, str)
        self.table = Gtk.TreeView(model=self.rows)
        self.table.set_headers_visible(True)
        self.table.get_accessible().set_name("Activity. Press Enter to investigate this finding.")
        self.table.connect("row-activated", self.open_case)
        for idx, heading in enumerate(("Local time", "Type", "Finding")):
            if idx == 1:
                self.table.append_column(severity_column(idx, 3))
                continue
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 9)
            cell.set_property("xpad", 8)
            if idx == 2:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(heading, cell, text=idx)
            column.set_expand(idx == 2)
            self.table.append_column(column)
        self.table.get_selection().connect("changed", self.select)
        split = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
        history = scroll(self.table)
        history.set_min_content_height(106)
        split.pack1(history, True, False)
        split.set_position(163)
        page.pack_start(split, True, True, 0)
        panel, inside = card(True, 7, 11)
        title = box(gap=9)
        self.severity = label(role="tag")
        self.source = label(role="field", wrap=True)
        put(title, self.severity, self.source)
        self.copy_path = style(button("Copy path", self.copy_finding_path), "link")
        self.copy_path.set_no_show_all(True)
        title.pack_end(self.copy_path, False, False, 0)
        self.finding_header = title
        self.finding_header.set_no_show_all(True)
        for child in (self.severity, self.source):
            child.show()
        explanation = box(True, 5)
        self.finding_path = label(wrap=True, role="muted")
        self.finding_path.set_selectable(True)
        self.finding_path.set_no_show_all(True)
        self.advice = label(wrap=True, role="smallhead")
        self.detail = label(wrap=True)
        self.detail.set_selectable(True)
        self.question = label(wrap=True, role="muted")
        self.question.set_no_show_all(True)
        self.allow = button("Mark safe…", self.decide)
        self.dismiss_btn = button("Dismiss", self.dismiss_selected)
        self.dismiss_btn.set_tooltip_text("Hide this entry from Activity without marking future occurrences safe. Audit history stays intact.")
        self.dismiss_btn.set_sensitive(False)
        self.isolate = style(button("Quarantine…", self.quarantine), "safe")
        self.isolate.set_tooltip_text("Move the file aside and remove permission to run it. Restore it from Activity. "
                                      "A running program can keep running.")
        self.isolate.get_accessible().set_description(self.isolate.get_tooltip_text())
        self.allow.set_sensitive(False)
        self.isolate.set_sensitive(False)
        # Wrap between inspection and decision controls at their actual theme widths.
        buttons = style(Gtk.FlowBox(), "activity-actions")
        buttons.set_selection_mode(Gtk.SelectionMode.NONE)
        buttons.set_min_children_per_line(1)
        buttons.set_max_children_per_line(2)
        actions = box(gap=4)
        decisions = box(gap=4)
        self.inspect = button("Investigate", self.open_case)
        self.inspect.set_tooltip_text("View the timeline for this finding. Ctrl+I")
        self.inspect.set_sensitive(False)
        self.deep_probe_btn = button("Deep Probe File", self.deep_probe_selected)
        self.deep_probe_btn.set_tooltip_text(
            "Run a bounded read-only HearthProbe Deep v1 inspection on this file (0.0 J/hr idle)."
        )
        self.deep_probe_btn.set_sensitive(False)
        self.activity_export = button("Export…", self.save_report)
        self.activity_export.set_tooltip_text(
            "Choose a folder and save one report for this finding. It may contain private paths and file hashes.")
        self.activity_export.set_sensitive(False)
        put(actions, self.inspect, self.deep_probe_btn, self.activity_export)
        put(decisions, self.isolate, self.allow, self.dismiss_btn)
        self.restore_btn = button("Restore…", self.restore)
        decisions.pack_end(self.restore_btn, False, False, 0)
        for group in (actions, decisions):
            buttons.add(group)
            # Keep keyboard navigation on the buttons, skipping the FlowBoxChild.
            group.get_parent().set_can_focus(False)
        self.more = Gtk.Expander(label="Technical details")
        self.technical = label(wrap=True, role="muted")
        self.technical.set_selectable(True)
        self.more.add(self.technical)
        self.more.set_no_show_all(True)
        self.technical.show()
        put(explanation, self.finding_path, self.detail, self.question, self.advice, self.more)
        self.explanation = scroll(explanation)
        self.explanation.set_overlay_scrolling(False)
        self.explanation.set_min_content_height(88)
        self.explanation.get_accessible().set_name("Finding evidence and next steps")
        put(inside, title)
        inside.pack_start(self.explanation, True, True, 0)
        put(inside, buttons)
        split.pack2(panel, True, False)

    def copy_finding_path(self, *_):
        row = self.selected()
        if row and os.path.isabs(row[2]):
            path = safe(row[2])
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(path, -1)
            self.result.set_text("Copied the displayed path." if path == row[2] else
                                 "Copied the displayed path with hidden characters escaped.")

    def open_case(self, *_):
        row = self.selected()
        if row:
            self.show_page("Investigate", row[5])

    def deep_probe_selected(self, *_):
        row = self.selected()
        if not row or not os.path.isabs(row[2]):
            return
        from desktop_processes import launch_deep_probe_dialog
        launch_deep_probe_dialog(
            self,
            row[2],
            status_cb=lambda msg: self.result.set_text(safe(msg)),
        )

    def review_page(self):
        self.review = self.review_coverage = self.review_id = None
        self.review_loading = False
        page = box(True, 12)
        self.stack.add_named(page, "Investigate")
        header = box()
        header.pack_start(label("Investigate", role="heading"), True, True, 0)
        self.refresh_report = button("Refresh", lambda *_: self.load_review(self.review_id))
        self.export_report = button("Export…", self.save_report, True)
        self.export_report.set_tooltip_text("Choose a folder and save one .txt report for the selected finding.")
        self.export_report.set_sensitive(False)
        put(header, self.refresh_report, self.export_report)
        put(page, header)

        put(page, label("Reports include recorded paths, detection messages, file hashes and process IDs. "
                        "Review before sharing.",
                        wrap=True, role="muted"))
        tile, about = card(True, 5, 10, "review")
        self.review_tile = tile
        self.review_status = label(wrap=True, role="smallhead")
        self.review_scope = label(wrap=True, role="muted")
        put(about, self.review_status, self.review_scope)
        put(page, tile)
        self.review_rows = Gtk.ListStore(str, str, str, str)
        self.case_table = Gtk.TreeView(model=self.review_rows)
        self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        self.case_table.connect("query-tooltip", self.utc_tooltip)
        self.case_table.set_has_tooltip(True)
        for idx, title in enumerate(("ID", "Local time", "Type", "Observation")):
            if idx == 2:
                self.case_table.append_column(severity_column(idx, idx))
                continue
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

        panel, detail = card(True, 7, 11)
        self.review_origin = label(wrap=True, role="field")
        self.review_why = label(wrap=True)
        self.review_why.set_selectable(True)
        self.review_advice = label("Select a finding to review its context.", wrap=True)
        self.review_advice.set_selectable(True)
        self.review_evidence = label(wrap=True, role="muted")
        self.review_evidence.set_selectable(True)
        actions = box()
        self.all_cases = button("All groups", lambda *_: self.load_review(None))
        self.timeline = button("View timeline", self.case_timeline)
        put(actions, self.all_cases, self.timeline)
        evidence = box(True, 5)
        put(evidence, self.review_origin, self.review_why, self.review_advice, self.review_evidence)
        self.review_detail = scroll(evidence)
        self.review_detail.set_min_content_height(140)
        self.review_detail.set_overlay_scrolling(False)
        put(detail, self.review_detail, actions)
        put(page, panel)
        self.all_cases.set_sensitive(False)
        self.timeline.set_sensitive(False)

    def utc_tooltip(self, table, x, y, keyboard, tooltip):
        if keyboard:
            index = self.case_index()
        else:
            hit = table.get_path_at_pos(*table.convert_widget_to_bin_window_coords(x, y))
            index = hit[0].get_indices()[0] if hit else None
        if index is None or not self.review or index >= len(self.case_rows):
            return False
        tooltip.set_text(self.case_rows[index]["at"].replace("T", " ").replace("Z", " UTC"))
        return True

    def load_review(self, ident):
        if self.exporting or self.review_loading:
            self.result.set_text("Wait for the current report to finish, then select a finding.")
            return
        self.review_loading = True
        self.review_id = ident
        self.review = self.review_coverage = None
        self.case_rows = []
        self.review_rows.clear()
        self.export_report.set_sensitive(False)
        self.timeline.set_sensitive(False)
        self.refresh_report.set_sensitive(False)
        self.all_cases.set_sensitive(False)
        self.review_status.set_text("Checking the journal and protection status…")
        self.review_scope.set_text("")
        self.review_origin.set_text("")
        self.review_why.set_text("")
        self.review_advice.set_text("")
        self.review_evidence.set_text("")

        def read():
            try:
                view = investigation.local_view(ident)
                GLib.idle_add(self.display_review, view, investigation.coverage())
            except audit.AuditError as exc:
                GLib.idle_add(self.display_review, None, None, exc.code, safe(str(exc)))
            except Exception as exc:
                GLib.idle_add(self.display_review, None, None, "error", safe(str(exc)))

        try:
            threading.Thread(target=read, daemon=True).start()
        except (OSError, RuntimeError):
            self.review_loading = False
            self.refresh_report.set_sensitive(True)
            self.all_cases.set_sensitive(bool(self.review_id))
            self.review_status.set_text("Could not start report load.")
            self.review_scope.set_text("Too many background tasks are running. Try Refresh in a moment.")

    def display_review(self, view, status, error_code=None, error_msg=None):
        self.review_loading = False
        if self.closed:
            return False
        self.refresh_report.set_sensitive(True)
        self.all_cases.set_sensitive(bool(self.review_id))
        if not view:
            if error_code == "no_history":
                self.review_status.set_text("No activity history yet.")
                self.review_scope.set_text("No activity history yet — run a scan first.")
            elif error_code == "not_found":
                self.review_status.set_text("This event is no longer in local history.")
                self.review_scope.set_text("The event may have expired. Return to All groups to inspect current history.")
            else:
                self.review_status.set_text("This report is unavailable.")
                self.review_scope.set_text(
                    error_msg or "Check local history permissions or return to All groups."
                )
            return False
        self.review, self.review_coverage = view, status
        if self.review_id:
            rows = view["timeline"]
            title = f"Timeline for #{self.review_id}   ·   Showing {len(rows)} of {view['candidate_count']}"
            self.case_table.get_accessible().set_name("Event timeline in local time. Press Enter to change the focus.")
        else:
            rows = [g["focus"] for g in view["groups"]]
            title = f"Review queue   ·   Showing {len(rows)} of {view['group_count']}"
            self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        guard_ok = status.get("guard") in ("ready", "not_applicable")
        inventory_ok = status.get("inventory") in ("passed", "not_applicable")
        risk = ("Check coverage" if status["heartbeat"] != "recent" or status.get("definitions") != "within_age_limit"
                or status.get("watch_errors") or status.get("browser_gaps") or status.get("intrusion_trap_gap")
                or status.get("browser_pass_completed") is False or not guard_ok or not inventory_ok
                or status.get("shield") in ("stale", "degraded") else "Local history consistent")
        if status["heartbeat"] != "recent":
            risk = "Monitor " + status["heartbeat"]
        if view["unconfirmed_pauses"]:
            risk = "Check pause outcome"
        if not view["integrity"]["valid"]:
            risk = "History verification failed"
        set_class(self.review_tile, "critical", not view["integrity"]["valid"])
        set_class(self.review_tile, "caution", view["integrity"]["valid"] and risk != "Local history consistent")
        self.review_status.set_text(title + "   ·   " + risk)
        guard_label = "Desktop mode" if status.get("guard") == "not_applicable" else status.get("guard", "unknown")
        inv_label = "Desktop mode" if status.get("inventory") == "not_applicable" else status.get("inventory", "unknown")
        self.review_status.set_tooltip_text(
            f"Monitor {status['heartbeat']}   ·   Guard {guard_label}   ·   Inventory {inv_label}"
        )
        suffix = "   ·   Older findings omitted" if view["older_omitted"] or view["history_gap"] else ""
        self.review_scope.set_text(
            f"{local_time(view['as_of'])} local   ·   Findings checked  {view['examined']}   ·   "
            f"{view['coverage_gaps']} with coverage gaps   ·   {view['approved_rows']} approved" + suffix
        )
        self.case_rows = rows
        focus = 0
        for i, item in enumerate(rows):
            if item["id"] == self.review_id:
                focus = i
            text = item["observation"]
            if local := item.get("local_details"):
                subject = local["subject"]
                if item["rule_id"].startswith("other.") and local["original_reason"]:
                    text = "Recorded message   " + local["original_reason"]
                text += "   ·   " + (os.path.basename(subject) or subject)
            if item["coverage_gap"] and item["level"] in ("match", "review"):
                text = "Incomplete check   ·   " + text
            if item["approval_id"]:
                text = "Approved   ·   " + text
            self.review_rows.append([f"#{item['id']}", table_time(local_time(item["at"])),
                                     item["level"].capitalize(), text])
        if rows:
            self.case_table.get_selection().select_path(focus)
            self.case_table.scroll_to_cell(Gtk.TreePath.new_from_indices([focus]), None, True, 0.5, 0)
        else:
            self.review_advice.set_text("There’s nothing to investigate here. Check Activity for recent warnings.")
        if rows and not self.job and self.stack.get_visible_child_name() == "Investigate":
            self.result.set_text("Save a private report for the selected finding. HearthAV won’t upload it.")
        return False

    def case_index(self):
        model, it = self.case_table.get_selection().get_selected()
        if it is not None:
            return model.get_path(it).get_indices()[0]

    def choose_case(self, *_):
        index = self.case_index()
        self.timeline.set_sensitive(False)
        self.export_report.set_sensitive(index is not None and bool(self.review) and not self.exporting)
        if index is None or not self.review:
            self.review_origin.set_text("")
            self.review_why.set_text("")
            self.review_advice.set_text("Select a finding to review its context.")
            self.review_evidence.set_text("")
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
        place = item["location_hint"]
        location = LOCATIONS.get(place, place.replace("_", " ").capitalize())
        detail = f"#{item['id']}   ·   {context}   ·   {location}"
        if action:
            detail += "   ·   " + investigation.ACTIONS[action["action"]]
        if any(pause["id"] == item["id"] for pause in self.review["unconfirmed_pauses"]):
            guidance = "Pause requested without a later resume or skip in this view. Check current status independently."
        why = item["observation"]
        evidence = []
        if local := item.get("local_details"):
            if local.get("pid") is not None:
                detail += f"   ·   PID {local['pid']}"
            if message := investigation.recorded_message(item):
                if item["rule_id"].startswith(("clamav.", "other.")):
                    why = "Recorded message   " + message
                else:
                    evidence.append("Recorded message   " + message)
            detail += "   ·   " + item["rule_id"]
            if local.get("sha256"):
                evidence.append("SHA-256   " + local["sha256"])
            why += ("\nPath   " if os.path.isabs(local["subject"]) else "\nSubject   ") + local["subject"]
        self.review_origin.set_text(evidence_source(item["level"], item["rule_id"]) + "   ·   " + detail)
        self.review_why.set_text(why)
        self.review_advice.set_text(review_guidance(guidance, self.managed))
        self.review_evidence.set_text("\n".join(evidence))
        self.review_detail.get_vadjustment().set_value(0)

    def case_timeline(self, *_):
        index = self.case_index()
        if index is not None and self.case_rows[index]["id"] != self.review_id:
            self.load_review(self.case_rows[index]["id"])

    def set_exporting(self, active):
        self.exporting = active
        if not self.closed:
            self.activity_export.set_sensitive(not active and bool(self.selected()))
            if not self.review_loading:
                self.refresh_report.set_sensitive(not active)
                self.all_cases.set_sensitive(not active and bool(self.review_id))
                if self.review:
                    self.choose_case()

    def save_report(self, source=None):
        if self.exporting or self.closed:
            return
        # Pin the selection before GTK's nested dialog loop can process other events.
        expected = None
        if source is self.activity_export:
            row = self.selected()
            if not row:
                return
            expected, ident = row[:5], row[5]
        else:
            index = self.case_index()
            if not self.review or index is None:
                return
            view, status = self.review, self.review_coverage
            ident = self.case_rows[index]["id"]
        dialog = Gtk.FileChooserNative.new(
            f"Choose a private folder for report #{ident}", self,
            Gtk.FileChooserAction.SELECT_FOLDER, "Save here", "Cancel",
        )
        dialog.set_local_only(True)
        self.set_exporting(True)
        try:
            if dialog.run() != Gtk.ResponseType.ACCEPT or self.closed:
                self.set_exporting(False)
                return
            folder = dialog.get_filename()
        except (GLib.Error, OSError, ValueError):
            folder = None
        finally:
            dialog.destroy()
        if not folder:
            self.set_exporting(False)
            self.result.set_text("Choose a local folder for the report.")
            return

        def write():
            try:
                if expected is not None:
                    current = investigation.local_view(ident, limit=1, expected=expected)
                    text = investigation.render(current, investigation.coverage())
                else:
                    text = investigation.render(view, status, ident=ident)
                paths = investigation.write_report(text, folder)
            except audit.AuditError as exc:
                GLib.idle_add(self.saved_report, None, safe(exc))
                return
            except Exception:
                paths = None
            GLib.idle_add(self.saved_report, paths)

        try:
            threading.Thread(target=write, daemon=False).start()
        except (OSError, RuntimeError):
            self.saved_report(None)

    def saved_report(self, paths, error=None):
        self.set_exporting(False)
        if self.closed:
            return False
        if not paths:
            self.result.set_text(error or "Could not save the report. Check free space and permissions or choose another local folder.")
            return False
        voices.play("report-saved")
        self.result.set_text("Report saved. Review it before sharing.")
        dialog = themed_dialog(Gtk.Dialog(title="Report saved", transient_for=self, modal=True))
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        body = box(True, 12, pad=20)
        path = Gtk.Entry(text=safe(paths["report"]), editable=False)
        path.set_width_chars(50)
        path.get_accessible().set_name("Saved report path")
        put(body, label("Detection report", role="smallhead"), path,
            label("Check the report for sensitive details before sharing it.", wrap=True))
        dialog.get_content_area().add(body)
        dialog.show_all()
        path.set_position(-1)
        dialog.run()
        dialog.destroy()
        return False

    def selected(self):
        model, it = self.table.get_selection().get_selected()
        if it is not None:
            pool = getattr(self, "visible_records", None)
            if pool is None:
                pool = self.records
            idx = model.get_path(it).get_indices()[0]
            if pool and 0 <= idx < len(pool):
                return pool[idx]

    def select(self, selection):
        self.isolate.set_sensitive(False)
        self.isolate.set_label("Quarantine…")
        self.allow.set_sensitive(False)
        if hasattr(self, "dismiss_btn"):
            self.dismiss_btn.set_sensitive(False)
        row = self.selected()
        self.inspect.set_sensitive(bool(row))
        if hasattr(self, "deep_probe_btn"):
            self.deep_probe_btn.set_sensitive(bool(row) and os.path.isabs(row[2]))
        self.activity_export.set_sensitive(bool(row) and not self.exporting)
        self.more.set_expanded(False)
        self.more.set_visible(bool(row))
        self.finding_header.set_visible(bool(row))
        self.finding_path.set_visible(bool(row))
        self.question.set_visible(bool(row))
        self.explanation.get_vadjustment().set_value(0)
        if row:
            at, kind, path, reason, sha, ident, decision = row
            marked = decision["marked_safe"]
            quarantined = bool(decision.get("quarantined"))
            rule = decision.get("rule_id")
            self.isolate.set_sensitive(not marked and not quarantined and bool(sha) and kind in ("match", "review"))
            self.isolate.set_label("✓ Quarantined" if quarantined else "Quarantine…")
            self.allow.set_sensitive(bool(decision["scope"]) and not quarantined)
            self.allow.set_label("Undo safe…" if marked else "Mark safe…")
            if hasattr(self, "dismiss_btn"):
                self.dismiss_btn.set_sensitive(not marked)
            info = decision.get("effect", "Incomplete scans and errors cannot be marked safe.")
            hint = "Resume warnings for this decision." if marked else info
            self.allow.set_tooltip_text(hint)
            self.allow.get_accessible().set_description(hint)
            if marked:
                info = (
                    f"Marked via {decision['actor'].upper()} on {events.format_time(decision['marked_at'])}"
                    f"   ·   Silenced repeats  {decision['suppressed_observations']}\n" + info
                )
            elif quarantined:
                info = "Moved to quarantine. Use Restore… in Activity if you later verify this file is safe.\n" + info
            title, guidance = finding(kind, rule)
            if quarantined:
                symbol, role, _, _ = SEVERITY["quarantined"]
                self.severity.set_text(f"{symbol}  Quarantined")
                alloy.tone(self.severity, role)
            else:
                symbol, role, _, _ = SEVERITY.get(kind, SEVERITY["error"])
                self.severity.set_text(f"{symbol}  {title}")
                alloy.tone(self.severity, role)
            self.source.set_text(evidence_source(kind, rule))
            self.copy_path.set_visible(os.path.isabs(path))
            self.finding_path.set_text(safe(path))
            self.question.set_text(intent_question(kind, rule))
            if kind in ("match", "review") and incomplete([(kind, reason)]):
                guidance = audit.PARTIAL_FILE_ADVICE + " " + guidance
            self.advice.set_text(
                "Choose Undo safe to get warnings again." if marked else
                "This file is safely isolated in quarantine. Click Restore… if you trust it, or Dismiss to hide this entry."
                if quarantined else guidance
            )
            self.detail.set_text(safe(reason))
            rule_tag = f"   ·   {rule}" if rule else ""
            self.technical.set_text(f"#{ident}{rule_tag}\n" + ("SHA-256  " + sha + "\n" if sha else "") + info)
        else:
            self.detail.set_text("")
            self.advice.set_text("Select a finding to see its evidence and next steps.")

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
        if not self.confirm(title, effect, "Mark safe" if mark else "Undo safe", path=path, reason=reason,
                            subject="File" if os.path.isabs(path) else "Source", sha=sha,
                            tone="caution" if mark else "primary"):
            return

        def change():
            self.log.decide(ident, decision["review_token"], mark)
            if mark and decision.get("rule_id") == "deception.major":
                self._write_deception_ack()
            return f"Moved #{ident} to Safe list." if mark else f"Decision reversed for #{ident}."

        self.background(change)

    @staticmethod
    def _deception_ack_path():
        return events.STATE / "deception.ack"

    def _read_deception_ack(self):
        path = self._deception_ack_path()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                        or (st.st_mode & 0o077) or st.st_nlink != 1 or st.st_size > 1024):
                    return None
                raw = os.read(fd, 1025)
            finally:
                os.close(fd)
            if len(raw) > 1024:
                return None
            data = json.loads(raw.decode("ascii"))
            if (isinstance(data, dict)
                    and type(data.get("pid")) is int and data["pid"] > 0
                    and type(data.get("major_count")) is int and data["major_count"] >= 1):
                return data
        except (OSError, ValueError):
            pass
        return None

    def _deception_acknowledged(self, status_data, decoy):
        if not isinstance(status_data, dict) or not isinstance(decoy, dict):
            return False
        if status_data.get("audit", {}).get("valid") is False:
            return False
        ack = self._read_deception_ack()
        if not ack:
            return False
        pid = status_data.get("pid")
        count = decoy.get("major_count")
        if type(pid) is not int or pid <= 0 or type(count) is not int or count < 1:
            return False
        # Matches the current monitor session and no new major_count has occurred since dismissal.
        return ack["pid"] == pid and count <= ack["major_count"]

    def _write_deception_ack(self):
        data = getattr(self, "_last_status_data", None) or {}
        decoy = data.get("deception") if isinstance(data, dict) else {}
        pid = data.get("pid")
        count = decoy.get("major_count", 1) if isinstance(decoy, dict) else 1
        if type(pid) is not int or pid <= 0:
            return
        if type(count) is not int or count < 1:
            count = 1
        path = self._deception_ack_path()
        tmp_path = None
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=path.parent, prefix=".deception.ack.", delete=False
            ) as tmp:
                tmp_path = Path(tmp.name)
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(json.dumps({"pid": pid, "major_count": count, "at": int(time.time())}).encode("ascii"))
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, path)
            tmp_path = None
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def dismiss_selected(self, *_):
        row = self.selected()
        if not row:
            return
        _at, kind, path, reason, sha, ident, decision = row
        if decision.get("marked_safe"):
            return
        quarantined = bool(decision.get("quarantined"))
        if kind in ("match", "review") and not quarantined:
            if not self.confirm(
                f"Dismiss alert #{ident}?",
                "This hides this entry from Activity and Overview without marking future occurrences safe. "
                "The audit record stays preserved.",
                "Dismiss",
                path=path,
                reason=reason,
                subject="File" if os.path.isabs(path) else "Source",
                sha=sha,
                tone="caution",
            ):
                return

        def do_dismiss():
            self.log.dismiss(ident, actor="gui")
            if decision.get("rule_id") == "deception.major":
                self._write_deception_ack()
            return f"Dismissed #{ident} from Activity."

        self.background(do_dismiss)

    def dismiss_major_alert(self, *_):
        if not self.confirm(
            "Dismiss this intrusion trap alert?",
            "Only dismiss this alert if you confirmed it was caused by normal startup, "
            "desktop indexing, or backups. Any new trap trigger will still alert immediately.",
            "Dismiss alert",
            tone="caution",
        ):
            return

        def clear_all():
            dismissed = 0
            if hasattr(self.log, "open_events_for_rule") and hasattr(self.log, "dismiss"):
                ids = self.log.open_events_for_rule("deception.major")
                for ident in ids:
                    try:
                        self.log.dismiss(ident, actor="gui")
                        dismissed += 1
                    except (OSError, ValueError, RuntimeError, sqlite3.Error):
                        pass
            else:
                for _at, kind, _path, _reason, _sha, ident, decision in list(getattr(self, "records", None) or ()):
                    if (kind == "match" and decision.get("rule_id") == "deception.major"
                            and not decision.get("marked_safe") and decision.get("scope")):
                        try:
                            self.log.decide(ident, decision["review_token"], True)
                            dismissed += 1
                        except (OSError, ValueError, RuntimeError, sqlite3.Error):
                            pass
            self._write_deception_ack()
            return ("Dismissed intrusion trap alert." if dismissed == 0 else
                    f"Dismissed {dismissed} intrusion trap alert(s).")

        self.background(clear_all)

    def confirm(self, title, message, action, *, path=None, subject="File", reason=None, sha=None, tone="primary"):
        dialog = themed_dialog(Gtk.Dialog(title="HearthAV", transient_for=self, modal=True))
        width = min(540, self.get_allocated_width())
        dialog.set_default_size(width, -1)
        body = box(True, 14, pad=18)
        put(body, label(title, role="heading", wrap=True))
        if path is None:
            put(body, label(safe(message), wrap=True))
        else:
            fields = Gtk.Grid(column_spacing=14, row_spacing=12)
            for i, (key, value) in enumerate(((subject, path), ("Reason", reason), ("Effect", message))):
                name = label(key, role="field")
                name.set_valign(Gtk.Align.START)
                text = label(safe(value), wrap=True)
                text.set_hexpand(True)
                text.set_selectable(True)
                text.get_accessible().set_name(key + " · " + text.get_text())
                fields.attach(name, 0, i, 1, 1)
                fields.attach(text, 1, i, 1, 1)
            put(body, fields)
            if sha:
                hash_detail = Gtk.Expander(label="SHA-256")
                digest = label(safe(sha), role="mono", wrap=True)
                digest.set_line_wrap_mode(Pango.WrapMode.CHAR)
                digest.set_selectable(True)
                hash_detail.add(digest)
                put(body, hash_detail)
        view = scroll(body)
        dialog.get_content_area().pack_start(view, True, True, 0)
        # Measure wrapped content at the actual dialog width, with room for a
        # scrollbar. GTK otherwise requests the height for the narrowest column.
        def fit(*_):
            height = body.get_preferred_height_for_width(width - 24).natural_height
            view.set_min_content_height(min(height, max(160, self.get_allocated_height() - 180)))
        body.show_all()
        fit()
        if path is not None and sha:
            hash_detail.connect("notify::expanded", fit)
        cancel = dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        style(dialog.add_button(action, Gtk.ResponseType.OK), tone)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        dialog.show_all()
        cancel.grab_focus()
        ok = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return ok

    def quarantine(self, *_):
        row = self.selected()
        if row is None:
            return
        _, kind, path, reason, sha, ident, decision = row
        if not sha or decision["marked_safe"] or decision.get("quarantined") or kind not in ("match", "review"):
            return
        if self.confirm(
            "Move this file to quarantine?",
            "HearthAV will move the file to a private folder and turn off its "
            "permission to run. This can’t stop a program already running. Use Restore… to move it back.",
            "Quarantine", path=path, reason=reason, sha=sha, tone="safe",
        ):
            def move():
                vault.isolate(Path(path), sha, event_id=ident)
                if hasattr(self.log, "mark_quarantined_matches"):
                    self.log.mark_quarantined_matches(Path(path), sha, event_id=ident, actor="gui")
                voices.play("quarantined")
                return "File moved to quarantine. Choose Restore… in Activity to get it back."
            self.background(move)

    def restore(self, *_):
        def inventory():
            notices = set()
            entries = list(vault.items(notices=notices))
            history = {}
            if entries:
                try:
                    history = self.log.quarantine_history(entries)
                except (OSError, ValueError, RuntimeError, sqlite3.Error):
                    notices.add("Original warning history is unavailable.")
                entries.sort(key=lambda pair: history.get(pair[0], ("", ""))[0], reverse=True)
            return entries, history, " ".join(sorted(notices))

        self.background(inventory, complete=self.restore_dialog)

    def restore_dialog(self, inventory):
        entries, history, message = inventory
        if not entries:
            self.result.set_text(message or "Quarantine is empty.")
            self.result.set_tooltip_text(message or None)
            return
        unknown = ("Unknown", "Not recorded")
        try:
            dialog = themed_dialog(Gtk.Dialog(title="Quarantined files", transient_for=self, modal=True))
            dialog.set_default_size(min(self.get_allocated_width(), 790), 360)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            review = style(dialog.add_button("Review…", Gtk.ResponseType.OK), "primary")
            review.set_sensitive(False)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            body = dialog.get_content_area()
            body.set_border_width(18)
            body.set_spacing(12)
            if message:
                body.add(label(message, wrap=True, role="caution"))
            rows = Gtk.ListStore(str, str, str)
            for key, info in entries:
                rows.append((safe(info["path"]), *history.get(key, unknown)))
            choice = Gtk.TreeView(model=rows)
            choice.get_accessible().set_name("Select a quarantined file to review before restoring.")
            choice.set_has_tooltip(True)

            def tooltip(table, x, y, keyboard, tip):
                if keyboard:
                    path = table.get_cursor()[0]
                else:
                    hit = table.get_path_at_pos(*table.convert_widget_to_bin_window_coords(x, y))
                    path = hit[0] if hit else None
                if path is None:
                    return False
                item = rows[path]
                tip.set_text(item[0] + "\n" + item[2])
                return True

            choice.connect("query-tooltip", tooltip)
            for i, heading in enumerate(("File", "Quarantined", "Original warning")):
                cell = Gtk.CellRendererText(xpad=8, ypad=8)
                if i != 1:
                    cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE if i == 0 else Pango.EllipsizeMode.END)
                column = Gtk.TreeViewColumn(heading, cell, text=i)
                column.set_expand(i != 1)
                if i == 0:
                    column.set_min_width(180)
                column.set_resizable(True)
                choice.append_column(column)
            selected = choice.get_selection()
            selected.connect("changed", lambda s: review.set_sensitive(s.count_selected_rows() == 1))
            choice.connect("row-activated", lambda *_: dialog.response(Gtk.ResponseType.OK))
            body.pack_start(scroll(choice), True, True, 0)
            dialog.show_all()
            ok = dialog.run() == Gtk.ResponseType.OK
            if ok:
                model, it = selected.get_selected()
                ok = it is not None
                if ok:
                    key, info = entries[model.get_path(it).get_indices()[0]]
            dialog.destroy()
            if ok and self.confirm(
                "Restore this file and its permissions?",
                "Move the file back to its original path and restore its permissions. "
                "It may be able to run again. Only restore it if you trust it.",
                "Restore", path=info["path"], reason=history.get(key, unknown)[1],
                sha=info["sha"], tone="caution",
            ):
                def move():
                    path = vault.restore(key)
                    voices.play("restored-file")
                    return "Restored  " + safe(path)
                self.background(move)
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.result.set_text("Restore failed. " + safe(exc))
