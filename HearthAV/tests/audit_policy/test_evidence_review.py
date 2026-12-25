#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Manual evidence interfaces with private journals, inert scanner responses and no GTK."""
from collections import Counter
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from itertools import product
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time
from types import MethodType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import inspection
import ledger
import investigation
import scanner


REVIEW = ("review", "ClamAV · Example.Note")
MATCH = ("match", "ClamAV · Example.Print")
LIMIT = ("limit", inspection.PROBE_PARTIAL)
ERROR = ("error", "ClamAV could not finish scanning. Example unavailable")
PARTIAL = ("review", "ClamAV · Example.Note / incomplete: Example unavailable")
RESULTS = {"ok": [], "review": [REVIEW], "match": [MATCH], "limit": [LIMIT], "failed": [ERROR],
           "mixed": [REVIEW, LIMIT], "partial": [PARTIAL, ("error", inspection.ENGINE_PARTIAL)]}


def desktop():
    gtk = SimpleNamespace(Window=object, TreePath=SimpleNamespace(new_from_indices=tuple))
    repository = SimpleNamespace(Gtk=gtk, Pango=None, Gdk=None, Gio=None,
                                 GLib=SimpleNamespace(Error=RuntimeError, idle_add=lambda fn, *args: fn(*args)))
    no_ui = {"gi": Mock(repository=repository), "gi.repository": repository, "alloy": Mock(),
             "bash_inspector": Mock(), "offline_ui": Mock(), "voices": Mock(), "vault": Mock()}
    with patch.dict(sys.modules, no_ui):
        return runpy.run_path(str(_paths.source_path("desktop.py")))["Window"]


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.window = desktop()

    def fixture(self, stack, labels):
        enter = stack.enter_context
        home = Path(enter(tempfile.TemporaryDirectory()))
        state = home / ".local/state/hearthav"
        enter(patch.dict(os.environ, HOME=str(home)))
        enter(patch.multiple(scanner, HOME=home, STATE=state))
        enter(patch.multiple(audit, HOME=home, STATE=state))
        enter(patch.object(events, "STATE", state))
        enter(patch.object(guard, "local_anchor", return_value=None))
        enter(patch.object(guard, "managed_generation", return_value=None))
        enter(patch.object(scanner.mountpolicy, "quarantine", return_value=home / "reserved"))
        enter(patch.object(scanner, "check_manual_memory"))
        enter(patch.object(scanner, "Engine")).return_value.__enter__.return_value.info = {"db_time": time.time()}
        enter(patch.object(investigation, "coverage", return_value={"heartbeat": "unavailable"}))
        enter(patch.object(audit, "heartbeat", return_value={"heartbeat": "unavailable"}))
        enter(patch.object(sys, "path", list(sys.path)))
        paths = {}
        for i, label in enumerate(labels):
            path = home / f"Private meeting {i+1}.txt"
            if label in ("empty", "closed"):
                path.mkdir()
            elif label != "absent":
                path.write_text(f"Meet at noon in library room {i+1}.\n")
            paths[path] = label
        original = scanner.pinned

        def pin(path):
            if paths.get(path) == "closed":
                raise PermissionError(13, "Permission denied")
            return original(path)

        def inspect(path, engine):
            kind = paths[path]
            if kind == "denied":
                raise PermissionError(13, "Permission denied")
            if kind == "stopped":
                raise RuntimeError("Example worker stopped")
            if kind == "interrupted":
                raise scanner.ScanInterrupted(RuntimeError("Example worker stopped"), [REVIEW])
            hits = RESULTS[kind]
            marker = f"{list(paths).index(path)+1:064x}" if any(k in ("match", "review") for k, _ in hits) else ""
            return list(hits), marker, scanner.stamp(path.stat())

        enter(patch.object(scanner, "pinned", side_effect=pin))
        enter(patch.object(scanner, "inspect_file", side_effect=inspect))
        enter(patch.object(scanner, "desktop_dirs", return_value=list(paths)))
        return list(paths)

    def display(self, output, code):
        window = Mock(closed=False, testing=False, home_scan=False, busy=False, actions=[])
        window.done = MethodType(self.window.done, window)
        window.job = SimpleNamespace(stdout=io.StringIO(output), wait=lambda: code)
        self.window.read(window, window.job)
        return window

    def scan(self, paths, quick=False):
        previous = os.umask(0o077)
        out = io.StringIO()
        try:
            program = str(ROOT / "hearthav")
            argv = [program, "scan"] + ([] if quick else list(map(str, paths)))
            with patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(out), \
                    self.assertRaises(SystemExit) as result:
                runpy.run_path(program, run_name="__main__")
        finally:
            os.umask(previous)
        code = result.exception.code
        window = self.display(out.getvalue(), code)
        summary = audit.invoke("hearthav_summary", {})
        view = audit.invoke("hearthav_triage", {})
        activity = audit.invoke("hearthav_activity", {})
        self.assertTrue(activity["integrity"]["valid"])
        self.assertEqual(summary["coverage_gaps"], view["coverage_gaps"])
        self.assertEqual(summary["counts"], view["counts"])
        exported = Path(investigation.export()["report"]).read_text()
        redacted = investigation.render(view, {"heartbeat": "unavailable"})
        for raw in ("Example.", "Private meeting", "0"*60, str(paths[0].parent)):
            self.assertNotIn(raw, redacted)
        if view["examined"]:
            self.assertIn(str(paths[0].parent), exported)
        self.assertNotIn("Meet at noon", exported)
        return SimpleNamespace(code=code, terminal=out.getvalue(),
                               message=window.result.set_text.call_args.args[0],
                               show=window.review_scan.set_visible.call_args.args[0],
                               record=activity["activity"][-1], summary=summary, view=view, exported=exported)

    def test_quick_and_explicit_matrix(self):
        # Level order is match, review, limit, error. Gaps count retained rows.
        # File checks count returned inspection results, including partial ones.
        controls = (
            ("ok",             0, 1, (0, 0, 0, 0), 0),
            ("empty",          2, 0, (0, 0, 0, 0), 0),
            ("closed",         2, 0, (0, 0, 0, 1), 1),
            ("denied",         2, 0, (0, 0, 0, 1), 1),
            ("review",         1, 1, (0, 1, 0, 0), 0),
            ("match",          1, 1, (1, 0, 0, 0), 0),
            ("limit",          2, 1, (0, 0, 1, 0), 1),
            ("failed",         2, 1, (0, 0, 0, 1), 1),
            ("mixed",          2, 1, (0, 1, 1, 0), 1),
            ("partial",        2, 1, (0, 1, 0, 1), 2),
            ("ok denied",      2, 1, (0, 0, 0, 1), 1),
            ("denied ok",      2, 1, (0, 0, 0, 1), 1),
            ("review denied",  2, 1, (0, 1, 0, 1), 1),
            ("denied review",  2, 1, (0, 1, 0, 1), 1),
            ("review closed",  2, 1, (0, 1, 0, 1), 1),
            ("review limit",   2, 2, (0, 1, 1, 0), 1),
            ("limit review",   2, 2, (0, 1, 1, 0), 1),
            ("match failed",   2, 2, (1, 0, 0, 1), 1),
            ("ok denied review limit failed", 2, 4, (0, 1, 1, 2), 3),
        )
        for quick in (False, True):
            cases = (*controls, ("absent", 2, 0, (0, 0, 0, int(not quick)), int(not quick)))
            for labels, code, checked, counts, gaps in cases:
                with self.subTest(quick=quick, labels=labels), ExitStack() as stack:
                    files = labels.split()
                    result = self.scan(self.fixture(stack, files), quick)
                    data = result.record["data"]
                    self.assertEqual(result.record["action"], "scan_completed")
                    self.assertEqual((result.code, data["exit_code"]), (code, code))
                    self.assertEqual(data.get("checked", 0), checked)
                    self.assertIn(f"Checked {checked} file", result.terminal)
                    self.assertEqual(data.get("unchecked", 0), files.count("denied"))
                    partial = sum(label in ("mixed", "partial", "failed", "limit") for label in files)
                    self.assertEqual(data.get("partial", 0), partial)
                    if partial:
                        self.assertIn(f"{partial} partially checked", result.terminal)
                    if "denied" in files:
                        self.assertIn("1 not checked", result.terminal)
                    levels = ("match", "review", "limit", "error")
                    self.assertEqual(tuple(data.get(k, 0) for k in levels), counts)
                    self.assertEqual(tuple(result.summary["counts"][k] for k in levels), counts)
                    self.assertEqual(result.summary["coverage_gaps"], gaps)
                    self.assertEqual(result.show, bool(sum(counts)))
                    if not checked:
                        self.assertIn("No files checked", result.message)
                    if gaps:
                        self.assertIn("incomplete", result.message.lower())
                    if counts[0] or counts[1]:
                        self.assertIn("Keep flagged files closed", result.message)

    def ordered_pairs(self):
        """Optional crossed validation. Select Evidence.ordered_pairs explicitly."""
        # Expected checked files, partially checked files, reviews, matches,
        # limits, errors and retained findings carrying a gap.
        expected = {
            "ok":      (1, 0, 0, 0, 0, 0, 0),
            "denied":  (0, 0, 0, 0, 0, 1, 1),
            "closed":  (0, 0, 0, 0, 0, 1, 1),
            "review":  (1, 0, 1, 0, 0, 0, 0),
            "match":   (1, 0, 0, 1, 0, 0, 0),
            "failed":  (1, 1, 0, 0, 0, 1, 1),
            "limit":   (1, 1, 0, 0, 1, 0, 1),
            "partial": (1, 1, 1, 0, 0, 1, 2),
        }
        totals = Counter()
        keys = ("checked", "partial", "review", "match", "limit", "error")
        for labels in product(expected, repeat=2):
            oracle = tuple(map(sum, zip(*(expected[key] for key in labels))))
            checked, partial, review, match, limit, error, gaps = oracle
            warnings = bool(review or match)
            code = 2 if gaps or not checked else int(warnings)
            rows = review + match + limit + error
            messages = set()
            for quick in (False, True):
                with self.subTest(quick=quick, labels=labels), ExitStack() as stack:
                    result = self.scan(self.fixture(stack, labels), quick)
                    data = result.record["data"]
                    actual = tuple(data.get(k, 0) for k in keys) + (result.summary["coverage_gaps"],)
                    self.assertEqual(actual, oracle)
                    self.assertEqual((result.code, data["exit_code"]), (code, code))
                    self.assertEqual(result.show, bool(rows))
                    self.assertEqual("Keep flagged files closed" in result.message, warnings)
                    self.assertEqual("incomplete" in result.message.lower(), bool(gaps))
                    self.assertEqual(result.summary["total"], rows)
                    self.assertEqual(sum(g["rows"] for g in result.view["groups"]), rows)
                    self.assertEqual(sum(g["gaps"] for g in result.view["groups"]), gaps)
                    self.assertIn(f"{gaps} finding", result.exported)
                    messages.add(result.message)
                    totals.update(dict(checked=checked, partial=partial, rows=rows, gaps=gaps,
                                       warnings_with_gap=int(warnings and bool(gaps))))
                    totals[code] += 1
            self.assertEqual(len(messages), 1)
        self.assertEqual(totals, {0: 2, 1: 16, 2: 110, "rows": 256, "gaps": 192,
                                  "checked": 192, "partial": 96, "warnings_with_gap": 62})

    def test_interruption_keeps_warning_and_gap_without_finishing(self):
        for labels in ("stopped", "interrupted", "review stopped", "match stopped"):
            for quick in (False, True):
                with self.subTest(quick=quick, labels=labels), ExitStack() as stack:
                    paths = self.fixture(stack, labels.split())
                    result = self.scan(paths, quick)
                    self.assertEqual(result.code, 2)
                    self.assertEqual(result.record["action"], "scan_interrupted")
                    self.assertEqual(result.record["data"]["interrupted"], 1)
                    self.assertEqual(result.record["data"].get("checked", 0), len(paths)-1)
                    self.assertNotIn("Checked ", result.terminal)
                    self.assertIn("Example worker stopped", result.message)
                    self.assertTrue(result.show)
                    self.assertEqual(result.summary["coverage_gaps"], 1)
                    self.assertEqual(result.summary["counts"]["error"], 1)
                    with closing(events.Log()) as log:
                        rows = log.recent(with_ids=True)
                    self.assertEqual(rows[0][1], "error")
                    self.assertEqual(rows[0][2], str(paths[-1]))
                    self.assertEqual(rows[0][-1]["rule_id"], "coverage.engine")
                    self.assertFalse(rows[0][-1]["scope"])
                    if labels != "stopped":
                        self.assertIn("Keep flagged files closed", result.message)
                        self.assertEqual(result.summary["total"], 2)
                        self.assertEqual(rows[1][1], "match" if labels.startswith("match") else "review")
                        if labels == "interrupted":
                            self.assertFalse(rows[1][4])

    def test_interruption_retains_previous_results_and_leaves_later_inputs_unknown(self):
        with ExitStack() as stack:
            paths = self.fixture(stack, ["ok", "review", "stopped", "ok"])
            result = self.scan(paths)
            visits = [args.args[0] for args in scanner.inspect_file.call_args_list]
            self.assertEqual(visits, paths[:3])
            self.assertEqual(result.record["data"]["checked"], 2)
            self.assertEqual(result.record["data"]["interrupted"], 1)
            self.assertEqual(result.summary["coverage_gaps"], 1)
            self.assertEqual(result.summary["counts"]["review"], 1)
            self.assertIn("remaining selections", result.terminal)

    def test_capacity_and_cancelled_controls(self):
        window = self.display("HearthAV · " + scanner.LOW_SCAN_MEMORY, 2)
        window.result.set_text.assert_called_once_with(scanner.LOW_SCAN_MEMORY)
        window.review_scan.set_visible.assert_called_once_with(False)
        for line in ("", "[REVIEW] Example note", "[LIMIT] Example note"):
            with self.subTest(line=line):
                window = self.display(line, -15)
                message = window.result.set_text.call_args.args[0]
                self.assertIn("Scan stopped", message)
                self.assertEqual("Keep flagged files closed" in message, line.startswith("[REVIEW]"))
                window.review_scan.set_visible.assert_called_once_with(bool(line))

    def test_warning_displayed_even_if_history_cannot_store_the_finding(self):
        with ExitStack() as stack:
            paths = self.fixture(stack, ["review"])
            with patch.object(events.Log, "emit", side_effect=OSError("Storage unavailable")):
                result = self.scan(paths)
            self.assertEqual(result.code, 2)
            self.assertEqual(result.summary["total"], 0)
            self.assertEqual(result.record["action"], "scan_interrupted")
            self.assertIn("Keep flagged files closed", result.message)
            self.assertIn("Could not save local history", result.message)

    def test_record_failure_still_explains_warning(self):
        with ExitStack() as stack:
            paths = self.fixture(stack, ["match"])
            original = events.Log.record

            def fail_completion(log, action, *args, **kwargs):
                if action == "scan_completed":
                    raise OSError("Storage unavailable")
                return original(log, action, *args, **kwargs)

            with patch.object(events.Log, "record", fail_completion):
                result = self.scan(paths)
            self.assertEqual(result.code, 2)
            self.assertIn("Keep flagged files closed", result.message)
            self.assertIn("Could not save local history", result.message)
            self.assertTrue(result.show)
            self.assertEqual(result.record["action"], "scan_interrupted")

    def test_partial_warning_remains_visible_in_advice_and_report(self):
        with ExitStack() as stack:
            result = self.scan(self.fixture(stack, ["partial"]))
            item = audit.invoke("hearthav_get_event", {"id": 1})
            self.assertTrue(item["event"]["coverage_gap"])
            self.assertFalse(item["decision"]["scope"])
            self.assertIn("incomplete", item["review_guidance"].lower())
            self.assertIn("incomplete", result.view["groups"][0]["guidance"].lower())
            self.assertIn("2 findings with incomplete coverage", result.exported)
            status = dict(heartbeat="unavailable", guard="unavailable", inventory="unavailable")
            timeline = audit.invoke("hearthav_investigate", {"id": 1})
            for view in (result.view, timeline):
                ident = view.get("focus_id")
                display = Mock(closed=False, review_id=ident, job=None, review_rows=[])
                self.window.display_review(display, view, status)
                label = next(row[-1] for row in display.review_rows if row[0] == "#1")
                self.assertIn("Incomplete check", label)
                index = next(i for i, row in enumerate(display.case_rows) if row["id"] == 1)
                display.case_index.return_value = index
                self.window.choose_case(display)
                self.assertIn("incomplete", display.review_advice.set_text.call_args.args[0].lower())
            with closing(events.Log()) as log:
                row = log.recent(with_ids=True)[-1]
            window = Mock()
            window.selected.return_value = row
            self.window.select(window, None)
            self.assertIn("incomplete", window.advice.set_text.call_args.args[0].lower())

    def test_group_advice_separates_limits_from_review(self):
        with ExitStack() as stack:
            result = self.scan(self.fixture(stack, ["mixed"]))
            group, = result.view["groups"]
            self.assertFalse(group["focus"]["coverage_gap"])
            self.assertEqual(group["gaps"], 1)
            self.assertIn("incomplete", group["guidance"].lower())
            report = investigation.render(investigation.local_view(), {}, ident=group["focus"]["id"])
            self.assertIn("Other findings in this group", " ".join(report.split()))
            window = Mock(review=result.view, review_id=None, case_rows=[group["focus"]])
            window.case_index.return_value = 0
            self.window.choose_case(window)
            self.assertIn(group["guidance"], window.review_advice.set_text.call_args.args[0])

    def export_fixture(self, stack):
        files = self.fixture(stack, ["ok", "ok"])
        with closing(events.Log()) as log:
            log.emit("match", files[0], MATCH[1])
            log.emit("review", files[1], inspection.ORIGIN_TCP + " (PID 42)", "a" * 64)
        gtk, worker = Mock(), Mock()
        pango = Mock()
        stack.enter_context(patch.dict(self.window.save_report.__globals__, Gtk=gtk, Pango=pango,
                                      threading=SimpleNamespace(Thread=worker)))
        box_globals = self.window.save_report.__globals__["box"].__globals__
        if box_globals is not self.window.save_report.__globals__:
            stack.enter_context(patch.dict(box_globals, Gtk=gtk, Pango=pango))
        window = Mock(closed=False, exporting=False, review_loading=False, job=None, review_rows=[],
                      review=None, review_id=None)
        for method in ("display_review", "choose_case", "set_exporting", "saved_report"):
            setattr(window, method, MethodType(getattr(self.window, method), window))
        return window, gtk, worker, files

    def report_page(self, stack, focus):
        window, gtk, worker, files = self.export_fixture(stack)
        self.window.load_review(window, focus)
        worker.call_args.kwargs["target"]()
        worker.reset_mock()
        window.case_index.return_value = next(i for i, item in enumerate(window.case_rows) if item["id"] == 2)
        window.choose_case()
        return window, gtk, worker, files

    def test_activity_export_keeps_filtered_selection_without_opening_investigate(self):
        with ExitStack() as stack:
            window, gtk, worker, files = self.export_fixture(stack)
            with closing(events.Log()) as log:
                window.records = log.recent(raw_paths=True, with_ids=True)
            window.visible_records = [window.records[1]]
            window.selected = MethodType(self.window.selected, window)
            model = Mock()
            model.get_path.return_value.get_indices.return_value = [0]
            window.table.get_selection.return_value.get_selected.return_value = (model, object())
            self.window.select(window, None)
            window.activity_export.set_sensitive.assert_called_with(True)
            destination = files[0].parent / "Activity reports"
            destination.mkdir()
            dialog = gtk.FileChooserNative.new.return_value
            dialog.get_filename.return_value = str(destination)

            def refresh_activity():
                window.visible_records = window.records
                self.window.select(window, None)
                window.activity_export.set_sensitive.assert_called_with(False)
                return gtk.ResponseType.ACCEPT

            dialog.run.side_effect = refresh_activity
            self.window.save_report(window, window.activity_export)
            self.assertEqual(gtk.FileChooserNative.new.call_args.args[2], gtk.FileChooserAction.SELECT_FOLDER)
            self.assertEqual(list(destination.iterdir()), [])
            worker.call_args.kwargs["target"]()
            report, = destination.iterdir()
            text = report.read_text()
            self.assertIn(str(files[0]), text)
            self.assertIn(MATCH[1], text)
            self.assertNotIn(str(files[1]), text)
            window.show_page.assert_not_called()
            window.load_review.assert_not_called()
            window.case_index.assert_not_called()
            window.activity_export.set_sensitive.assert_called_with(True)

    def test_activity_export_no_selection_cancel_and_replaced_record(self):
        with ExitStack() as stack:
            window, gtk, worker, files = self.export_fixture(stack)
            window.selected.return_value = None
            self.window.select(window, None)
            window.activity_export.set_sensitive.assert_called_with(False)
            self.window.save_report(window, window.activity_export)
            gtk.FileChooserNative.new.assert_not_called()
            with closing(events.Log()) as log:
                window.selected.return_value = log.recent(raw_paths=True, with_ids=True)[0]
            dialog = gtk.FileChooserNative.new.return_value
            dialog.run.return_value = gtk.ResponseType.CANCEL
            self.window.save_report(window, window.activity_export)
            worker.assert_not_called()
            window.activity_export.set_sensitive.assert_called_with(True)

            destination = files[0].parent / "Reports"
            destination.mkdir()
            dialog.run.return_value = gtk.ResponseType.ACCEPT
            dialog.get_filename.return_value = str(destination)
            self.window.save_report(window, window.activity_export)
            with closing(events.Log()) as log, log.db:
                log.db.execute("UPDATE events SET reason='replacement' WHERE id=2")
            worker.call_args.kwargs["target"]()
            self.assertEqual(list(destination.iterdir()), [])
            self.assertIn("finding changed", window.result.set_text.call_args.args[0])
            self.assertFalse(window.exporting)
            window.activity_export.set_sensitive.assert_called_with(True)

    def test_export_pins_selected_finding_from_queue_or_timeline(self):
        for focus in (None, 1):
            with self.subTest(focus=focus), ExitStack() as stack:
                window, gtk, worker, files = self.report_page(stack, focus)
                why = window.review_why.set_text.call_args.args[0]
                self.assertIn(str(files[1]), why)
                self.assertIn(inspection.ORIGIN_TCP, why)
                self.assertIn("PID 42", window.review_origin.set_text.call_args.args[0])
                evidence = window.review_evidence.set_text.call_args.args[0]
                self.assertIn("a" * 64, evidence)
                self.assertNotIn(inspection.ORIGIN_TCP, evidence)
                destination = files[0].parent / "Private reports"
                destination.mkdir()
                dialog = gtk.FileChooserNative.new.return_value
                dialog.get_filename.return_value = str(destination)

                def change_selection():
                    self.assertTrue(window.exporting)
                    window.case_index.return_value = next(
                        i for i, item in enumerate(window.case_rows) if item["id"] == 1)
                    return gtk.ResponseType.ACCEPT

                dialog.run.side_effect = change_selection
                self.window.save_report(window)
                self.window.save_report(window)
                gtk.FileChooserNative.new.assert_called_once()
                self.assertEqual(gtk.FileChooserNative.new.call_args.args[2], gtk.FileChooserAction.SELECT_FOLDER)
                dialog.set_local_only.assert_called_once_with(True)
                dialog.destroy.assert_called_once_with()
                self.assertEqual(list(destination.iterdir()), [])
                worker.call_args.kwargs["target"]()
                report, = destination.iterdir()
                text = report.read_text()
                self.assertIn(str(files[1]), text)
                self.assertNotIn(str(files[0]), text)
                gtk.Entry.assert_called_once_with(text=str(report), editable=False)
                self.assertFalse(window.exporting)
                self.assertIn(MATCH[1], window.review_why.set_text.call_args.args[0])

    def test_export_cancel_missing_folder_and_write_failure(self):
        with ExitStack() as stack:
            window, gtk, worker, files = self.report_page(stack, 1)
            dialog = gtk.FileChooserNative.new.return_value
            dialog.run.return_value = gtk.ResponseType.CANCEL
            self.window.save_report(window)
            dialog.destroy.assert_called_once_with()
            dialog.get_filename.assert_not_called()
            self.assertFalse(window.exporting)
            dialog.run.return_value = gtk.ResponseType.ACCEPT
            dialog.get_filename.side_effect = [None, OSError("unavailable"), str(files[0].parent / "missing")]
            for _ in range(2):
                self.window.save_report(window)
                worker.assert_not_called()
                self.assertFalse(window.exporting)
            self.window.save_report(window)
            worker.call_args.kwargs["target"]()
            self.assertFalse(window.exporting)
            self.assertIn("Could not save", window.result.set_text.call_args.args[0])
            self.assertTrue(window.export_report.set_sensitive.call_args.args[0])
            window.case_index.return_value = None
            window.choose_case()
            self.assertFalse(window.export_report.set_sensitive.call_args.args[0])

    def test_quick_targets_are_selected_once(self):
        with ExitStack() as stack:
            paths = self.fixture(stack, ["ok", "review"])
            scanner.desktop_dirs.side_effect = [[paths[0]], [paths[1]]]
            result = self.scan(paths, quick=True)
            scanner.desktop_dirs.assert_called_once()
            self.assertEqual(scanner.inspect_file.call_args.args[0], paths[0])
            self.assertEqual(result.record["data"]["scope"], ledger.digest([str(paths[0])]))
            self.assertEqual(result.code, 0)

    def test_repeated_reviews_count_this_scan_even_when_history_merges(self):
        with ExitStack() as stack:
            paths = self.fixture(stack, ["review", "limit"])
            for _ in range(2):
                result = self.scan(paths)
                self.assertEqual(result.code, 2)
                self.assertEqual(result.summary["total"], 2)
                self.assertEqual(result.record["data"]["review"], 1)
                self.assertEqual(result.record["data"]["limit"], 1)


if __name__ == "__main__":
    unittest.main()
