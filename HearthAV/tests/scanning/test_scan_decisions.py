#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Baseline comparison fixtures for scan evidence, CLI accounting, monitor requests and history."""
from collections import Counter
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import inspection
import monitor
import preferences
import response
import scanner


REVIEW = ("review", "ClamAV · Example.Note")
MATCH = ("match", "ClamAV · Example.Inert")
OVERSIZE = ("limit", inspection.OVERSIZE)
CLAM_BUDGET = ("limit", "ClamAV could not fully inspect this file. Heuristics.Limits.Exceeded.MaxFileSize")
PROBE_PARTIAL = ("limit", inspection.PROBE_PARTIAL)
LOCKED = ("limit", inspection.ARCHIVE_LOCKED)
CLAM_LOCKED = ("limit", "ClamAV could not fully inspect this file. Heuristics.Encrypted.Zip")
PARSER_ERROR = ("error", inspection.RULES_FAILED)
INLINE_INCOMPLETE = ("review", "ClamAV · Example.Note / incomplete: Example unavailable")
SCRIPT_GAP = ("limit", inspection.SCRIPT_GAP)
SHA_INERT = hashlib.sha256(b"inert fixture").hexdigest()


def _desktop_scan_facts():
    gtk = SimpleNamespace(Window=object, TreePath=SimpleNamespace(new_from_indices=tuple))
    repository = SimpleNamespace(
        Gtk=gtk, Pango=None, Gdk=None, Gio=None,
        GLib=SimpleNamespace(Error=RuntimeError, idle_add=lambda fn, *args: fn(*args)),
    )
    no_ui = {
        "gi": Mock(repository=repository), "gi.repository": repository, "alloy": Mock(),
        "bash_inspector": Mock(), "offline_ui": Mock(), "voices": Mock(), "vault": Mock(),
    }
    with patch.dict(sys.modules, no_ui):
        return runpy.run_path(str(_paths.source_path("desktop.py")))["scan_facts"]


class ScanDecisionComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan_facts = staticmethod(_desktop_scan_facts())

    def _run_cli(self, file_specs, *, quick=False, extra_patches=()):
        """Run `hearthav scan` in an isolated temporary home and return exit, output and ledger."""
        with ExitStack() as stack:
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
            enter(patch.object(scanner, "Engine")).return_value.__enter__.return_value.info = {
                "db_time": time.time()
            }
            enter(patch.object(sys, "path", list(sys.path)))

            paths = []
            outcomes = {}
            for index, spec in enumerate(file_specs):
                kind = spec["kind"]
                path = home / f"sample-{index + 1}.bin"
                if kind == "empty_dir":
                    path.mkdir()
                elif kind != "absent":
                    path.write_bytes(b"inert fixture")
                paths.append(path)
                outcomes[path] = spec

            def fake_inspect(path, engine):
                spec = outcomes[path]
                kind = spec["kind"]
                if kind == "denied":
                    raise PermissionError(13, "Permission denied")
                if kind == "interrupted":
                    raise scanner.ScanInterrupted(RuntimeError("Worker stopped"), spec["findings"])
                if kind == "stopped":
                    raise RuntimeError("Worker stopped")
                hits = list(spec["findings"])
                sha = SHA_INERT if any(lvl in ("match", "review") for lvl, _ in hits) else ""
                return hits, sha, scanner.stamp(path.stat())

            enter(patch.object(scanner, "inspect_file", side_effect=fake_inspect))
            enter(patch.object(scanner, "desktop_dirs", return_value=paths))
            for cm in extra_patches:
                enter(cm)

            out = io.StringIO()
            previous_umask = os.umask(0o077)
            try:
                argv = [str(ROOT / "hearthav"), "scan"] + ([] if quick else [str(p) for p in paths])
                with patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(out), \
                        self.assertRaises(SystemExit) as raised:
                    runpy.run_path(str(ROOT / "hearthav"), run_name="__main__")
            finally:
                os.umask(previous_umask)

            with closing(events.Log()) as log:
                recent = log.recent(with_ids=True)
                activity = audit.invoke("hearthav_activity", {})
                summary = audit.invoke("hearthav_summary", {})
            return SimpleNamespace(
                code=raised.exception.code,
                output=out.getvalue(),
                record=activity["activity"][-1],
                summary=summary,
                recent=recent,
                paths=paths,
            )

    def _run_monitor(self, findings, *, emit_result=True, responder_enabled=True, db_current=True):
        """Run `monitor.Scans.check` on one Download fixture with identical inert findings."""
        with ExitStack() as stack:
            enter = stack.enter_context
            home = Path(enter(tempfile.TemporaryDirectory()))
            state = home / ".local/state/hearthav"
            downloads = home / "Downloads"
            downloads.mkdir()
            target = downloads / "sample.bin"
            target.write_bytes(b"inert fixture")
            target.chmod(0o600)

            enter(patch.multiple(scanner, HOME=home, STATE=state))
            enter(patch.object(events, "STATE", state))
            enter(patch.object(preferences, "STATE", state))
            enter(patch.object(guard, "local_anchor", return_value=None))
            enter(patch.object(guard, "managed_generation", return_value=None))

            tag = scanner.stamp(target.stat())
            sha = SHA_INERT if any(lvl in ("match", "review") for lvl, _ in findings) else ""
            tasks = Mock()
            wake = Mock()
            emitted = []

            def fake_emit(level, path, reason, digest=""):
                emitted.append((level, path, reason, digest))
                return emit_result

            worker = monitor.Scans(tasks, fake_emit, wake=wake)
            worker.settings = preferences.DEFAULTS | {"auto_quarantine": responder_enabled}
            worker.responder = Mock() if responder_enabled else None
            db_time = time.time() if db_current else 0
            engine = SimpleNamespace(info={"db_time": db_time}, db=("daily", tag))

            # This comparison exercises completed, stable files. Keep the
            # clock outside the one-second guard for concurrent edits.
            with patch.object(monitor.time, "time", return_value=tag[4] / 1e9 + 2.0), \
                    patch.object(monitor, "inspect_file", return_value=(list(findings), sha, tag)), \
                    patch.object(response, "request", return_value=42) as req:
                worker.check(target, engine)

            return SimpleNamespace(
                counts=dict(worker.counts),
                cached=target in worker.cache,
                sweep_completed=tasks.complete_sweep.called,
                request_calls=list(req.call_args_list),
                request_id=worker.request_id,
                wake_calls=wake.call_count,
                emitted=emitted,
            )

    def test_comparison_table_across_scanner_cli_and_monitor(self):
        """Phase 3 Section 2 table, including both orders for same-file mixed observations."""
        # (name, findings, exp_incomplete, exp_sampling, exp_cli_exit, exp_unknown, exp_req, exp_wake)
        cases = (
            ("no_finding", [], False, False, 0, 0, False, 0),
            ("review_only", [REVIEW], False, False, 1, 0, False, 0),
            ("complete_match", [MATCH], False, False, 1, 0, True, 1),
            ("oversize_only", [OVERSIZE], True, True, 0, 1, False, 0),
            ("clam_budget_only", [CLAM_BUDGET], True, True, 0, 1, False, 0),
            ("oversize_then_match", [OVERSIZE, MATCH], True, True, 1, 1, False, 1),
            ("match_then_oversize", [MATCH, OVERSIZE], True, True, 1, 1, False, 1),
            ("clam_budget_then_match", [CLAM_BUDGET, MATCH], True, True, 1, 1, False, 1),
            ("match_then_clam_budget", [MATCH, CLAM_BUDGET], True, True, 1, 1, False, 1),
            ("probe_partial_only", [PROBE_PARTIAL], True, True, 2, 1, False, 0),
            ("probe_partial_then_match", [PROBE_PARTIAL, MATCH], True, True, 2, 1, False, 1),
            ("match_then_probe_partial", [MATCH, PROBE_PARTIAL], True, True, 2, 1, False, 1),
            ("script_gap_only", [SCRIPT_GAP], True, True, 2, 1, False, 0),
            ("locked_archive", [LOCKED], True, False, 2, 1, False, 0),
            ("clam_locked_archive", [CLAM_LOCKED], True, False, 2, 1, False, 0),
            ("parser_error_then_match", [PARSER_ERROR, MATCH], True, False, 2, 1, False, 1),
            ("match_then_parser_error", [MATCH, PARSER_ERROR], True, False, 2, 1, False, 1),
            ("inline_incomplete_review", [INLINE_INCOMPLETE], True, False, 2, 1, False, 0),
            ("review_then_probe_partial", [REVIEW, PROBE_PARTIAL], True, True, 2, 1, False, 0),
            ("probe_partial_then_review", [PROBE_PARTIAL, REVIEW], True, True, 2, 1, False, 0),
        )
        for name, findings, exp_inc, exp_samp, exp_exit, exp_unk, exp_req, exp_wake in cases:
            with self.subTest(case=name):
                self.assertEqual(scanner.incomplete(findings), exp_inc)
                self.assertEqual(scanner.is_sampling_only(findings), exp_samp)

                cli = self._run_cli([{"kind": "file", "findings": findings}])
                self.assertEqual(cli.code, exp_exit)
                self.assertEqual(cli.record["action"], "scan_completed")
                self.assertEqual(cli.record["data"]["exit_code"], exp_exit)
                self.assertEqual(cli.record["data"]["checked"], 1)
                expected_levels = Counter(lvl for lvl, _ in findings)
                for lvl in ("match", "review", "limit", "error"):
                    self.assertEqual(cli.record["data"].get(lvl, 0), expected_levels[lvl])
                summary_line = [ln for ln in cli.output.splitlines() if ln.startswith("Checked ")][-1]
                checked_text, _ = self.scan_facts(summary_line)
                self.assertEqual(checked_text, "Checked 1 file")

                mon = self._run_monitor(findings)
                self.assertEqual(mon.counts.get("checked", 0), 1)
                self.assertEqual(mon.counts.get("unknown", 0), exp_unk)
                self.assertEqual(bool(mon.request_calls), exp_req)
                self.assertEqual(mon.request_id, 42 if exp_req else 0)
                self.assertEqual(mon.wake_calls, exp_wake)
                self.assertEqual(len(mon.emitted), len(findings))
                has_error = any(lvl == "error" for lvl, _ in findings)
                self.assertEqual(mon.cached, not has_error)
                self.assertEqual(mon.sweep_completed, not findings)

    def test_same_file_order_invariance_across_cli_and_monitor(self):
        pairs = (
            ([OVERSIZE, MATCH], [MATCH, OVERSIZE]),
            ([PROBE_PARTIAL, MATCH], [MATCH, PROBE_PARTIAL]),
            ([PARSER_ERROR, MATCH], [MATCH, PARSER_ERROR]),
            ([REVIEW, PROBE_PARTIAL], [PROBE_PARTIAL, REVIEW]),
        )
        for first, second in pairs:
            with self.subTest(pair=(first, second)):
                c1 = self._run_cli([{"kind": "file", "findings": first}])
                c2 = self._run_cli([{"kind": "file", "findings": second}])
                self.assertEqual(c1.code, c2.code)
                self.assertEqual(
                    {k: v for k, v in c1.record["data"].items() if k != "scope"},
                    {k: v for k, v in c2.record["data"].items() if k != "scope"},
                )
                self.assertEqual(c1.summary["counts"], c2.summary["counts"])
                self.assertEqual(c1.summary["coverage_gaps"], c2.summary["coverage_gaps"])

                m1 = self._run_monitor(first)
                m2 = self._run_monitor(second)
                self.assertEqual(m1.counts, m2.counts)
                self.assertEqual(m1.cached, m2.cached)
                self.assertEqual(m1.sweep_completed, m2.sweep_completed)
                self.assertEqual(bool(m1.request_calls), bool(m2.request_calls))
                self.assertEqual(m1.wake_calls, m2.wake_calls)

    def test_cli_multi_file_quick_optional_and_empty_selections(self):
        # Multiple files: clean + oversize + match -> exit 1 (oversize is CLI-budget sampled).
        res = self._run_cli([
            {"kind": "file", "findings": []},
            {"kind": "file", "findings": [OVERSIZE]},
            {"kind": "file", "findings": [MATCH]},
        ])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.record["data"]["checked"], 3)
        self.assertEqual(res.record["data"]["sampled"], 1)
        self.assertEqual(res.record["data"]["match"], 1)
        self.assertEqual(res.record["data"].get("partial", 0), 0)

        # Multiple files: clean + probe_partial + match -> exit 2 (probe_partial is hard_limit + partial).
        res2 = self._run_cli([
            {"kind": "file", "findings": []},
            {"kind": "file", "findings": [PROBE_PARTIAL]},
            {"kind": "file", "findings": [MATCH]},
        ])
        self.assertEqual(res2.code, 2)
        self.assertEqual(res2.record["data"]["partial"], 1)
        self.assertEqual(res2.record["data"]["hard_limit"], 1)

        # No selected files (empty dir) -> exit 2.
        empty = self._run_cli([{"kind": "empty_dir", "findings": []}])
        self.assertEqual(empty.code, 2)
        self.assertEqual(empty.record["data"]["checked"], 0)
        self.assertIn("No regular files inspected.", empty.output)

        # Optional missing quick-scan target alongside a clean file succeeds in quick mode, fails in explicit mode.
        quick_res = self._run_cli(
            [{"kind": "absent", "findings": []}, {"kind": "file", "findings": []}],
            quick=True,
        )
        self.assertEqual(quick_res.code, 0)
        self.assertEqual(quick_res.record["data"]["checked"], 1)
        self.assertEqual(quick_res.record["data"].get("error", 0), 0)

        explicit_res = self._run_cli(
            [{"kind": "absent", "findings": []}, {"kind": "file", "findings": []}],
            quick=False,
        )
        self.assertEqual(explicit_res.code, 2)
        self.assertEqual(explicit_res.record["data"]["checked"], 1)
        self.assertEqual(explicit_res.record["data"]["error"], 1)

    def test_suppression_preserves_per_file_partial_count_and_blocks_monitor_request(self):
        # CLI computes partial before suppression; Log.emit returning False hides visible row counts only.
        cli = self._run_cli(
            [{"kind": "file", "findings": [PROBE_PARTIAL]}],
            extra_patches=(patch.object(events.Log, "emit", return_value=False),),
        )
        self.assertEqual(cli.code, 2)
        self.assertEqual(cli.record["data"]["partial"], 1)
        self.assertEqual(cli.record["data"].get("limit", 0), 0)
        self.assertEqual(cli.record["data"].get("hard_limit", 0), 0)

        # Monitor with exact suppression (emit returns False): no count, no request, no wake.
        mon_suppressed = self._run_monitor([MATCH], emit_result=False)
        self.assertEqual(mon_suppressed.counts.get("match", 0), 0)
        self.assertFalse(mon_suppressed.request_calls)
        self.assertEqual(mon_suppressed.wake_calls, 0)

        # Monitor with real Log.emit: coalesced duplicate still returns True, exact approval returns False.
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            state = home / ".local/state/hearthav"
            target = home / "Downloads" / "dup.bin"
            target.parent.mkdir()
            target.write_bytes(b"inert fixture")
            with patch.multiple(scanner, HOME=home, STATE=state), \
                    patch.object(events, "STATE", state), \
                    patch.object(guard, "local_anchor", return_value=None):
                with closing(events.Log()) as log:
                    first = log.emit("match", target, MATCH[1], SHA_INERT)
                    second = log.emit("match", target, MATCH[1], SHA_INERT)
                    self.assertTrue(first)
                    self.assertTrue(second)  # Coalesced duplicate still returns True (truthy row id).
                    row = log.recent(with_ids=True)[0]
                    log.decide(row[5], row[6]["review_token"], True)
                    suppressed = log.emit("match", target, MATCH[1], SHA_INERT)
                    self.assertIs(suppressed, False)
                    # Approval suppression writes a suppressed activity record.
                    actions = [
                        r[0] for r in log.db.execute("SELECT action FROM activity ORDER BY seq").fetchall()
                    ]
                    self.assertIn("suppressed", actions)

    def test_interrupted_and_failed_journal_writes(self):
        interrupted = self._run_cli([
            {"kind": "file", "findings": [REVIEW]},
            {"kind": "interrupted", "findings": [MATCH]},
        ])
        self.assertEqual(interrupted.code, 2)
        self.assertEqual(interrupted.record["action"], "scan_interrupted")
        self.assertEqual(interrupted.record["data"]["checked"], 1)
        self.assertEqual(interrupted.record["data"]["interrupted"], 1)
        self.assertEqual(interrupted.record["data"]["match"], 1)
        self.assertEqual(interrupted.record["data"]["review"], 1)
        self.assertEqual(interrupted.record["data"]["error"], 1)

        failed_emit = self._run_cli(
            [{"kind": "file", "findings": [MATCH, PROBE_PARTIAL]}],
            extra_patches=(patch.object(events.Log, "emit", side_effect=OSError("disk full")),),
        )
        self.assertEqual(failed_emit.code, 2)
        self.assertEqual(failed_emit.record["action"], "scan_interrupted")
        # Both findings were still printed to terminal despite history failure.
        self.assertIn("[MATCH]", failed_emit.output)
        self.assertIn("[LIMIT]", failed_emit.output)
        self.assertEqual(failed_emit.record["data"]["match"], 1)
        self.assertEqual(failed_emit.record["data"]["hard_limit"], 1)


class FileInspectionViewTests(unittest.TestCase):
    def test_file_inspection_is_immutable_and_matches_scanner_helpers(self):
        view = scanner.FileInspection.from_raw([PROBE_PARTIAL, MATCH], SHA_INERT, (1, 2, 3, 4, 5, 0o100600))
        self.assertIsInstance(view.findings, tuple)
        self.assertEqual(view.findings, (PROBE_PARTIAL, MATCH))
        self.assertEqual(view.sha, SHA_INERT)
        self.assertEqual(view.stamp, (1, 2, 3, 4, 5, 0o100600))
        self.assertFalse(hasattr(view, "authorized"))
        self.assertFalse(hasattr(view, "raw_bytes"))
        with self.assertRaises(AttributeError):
            view.sha = ""  # type: ignore[misc]
        self.assertEqual(view.as_tuple(), ([PROBE_PARTIAL, MATCH], SHA_INERT, (1, 2, 3, 4, 5, 0o100600)))

        # Empty digest and missing stamp are preserved faithfully.
        empty_view = scanner.FileInspection.from_raw([], "", None)
        self.assertEqual(empty_view.as_tuple(), ([], "", None))
        self.assertFalse(empty_view.incomplete)
        self.assertFalse(empty_view.has_hard_error)
        self.assertFalse(empty_view.has_locked_archive)
        self.assertFalse(empty_view.sampling_only)

        for findings in (
            [],
            [REVIEW],
            [MATCH],
            [OVERSIZE],
            [OVERSIZE, MATCH],
            [PROBE_PARTIAL],
            [LOCKED],
            [CLAM_LOCKED],
            [PARSER_ERROR, MATCH],
            [INLINE_INCOMPLETE],
        ):
            v = scanner.FileInspection.from_raw(findings)
            self.assertEqual(v.incomplete, scanner.incomplete(findings))
            self.assertEqual(v.has_hard_error, scanner.has_hard_error(findings))
            self.assertEqual(v.has_locked_archive, scanner.has_locked_archive(findings))
            self.assertEqual(v.sampling_only, scanner.is_sampling_only(findings))
            self.assertEqual(scanner.incomplete(v), scanner.incomplete(findings))
            self.assertEqual(scanner.is_sampling_only(v), scanner.is_sampling_only(findings))

    def test_inspect_file_preserves_tuple_api_over_real_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "clean.txt"
            sample.write_bytes(b"ordinary inert fixture\n")
            engine = SimpleNamespace(scan=lambda fd: MATCH)
            view = scanner._inspect_file(sample, engine)
            raw = scanner.inspect_file(sample, engine)
            self.assertEqual(view.as_tuple(), raw)
            self.assertEqual(len(view.stamp), 6)
            self.assertEqual(view.sha, hashlib.sha256(b"ordinary inert fixture\n").hexdigest())
            self.assertTrue(view.has_match(MATCH[1]))

            # Identity error drops digest and stamp while retaining prior findings.
            with patch.object(scanner, "_identity_error", return_value="File changed during inspection. Rescan required."):
                changed = scanner._inspect_file(sample, engine)
            self.assertEqual(changed.sha, "")
            self.assertIsNone(changed.stamp)
            self.assertEqual(changed.findings[-1][0], "error")
            self.assertTrue(changed.has_match(MATCH[1]))


class ManualAccountingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = runpy.run_path(str(ROOT / "hearthav"))
        cls.scan_facts = staticmethod(_desktop_scan_facts())

    def test_partial_predicate_distinguishes_cli_budget_from_scanner_sampling(self):
        is_partial = self.cli["_is_partial_file"]
        self.assertFalse(is_partial(scanner.FileInspection.from_raw([])))
        self.assertFalse(is_partial(scanner.FileInspection.from_raw([OVERSIZE])))
        self.assertFalse(is_partial(scanner.FileInspection.from_raw([CLAM_BUDGET, MATCH])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([PROBE_PARTIAL])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([SCRIPT_GAP])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([LOCKED])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([CLAM_LOCKED])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([INLINE_INCOMPLETE])))
        self.assertTrue(is_partial(scanner.FileInspection.from_raw([PARSER_ERROR])))

    def test_counter_exit_precedence_and_summary_compatibility(self):
        count_visible = self.cli["_count_visible_finding"]
        exit_code = self.cli["_manual_exit_code"]
        format_summary = self.cli["_format_scan_summary"]

        # Clean scan with only CLI-budget sample -> exit 0, summary parses cleanly.
        counts = Counter(checked=1)
        count_visible(counts, *OVERSIZE)
        self.assertEqual(counts["sampled"], 1)
        self.assertEqual(counts["hard_limit"], 0)
        self.assertEqual(exit_code(counts), 0)
        lines = format_summary(counts)
        self.assertEqual(len(lines), 1)
        self.assertEqual(self.scan_facts(lines[0]), ("Checked 1 file", ["1 sampled"]))

        # Budget sample + match -> exit 1.
        count_visible(counts, *MATCH)
        self.assertEqual(exit_code(counts), 1)
        self.assertEqual(self.scan_facts(format_summary(counts)[0]), ("Checked 1 file", ["1 match", "1 sampled"]))

        # Hard gap (locked, hard_limit, partial, error, unchecked, or 0 checked) beats warnings -> exit 2.
        for field in ("error", "locked", "hard_limit", "partial", "unchecked"):
            gap_counts = Counter(checked=1, match=1, **{field: 1})
            self.assertEqual(exit_code(gap_counts), 2)
        self.assertEqual(exit_code(Counter(checked=0)), 2)
        empty_lines = format_summary(Counter(checked=0))
        self.assertEqual(len(empty_lines), 2)
        self.assertEqual(empty_lines[1], "No regular files inspected.")
        self.assertEqual(self.scan_facts(empty_lines[0]), ("No files checked", []))


class MonitorRequestPredicateTests(unittest.TestCase):
    def test_request_predicate_requires_every_explicit_fact(self):
        stamp = (1, 2, 3, 4, 5, 0o100600)
        clean_match = scanner.FileInspection.from_raw([MATCH], SHA_INERT, stamp)
        opt_in = preferences.DEFAULTS | {"auto_quarantine": True}
        pause_only = preferences.DEFAULTS | {"pause_process": True}
        opt_out = dict(preferences.DEFAULTS)

        self.assertTrue(monitor.should_request_response(
            clean_match, "match", settings=opt_in, has_responder=True, definitions_current=True
        ))
        self.assertTrue(monitor.should_request_response(
            clean_match, "match", settings=pause_only, has_responder=True, definitions_current=True
        ))
        # Missing any single precondition refuses a request.
        self.assertFalse(monitor.should_request_response(
            clean_match, "review", settings=opt_in, has_responder=True, definitions_current=True
        ))
        self.assertFalse(monitor.should_request_response(
            clean_match, "match", settings=opt_out, has_responder=True, definitions_current=True
        ))
        self.assertFalse(monitor.should_request_response(
            clean_match, "match", settings=opt_in, has_responder=False, definitions_current=True
        ))
        self.assertFalse(monitor.should_request_response(
            clean_match, "match", settings=opt_in, has_responder=True, definitions_current=False
        ))
        self.assertFalse(monitor.should_request_response(
            scanner.FileInspection.from_raw([MATCH], "", stamp),
            "match", settings=opt_in, has_responder=True, definitions_current=True,
        ))
        self.assertFalse(monitor.should_request_response(
            scanner.FileInspection.from_raw([MATCH], SHA_INERT, None),
            "match", settings=opt_in, has_responder=True, definitions_current=True,
        ))
        for partial in ([OVERSIZE, MATCH], [PROBE_PARTIAL, MATCH], [PARSER_ERROR, MATCH], [INLINE_INCOMPLETE, MATCH]):
            view = scanner.FileInspection.from_raw(partial, SHA_INERT, stamp)
            self.assertFalse(monitor.should_request_response(
                view, "match", settings=opt_in, has_responder=True, definitions_current=True
            ))

    def test_cache_and_sweep_predicates_match_monitor_invariants(self):
        stamp = (1, 2, 3, 4, 5, 0o100600)
        clean = scanner.FileInspection.from_raw([], "", stamp)
        sampled = scanner.FileInspection.from_raw([OVERSIZE], "", stamp)
        errored = scanner.FileInspection.from_raw([PARSER_ERROR], "", stamp)
        matched = scanner.FileInspection.from_raw([MATCH], SHA_INERT, stamp)

        self.assertTrue(monitor.should_cache_inspection(clean, revision_matches=True))
        self.assertFalse(monitor.should_cache_inspection(clean, revision_matches=False))
        self.assertTrue(monitor.should_cache_inspection(sampled, revision_matches=True))
        self.assertFalse(monitor.should_cache_inspection(errored, revision_matches=True))
        self.assertFalse(monitor.should_cache_inspection(
            scanner.FileInspection.from_raw([], "", None), revision_matches=True
        ))

        self.assertTrue(monitor.should_complete_sweep(clean, has_responder=True))
        self.assertFalse(monitor.should_complete_sweep(sampled, has_responder=False))
        self.assertTrue(monitor.should_complete_sweep(matched, has_responder=False))
        self.assertFalse(monitor.should_complete_sweep(matched, has_responder=True))


if __name__ == "__main__":
    unittest.main()
