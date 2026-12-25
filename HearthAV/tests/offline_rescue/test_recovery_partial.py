#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone recovery output on inert files with mocked device and worker interfaces."""
from contextlib import contextmanager, ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline_report
import recovery as r


class Receiver(io.BytesIO):
    def __init__(self, chunk):
        super().__init__()
        self.chunk = chunk
        self.writes = 0

    def write(self, data):
        self.writes += 1
        return super().write(data[:self.chunk])


class Output(unittest.TestCase):
    def setUp(self):
        self.report = dict(submitted=1, matches=1, reviews=0, gaps=0, incomplete=False,
                           note="Synthetic notice")
        self.messages = []
        stop = patch.object(r, "CANCELLED", False)
        stop.start()
        self.addCleanup(stop.stop)
        mock = patch.object(r, "notify", side_effect=self.messages.append)
        mock.start()
        self.addCleanup(mock.stop)

    def test_successful_short_writes_include_every_byte_before_digest(self):
        output = Receiver(9)
        expected = r.encode(self.report) + b"\n"
        with patch.object(output, "flush", wraps=output.flush) as flush:
            self.assertEqual(r.write_report(self.report, output), 3)
            flush.assert_called_once()
        self.assertEqual(output.getvalue(), expected)
        self.assertEqual(output.writes, (len(expected)+8)//9)
        self.assertEqual(self.messages[-1], "Report SHA-256 " + hashlib.sha256(expected).hexdigest())

    def test_stalled_or_invalid_writes_never_announce_delivery(self):
        for reply in (None, False, True, 0, -1, 100000):
            output = Mock()
            output.write.return_value = reply
            with self.subTest(reply=reply), self.assertRaises((OSError, ValueError)):
                r.write_report(self.report, output)
            output.write.assert_called_once()
            output.flush.assert_not_called()
        self.assertEqual(self.messages, [])

    def test_interrupted_delivery_never_restarts_or_announces_a_digest(self):
        output = Receiver(13)
        write = output.write

        def interrupted(data):
            if output.writes:
                raise OSError("delivery interrupted")
            return write(data)

        with patch.object(output, "write", side_effect=interrupted), self.assertRaises(OSError):
            r.write_report(self.report, output)
        self.assertEqual(output.getvalue(), r.encode(self.report)[:13])
        result = Receiver(1024)
        with patch.object(result, "flush", side_effect=OSError("flush failed")), self.assertRaises(OSError):
            r.write_report(self.report, result)
        self.assertEqual(result.writes, 1)
        self.assertEqual(self.messages, [])


class InterruptedScan(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.first = self.home / "root/boot/System.map-1"
        self.second = self.home / "boot/document"
        for path in (self.first, self.second):
            path.parent.mkdir(parents=True)
            path.write_bytes(b"inert")
        self.args = r.parse(["--device", "/dev/loop7", "--boot", "/dev/loop8"])
        self.messages, self.teardown = [], []
        self.output = Receiver(11)
        self.worker_error = self.release_error = None
        self.now = 2_000_000_000
        self.info = dict(engine="1.5.5", landlock=3, database=11, db_time=self.now, signatures=2)
        self.good = ["a"*64, [["match", "Synthetic match"], ["review", "Synthetic review"]]]
        self.clean = ["b"*64, []]
        enter(patch.object(r, "CANCELLED", False))
        enter(patch.object(r.time, "time", side_effect=lambda: self.now))
        enter(patch.object(r, "notify", side_effect=self.messages.append))
        enter(patch.object(r, "source", side_effect=lambda path: (int(path[-1]), 2, 3)))
        enter(patch.object(r, "isolated_lvm", return_value="fixture"))
        enter(patch.object(r, "tool"))
        enter(patch.object(r, "scan_folder", return_value=self.home))
        enter(patch.object(r, "new_mapping", side_effect=lambda scope, dev: ("fixture", dev)))
        enter(patch.object(r, "mount", side_effect=self.mount))
        enter(patch.object(r, "analyzer", self.analyzer))
        enter(patch.object(r.socket, "send_fds"))
        self.packet = enter(patch.object(r, "packet", side_effect=[self.good, self.clean]))
        enter(patch.object(r.subprocess, "Popen", side_effect=AssertionError("unexpected command")))

    @contextmanager
    def analyzer(self):
        try:
            yield r.greeting(self.info), object()
        finally:
            self.teardown.append("worker")
            if self.worker_error:
                raise self.worker_error

    def mount(self, scope, key, *_):
        def release():
            self.teardown.append(key)
            if self.release_error and key == "boot":
                raise self.release_error

        fd = os.open(self.home / key, r.DIR)
        scope.callback(release)
        scope.callback(os.close, fd)
        return fd

    def emit(self):
        return r.write_report(r.session(self.args, retain_partial=True), self.output)

    def delivered(self, expected):
        self.assertEqual(self.emit(), expected)
        self.assertEqual(self.teardown, ["worker", "boot", "root"])
        raw = self.output.getvalue()
        self.assertEqual(raw.count(b"\n"), 1)
        self.assertEqual(self.messages[-1], "Report SHA-256 " + hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.first.read_bytes(), b"inert")
        self.assertEqual(self.second.read_bytes(), b"inert")
        return json.loads(raw)

    def partial(self, status="failed", submitted=1):
        doc = self.delivered(2)
        self.assertEqual(doc["format"], "hearthav-recovery-v1")
        self.assertEqual(doc["status"], status)
        self.assertIs(doc["partial"], True)
        self.assertIs(doc["incomplete"], True)
        self.assertGreaterEqual(doc["gaps"], 1)
        self.assertEqual(doc["submitted"], submitted)
        self.assertEqual((doc["matches"], doc["reviews"]), (1, 1))
        self.assertEqual(doc["first_matches"][0]["path"], "root/boot/System.map-1")
        self.assertEqual(doc["protected_files"]["root/boot/System.map-1"]["sha256"], "a"*64)
        self.assertIn("partial", self.messages[-2].lower())
        # The request-bound startup and Rescue viewer cannot import this report.
        with self.assertRaises(ValueError):
            offline_report.decode(self.output.getvalue())
        return doc

    def test_invalid_reply_keeps_only_the_earlier_accepted_evidence(self):
        self.packet.side_effect = [self.good, ["not a digest", [["match", "Rejected reply"]]]]
        self.partial()
        self.assertNotIn(b"Rejected reply", self.output.getvalue())

    def test_worker_transport_failure_retains_prior_evidence(self):
        self.packet.side_effect = [self.good, BrokenPipeError("fixture pipe closed")]
        self.partial()

    def test_cooperative_stop_after_final_reply_stays_fatal(self):
        def reply(_):
            if self.packet.call_count == 1:
                return self.good
            r.cancel()
            return self.clean
        self.packet.side_effect = reply
        self.partial("cancelled", 2)

    def test_keyboard_interruption_while_waiting_for_second_result(self):
        self.packet.side_effect = [self.good, KeyboardInterrupt()]
        self.partial("cancelled")

    def test_release_error_precedes_cancellation_and_preserves_earlier_records(self):
        self.packet.side_effect = [self.good, KeyboardInterrupt()]
        self.release_error = ValueError("release diagnostic")
        self.partial()
        self.assertIn("release diagnostic", str(self.messages))
        self.assertNotIn(b"release diagnostic", self.output.getvalue())

    def test_worker_exit_failure_after_all_replies_stays_fatal(self):
        self.worker_error = subprocess.CalledProcessError(2, "fixture-worker")
        self.partial(submitted=2)

    def test_size_budget_stop_without_a_finding_still_marks_partial(self):
        self.packet.side_effect = [self.clean]
        with patch.object(r, "MAX_BYTES", 5):
            doc = self.delivered(2)
        self.assertEqual(doc["submitted"], 1)
        self.assertEqual(doc["matches"], 0)
        self.assertEqual(doc["status"], "failed")
        self.assertTrue(doc["partial"] and doc["incomplete"] and doc["gaps"])

    def test_no_reply_keeps_failure_without_fabricated_report(self):
        self.packet.side_effect = ValueError("no reply")
        with self.assertRaisesRegex(ValueError, "no reply"):
            self.emit()
        self.assertEqual(self.output.getvalue(), b"")
        self.assertNotIn("Report SHA-256", str(self.messages))

    def test_invalid_scanner_greeting_never_yields_a_report(self):
        self.info["landlock"] = 0
        with self.assertRaisesRegex(ValueError, "Invalid scanner startup"):
            self.emit()
        self.packet.assert_not_called()
        self.assertEqual(self.output.getvalue(), b"")

    def test_direct_session_keeps_original_error_and_cleanup_order(self):
        self.worker_error = OSError("fixture shutdown")
        with self.assertRaisesRegex(OSError, "fixture shutdown"):
            r.session(self.args)
        self.assertEqual(self.teardown, ["worker", "boot", "root"])

    def test_normal_findings_keep_existing_result_shape_and_code(self):
        doc = self.delivered(3)
        self.assertFalse(doc["incomplete"])
        self.assertEqual(doc["submitted"], 2)
        self.assertNotIn("partial", doc)
        self.assertNotIn("status", doc)

    def test_healthy_empty_finding_set_remains_complete(self):
        self.packet.side_effect = [self.clean, self.clean]
        doc = self.delivered(0)
        self.assertFalse(doc["incomplete"])
        self.assertEqual(doc["gaps"], 0)

    def test_ordinary_gap_keeps_existing_result_shape_and_code(self):
        self.packet.side_effect = [["", [["error", "Fixture read error"]]], self.clean]
        doc = self.delivered(2)
        self.assertTrue(doc["incomplete"])
        self.assertNotIn("partial", doc)

    def test_expiry_at_teardown_keeps_both_warnings_and_match(self):
        def reply(_):
            if self.packet.call_count == 1:
                return self.good
            self.now += 72 * 3600
            raise TimeoutError("fixture timeout")

        self.packet.side_effect = reply
        doc = self.partial()
        self.assertEqual(doc["gaps"], 2)
        self.assertEqual({item["path"] for item in doc["first_gaps"]}, {"definitions", "scan"})

    def test_bounded_detail_lists_keep_interruption_status_when_full(self):
        for i in range(r.MAX_DETAILS):
            (self.first.parent / f"document-{i}").write_bytes(b"inert")
        count = r.MAX_DETAILS + 1
        findings = ["a"*64, [["match", "Match"], ["review", "Review"], ["error", "Error"]]]
        self.packet.side_effect = [findings] * count + [TimeoutError("fixture timeout")]
        self.output = Receiver(4096)
        doc = self.delivered(2)
        self.assertEqual(doc["status"], "failed")
        self.assertTrue(doc["partial"] and doc["incomplete"] and doc["message"])
        self.assertEqual(doc["submitted"], count)
        for group in ("matches", "reviews", "gaps"):
            self.assertEqual(doc[group], count + (group == "gaps"))
            self.assertEqual(len(doc["first_" + group]), r.MAX_DETAILS)

    def test_inconsistent_detail_counts_do_not_receive_a_digest(self):
        def interrupted(stats, group, *_args):
            stats.d[group] += 1
            raise KeyboardInterrupt()

        with patch.object(r.Walk, "record", interrupted), self.assertRaises(KeyboardInterrupt):
            self.emit()
        self.assertEqual(self.output.getvalue(), b"")
        self.assertNotIn("Report SHA-256", str(self.messages))

    def test_stalled_partial_output_does_not_claim_delivery(self):
        self.packet.side_effect = [self.good, ValueError("late worker error")]
        self.output = Receiver(0)
        with self.assertRaisesRegex(ValueError, "report write failed"):
            self.emit()
        self.assertEqual(self.output.writes, 1)
        self.assertEqual(self.teardown, ["worker", "boot", "root"])
        self.assertNotIn("Report SHA-256", str(self.messages))

    def test_stop_during_report_delivery_cannot_announce_success(self):
        finish = self.output.flush

        def interrupted():
            r.cancel()
            finish()

        with patch.object(self.output, "flush", side_effect=interrupted), self.assertRaisesRegex(ValueError, "Cancelled"):
            self.emit()
        self.assertNotIn("Report SHA-256", str(self.messages))
        self.assertNotIn("Scanned ", str(self.messages))


if __name__ == "__main__":
    unittest.main()
