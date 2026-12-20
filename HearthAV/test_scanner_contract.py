# SPDX-License-Identifier: GPL-2.0-only
"""Defensive scanner contracts using inert text, local archives and injected errors."""
import bz2
import gzip
import io
import lzma
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import zipfile

import alert_rules
import hearthprobe as probe
import hearthprobe_containers as containers
import inspection
import monitor
import scanner


def packed(data, name="notes.txt", compression=zipfile.ZIP_STORED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=compression) as zf:
        if data is not None:
            zf.writestr(name, data)
    return stream.getvalue()


class LocalScan(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "local.zip"
        self.path.write_bytes(packed(b"meeting notes"))
        self.engine = Mock(info={"db_time": time.time()})
        self.engine.scan.return_value = None

    def scan(self, observer=None):
        return scanner.inspect_file(self.path, self.engine, observer)[0]

    def offline(self):
        with scanner.regular(self.path) as fd:
            return scanner.inspect_static(self.path, fd, os.fstat(fd), offline=True)


class IndependentEvidence(LocalScan):
    MATCH = ("match", "ClamAV · Inert.Test")
    PRIVATE = "private diagnostic"

    def test_parser_exceptions_keep_signatures_and_no_clean_observation(self):
        for target in ("scanner.rules", "inspection.archive_inventory", "hearthprobe.inspect_fd"):
            with self.subTest(target=target):
                self.engine.scan.reset_mock()
                self.engine.scan.return_value = self.MATCH
                observer = Mock(return_value=None)
                with patch(target, side_effect=ValueError(self.PRIVATE)):
                    findings = self.scan(observer)
                    self.assertIn(self.MATCH, findings)
                    self.assertTrue(scanner.incomplete(findings))
                    self.assertNotIn(self.PRIVATE, str(findings))
                    self.assertTrue(scanner.incomplete(self.offline()))
                    self.engine.scan.assert_called_once()
                    self.assertFalse(observer.call_args.args[-1])
                self.engine.scan.return_value = None
                self.assertEqual(self.scan(), [])

    def test_observer_exception_preserves_evidence_and_blocks_response(self):
        self.engine.scan.return_value = self.MATCH
        worker = monitor.Scans(None, Mock())
        worker.profile = Mock()
        worker.profile.score.side_effect = ValueError(self.PRIVATE)
        worker.settings = dict(worker.settings, learn=True, auto_quarantine=True)
        worker.responder = Mock()
        with patch.object(monitor.response, "request") as request:
            worker.check(self.path, self.engine)
            request.assert_not_called()
        self.assertNotIn(self.PRIVATE, str(worker.emit.call_args_list))
        self.assertEqual(worker.counts["match"], 1)
        self.assertEqual(worker.counts["unknown"], 1)
        self.assertNotIn(self.path, worker.cache)

    def test_secondary_rule_faults_keep_signatures(self):
        self.engine.scan.return_value = self.MATCH
        self.path = self.path.with_suffix(".txt")
        self.path.write_bytes(b"notes")
        with patch.object(scanner, "_extra_sample", return_value=b"notes"), \
                patch.object(scanner, "rules", side_effect=[[], RecursionError(self.PRIVATE)]):
            findings = self.scan(Mock(return_value="review outlier"))
        self.assertIn(self.MATCH, findings)
        self.assertIn(("review", "review outlier"), findings)
        self.assertNotIn(self.PRIVATE, str(findings))
        self.assertTrue(scanner.incomplete(findings))

    def test_offline_retry_failure_keeps_sampling_gap(self):
        sample = b"MZ"
        with patch.object(scanner, "_samples", return_value=(sample, sample, inspection.BINARY_GAP)), \
                patch.object(scanner, "_read_at", return_value=sample), \
                patch.object(scanner, "rules", side_effect=[["inert"], ValueError(self.PRIVATE)]):
            findings = self.offline()
        self.assertIn(("review", "inert"), findings)
        self.assertIn(("limit", inspection.BINARY_GAP), findings)
        self.assertNotIn(self.PRIVATE, str(findings))

    def test_allocation_faults_do_not_discard_a_match(self):
        self.engine.scan.return_value = self.MATCH
        for target in ("scanner._samples", "scanner.digest"):
            with self.subTest(target=target), patch(target, side_effect=MemoryError):
                findings = self.scan()
                self.assertIn(self.MATCH, findings)
                self.assertTrue(scanner.incomplete(findings))
        with patch("scanner._samples", side_effect=MemoryError):
            self.assertTrue(scanner.incomplete(self.offline()))

    def test_cancellation_is_not_a_parser_failure(self):
        with patch("scanner.rules", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.scan()
        self.engine.scan.assert_not_called()

    def test_known_coverage_reasons_are_identifiable(self):
        for reason in (inspection.ARCHIVE_LOCKED, inspection.STATIC_READ_FAILED,
                       inspection.RULES_FAILED, inspection.OBSERVER_FAILED):
            with self.subTest(reason=reason):
                kind, rule, _, _ = alert_rules.classify("limit", reason)
                self.assertEqual(kind, "coverage")
                self.assertTrue(rule.startswith("coverage."), rule)


class BufferedCoverage(LocalScan):
    def test_declared_size_must_match_an_entire_buffer(self):
        for data in (b"", b"m", b"minutes"):
            self.assertEqual(probe.scan_bytes("notes", data, len(data))["verdict"], "clean")
            for size in (len(data) - 1, len(data) + 1):
                with self.subTest(length=len(data), size=size):
                    result = probe.scan_bytes("notes", data, size)
                    self.assertEqual(result["verdict"], "limit")
                    self.assertTrue(result["limits"])

    def test_public_buffer_obeys_read_cap(self):
        with patch.object(probe, "MAX_READ_BYTES", 16), \
                patch.object(probe, "inspect_containers_and_carve",
                             wraps=probe.inspect_containers_and_carve) as inspect:
            self.assertEqual(probe.scan_bytes("notes", b"n" * 16)["limits"], [])
            self.assertTrue(probe.scan_bytes("notes", b"n" * 17)["limits"])
        self.assertEqual(len(inspect.call_args.args[1]), 16)

    def test_descriptor_sampling_retains_desktop_contract(self):
        self.path = self.path.with_suffix(".dat")
        self.path.write_bytes(b"ordinary text " * 10)
        with patch.object(scanner, "SAMPLE", 64):
            self.assertEqual(self.scan(), [])
        limits = []
        probe.inspect_fd(self.path, -1, self.path.stat(), b"", b"", limits=limits)
        self.assertTrue(limits)

    def test_short_inner_stream_headers_in_memory(self):
        for encode in (gzip.compress, bz2.compress, lzma.compress, packed):
            data = encode(b"meeting notes")
            with self.subTest(codec=encode):
                self.path.write_bytes(packed(data))
                self.assertEqual(self.scan(), [])
                for clipped in (data[:10], data[:-4]):
                    self.path.write_bytes(packed(clipped))
                    self.assertIn(("limit", inspection.PROBE_PARTIAL), self.scan())
                    self.assertTrue(scanner.incomplete(self.offline()))
                self.assertTrue(probe.scan_bytes("stream", data[:-4])["limits"])
