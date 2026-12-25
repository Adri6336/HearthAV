#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Pattern-verifier controls and an opt-in live check using a pinned official test marker."""
import hashlib
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import scanner as s


def sha(data):
    return hashlib.sha256(data).hexdigest()


# Synthetic table fragments used only for parser and mocked verdict tests.
MARKER = b"ordinary inert test data, no instructions"
DATA = b"example " + MARKER
NAME = "Inert.Test"
REASON = "ClamAV · " + NAME
RECORD = b"\nInert.Test:0:*:" + MARKER.hex().encode() + b"\n"


class Patterns(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "inert"
        self.path.write_bytes(DATA)
        self.engine = s.DailyPatternEngine.__new__(s.DailyPatternEngine)
        self.engine.current = Mock()
        self.engine.records = RECORD
        scan = patch.object(s.Engine, "scan", return_value=("match", REASON))
        self.native = scan.start()
        self.addCleanup(scan.stop)

    def test_only_supported_and_unique_literals(self):
        lookup = s._pattern_record
        self.assertEqual(lookup(RECORD, sha(DATA), REASON), MARKER)
        self.assertEqual(lookup(RECORD.replace(b":0:", b":1:"), sha(DATA), REASON), MARKER)
        malformed = [
            RECORD + RECORD, RECORD.replace(b":0:", b":2:"), RECORD.replace(b":*:", b":0:"),
            RECORD.rstrip() + b":90\n", RECORD[:-1], RECORD[:-1] + b"0\n",
            RECORD.replace(b":*:", b":*:??"), RECORD.replace(b":*:", b":*:{3}"),
            b"\nInert.Test:0:*:" + b"00" * 31 + b"\n",
            b"\nInert.Test:0:*:" + b"00" * 4097 + b"\n",
        ]
        for item in malformed:
            self.assertIsNone(lookup(item, sha(DATA), REASON))
        for name in ("PUA.Inert", "Heuristics.Inert", "Inert Bad", "a" * 181):
            table = RECORD.replace(NAME.encode(), name.encode())
            self.assertIsNone(lookup(table, sha(DATA), "ClamAV · " + name))
        self.assertIsNone(lookup(RECORD, "00", REASON))
        self.assertIsNone(lookup(RECORD, sha(DATA), REASON + ".Other"))

    def test_selection_single_use_and_bound_to_digest(self):
        with s.regular(self.path) as fd:
            self.assertIsNone(self.engine.scan(fd))
            self.native.assert_not_called()
            self.assertTrue(self.engine.supports(sha(DATA), REASON))
            self.assertEqual(self.engine.scan(fd), ("match", REASON))
            self.assertIsNone(self.engine.scan(fd))
            self.native.assert_called_once()
            self.assertTrue(self.engine.supports(sha(DATA + b"other"), REASON))
            self.assertIsNone(self.engine.scan(fd))
            self.assertTrue(self.engine.supports(sha(DATA), REASON))
            self.assertFalse(self.engine.supports(sha(DATA), REASON + ".Other"))
            self.assertIsNone(self.engine.scan(fd))

    def test_no_inference_from_missing_or_different_native_verdict(self):
        with s.regular(self.path) as fd:
            for verdict in (None, ("limit", REASON), ("review", REASON), ("error", REASON),
                            ("match", REASON + ".Other")):
                self.assertTrue(self.engine.supports(sha(DATA), REASON))
                self.native.return_value = verdict
                self.assertIsNone(self.engine.scan(fd))

    def test_missing_literal_and_oversize_fail(self):
        other = b"_" * len(DATA)
        self.path.write_bytes(other)
        with s.regular(self.path) as fd:
            self.assertTrue(self.engine.supports(sha(other), REASON))
            self.assertIsNone(self.engine.scan(fd))
            self.native.reset_mock()
            self.engine.MAX_BYTES = len(other) - 1
            self.assertTrue(self.engine.supports(sha(other), REASON))
            self.assertIsNone(self.engine.scan(fd))
            self.native.assert_not_called()

    def test_midscan_change_and_failed_database_check(self):
        def changed(engine, fd):
            os.chmod(self.path, 0o400)
            return "match", REASON

        self.path.chmod(0o600)
        with s.regular(self.path) as fd:
            self.native.side_effect = changed
            self.assertTrue(self.engine.supports(sha(DATA), REASON))
            self.assertIsNone(self.engine.scan(fd))
            self.native.side_effect = None
            self.engine.current.side_effect = [None, ValueError("changed")]
            self.assertTrue(self.engine.supports(sha(DATA), REASON))
            with self.assertRaises(ValueError):
                self.engine.scan(fd)
            self.assertIsNone(self.engine.scan(fd))

    def test_narrow_worker_family_cannot_be_swapped(self):
        now = int(time.time())
        db = tuple((name, s.stamp(Path(__file__).stat())) for name in ("daily.cld", "main.cvd", "bytecode.cvd"))
        snapshot = ((), 2, now, 90, RECORD)
        with patch.object(s, "_daily_snapshot", return_value=snapshot) as read, \
             patch.object(s, "database_stamp", return_value=db), \
             patch.object(s.subprocess, "Popen") as launch, patch.object(s.Engine, "receive") as receive:
            self.assertTrue(s.daily_pattern_candidate(sha(DATA), REASON))
            read.assert_called_with(b"daily.ndb")
            for worker, wrong, arg in ((s.DailyPatternEngine, "READY-HSB", "--daily-pattern"),
                                       (s.DailyEngine, "READY-NDB", "--daily-hash")):
                receive.return_value = f"{wrong} 1.5.5 100 2 {now} 4 235"
                with self.assertRaises(RuntimeError):
                    worker()
                self.assertEqual(launch.call_args.args[0][-1], arg)


def live():
    """Verify five variants against a full engine and five separate pattern engines."""
    name = b"Win.Test.ClamDropMonitoring-9973652-0"
    rows = [line for line in s._daily_snapshot(b"daily.ndb")[-1].splitlines()
            if line.startswith(name + b":")]
    if len(rows) != 1 or sha(rows[0]) != "d29c2e0de9e8358ecf194012f687eab888b40d01c828313894b330e7d4e1a53e":
        raise RuntimeError("Pinned official test record unavailable")
    marker = bytes.fromhex(rows[0].split(b":")[3].decode("ascii"))
    if len(marker) != 1000 or sha(marker) != "c5ca0dfeba4966f8069b66fe5d29a3338d7689a7ba4907e5257dd6571c2a3fc3":
        raise RuntimeError("Unrecognized test marker")
    # An inert type label and zeros. No PE header or executable sections.
    label = b"MZ" + bytes(254)
    rule = "ClamAV · " + name.decode("ascii")
    with tempfile.TemporaryDirectory() as temp:
        cases = []
        control = Path(temp) / "control"
        control.write_bytes(label + bytes(len(marker)))
        control.chmod(0o600)
        with s.Engine() as primary:
            if s.inspect_file(control, primary)[0]:
                raise RuntimeError("Unexpected primary control result")
            for i in range(1, 6):
                path = Path(temp) / f"fixture-{i}"
                data = label + marker + f"variant {i:02d}".encode()
                path.write_bytes(data)
                path.chmod(0o600)
                hits, digest, tag = s.inspect_file(path, primary)
                if hits != [("match", rule)] or not tag or digest != sha(data):
                    raise RuntimeError("Full scanner did not confirm the test rule")
                cases.append((path, digest, tag))
        if len(set(digest for _, digest, _ in cases)) != len(cases):
            raise RuntimeError("Expected distinct variants")
        timings = []
        for path, digest, tag in cases:
            start = time.monotonic()
            if s.daily_candidate(digest, rule) or not s.daily_pattern_candidate(digest, rule):
                raise RuntimeError("Wrong signature family")
            with s.DailyPatternEngine() as independent:
                if not independent.supports(digest, rule):
                    raise RuntimeError("Independent pattern record missing")
                if s.inspect_file(path, independent) != ([("match", rule)], digest, tag):
                    raise RuntimeError("Independent result or identity changed")
                independent.current()
            timings.append(round((time.monotonic() - start) * 1000, 2))
        with s.DailyPatternEngine() as independent:
            if not independent.supports(sha(control.read_bytes()), rule) or s.inspect_file(control, independent)[0]:
                raise RuntimeError("Unexpected pattern control result")
        print("Fresh pattern verification (ms)", timings, "median", statistics.median(timings))


if __name__ == "__main__":
    if sys.argv[1:] == ["--live"]:
        live()
    else:
        unittest.main()
