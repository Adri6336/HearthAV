#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Offline validation of the private native pipe and advisory-only desktop handoff."""
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import core
import core_alerts
from test_correlation import PACKAGE, SECRET, NETWORK


def encode(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class Input(unittest.TestCase):
    def test_missing_enabled_service_is_not_off(self):
        with patch.object(Path, "lstat", side_effect=FileNotFoundError), \
                patch.object(core_alerts.os.path, "lexists", return_value=True):
            with self.assertRaises(ValueError):
                core_alerts.snapshot(1000)

    def test_rejects_user_owned_sensor_endpoint(self):
        for owner in (0, 1000):
            with patch.object(Path, "lstat", return_value=Mock(st_uid=owner, st_mode=0o40755)), \
                    self.assertRaises(ValueError):
                core_alerts.snapshot(1000)

    def test_fragmented_stream(self):
        data = encode(PACKAGE, SECRET, NETWORK)
        consumer = core.Stream(1000, live=True)
        alerts = []
        self.assertEqual(list(consumer.feed(b"\n")), [])
        for byte in data:
            alerts.extend(consumer.feed(bytes([byte])))
        alert, = alerts
        self.assertEqual(alert["rule"], "credential_egress")
        self.assertNotIn(PACKAGE["comm"], json.dumps(alert))
        self.assertFalse(consumer.partial)

    def test_replay_is_offline_and_redacted(self):
        command = [sys.executable, "-IBS", ROOT/"core.py", "--replay", "1000"]
        result = subprocess.run(command, input=encode(PACKAGE, SECRET, NETWORK), capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)["rule"], "credential_egress")
        bad = subprocess.run(command, input=encode(dict(PACKAGE, secret="never-log-this")), capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertNotIn(b"never-log-this", bad.stdout + bad.stderr)

    def test_invalid_stream_stops(self):
        for data in (b"\n", b"x"*512, b"{", b"\xff\n", encode(dict(PACKAGE, uid=1001)),
                     b'{"v":2,' + encode(PACKAGE)[1:], encode(PACKAGE).rstrip()):
            with self.subTest(data=data), self.assertRaises(ValueError):
                core.replay(io.BytesIO(data), 1000)


class Handoff(unittest.TestCase):
    def setUp(self):
        self.emit = Mock()
        self.alerts = core_alerts.Alerts()
        snapshot = patch.object(core_alerts, "snapshot")
        self.snapshot = snapshot.start()
        self.addCleanup(snapshot.stop)
        clock = patch.object(core_alerts.time, "monotonic_ns", return_value=100_000_000_000)
        clock.start()
        self.addCleanup(clock.stop)

    def poll(self, packet):
        self.snapshot.return_value = packet
        self.alerts.poll(self.emit)

    def test_one_review_per_record_and_degraded_transitions(self):
        self.poll(None)
        self.emit.assert_not_called()
        packet = [10, [[1, "document_burst", 42, 99_000_000_000]]]
        self.poll(packet)
        self.poll(packet)
        self.assertEqual(self.alerts.state, "connected")
        self.emit.assert_called_once_with("review", "Kernel sensor", core_alerts.SUMMARIES["document_burst"]+" (PID 42)")
        self.poll(None)
        self.poll(None)
        self.assertEqual(self.alerts.state, "unavailable")
        self.assertEqual(self.emit.call_count, 2)
        self.assertEqual(self.emit.call_args.args[0], "error")
        self.poll([11, packet[1]])
        self.assertEqual(self.emit.call_count, 3)
        self.assertEqual(self.alerts.state, "connected")

    def test_loss_skipped_and_old_records(self):
        packet = [30, [[12, "credential_egress", 1000, 40], [13, "telemetry_loss", 0, 91_000_000_000]]]
        self.poll(packet)
        self.poll(packet)
        self.assertEqual([c.args[0] for c in self.emit.call_args_list], ["error", "error", "change"])
        self.assertNotIn("PID", repr(self.emit.call_args_list))

    def test_rejects_whole_malformed_snapshot(self):
        valid = [1, "document_burst", 110, 90]
        for row in ([], valid, [3, "document_burst", 110, 90], [2, "injected", 1001, 90],
                    [2, "telemetry_loss", 1001, 90], [2, "document_burst", True, 90],
                    [2, "document_burst", 1001, 100_000_000_001]):
            self.poll([1, [valid, row]])
        self.assertEqual(self.alerts.number, 0)
        self.assertEqual(self.emit.call_count, 1)
        self.assertEqual(self.emit.call_args.args[0], "error")
        self.assertNotIn("injected", str(self.emit.call_args))


if __name__ == "__main__":
    unittest.main()
