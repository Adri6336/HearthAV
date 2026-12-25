#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Offline validation of the private native pipe and advisory-only desktop handoff."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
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
        for owner, mode in ((0, 0o40710), (1000, 0o40710), (62000, 0o40755), (62000, 0o40730)):
            for role in ("sensor", "protect"):
                with patch.object(Path, "lstat", return_value=Mock(st_uid=owner, st_mode=mode)), \
                        self.assertRaises(ValueError):
                    core_alerts.endpoint(role, 1000)

    def test_fragmented_stream(self):
        data = encode(PACKAGE, SECRET, NETWORK)
        consumer = core.Stream(1000)
        alerts = []
        for byte in data:
            alerts.extend(consumer.feed(bytes([byte])))
        alert, = alerts
        self.assertEqual(alert["rule"], "credential_egress")
        self.assertNotIn(PACKAGE["comm"], json.dumps(alert))
        self.assertFalse(consumer.partial)

    def test_binary_heartbeat_and_fragmentation(self):
        def frame(e):
            return core.FRAME.pack(e["ts"], e["start"], e["pstart"], e["cgroup"], e["ino"], 0,
                                   e["pid"], e["ppid"], e["dev"], core.KINDS.index(e["kind"]),
                                   core.CATEGORIES.index(e["class"]), e["uid"], e["comm"].encode())
        heartbeat = core.FRAME.pack(*([0]*9), core.KINDS.index("heartbeat"), 0, 1000, b"")
        data = heartbeat + frame(PACKAGE) + frame(SECRET) + heartbeat + frame(NETWORK)
        for stride in (1, 87, 88, 89, 4096):
            stream = core.BinaryStream(1000)
            alerts = [a for i in range(0, len(data), stride) for a in stream.feed(data[i:i+stride])]
            self.assertEqual([a["rule"] for a in alerts], ["credential_egress"])
            self.assertFalse(stream.partial)

    def test_rejects_malformed_frames(self):
        for index, value in ((9, 100), (10, 99), (11, 1001), (12, b"a\0b"), (12, b"a"*16),
                             (12, b"!!"), (5, 1), (9, 20), (9, 21), (9, 5), (10, 8)):
            fields = [1, 1, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1000, b"x"]
            fields[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                list(core.BinaryStream(1000).feed(core.FRAME.pack(*fields)))

    def test_replay_is_offline_and_redacted(self):
        command = [sys.executable, "-IBS", _paths.source_path("core.py"), "--replay", "1000"]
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
        self.emit.assert_called_once_with("review", "Kernel sensor", core_alerts.SUMMARIES["document_burst"]+" (PID 42)",
                                          rule_id="sensor.document_burst")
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


class Denials(unittest.TestCase):
    def setUp(self):
        self.stream = core_alerts.Denials()
        self.emit = Mock()
        self.packet = dict(v=2, uid=os.getuid(), generation=1, ts=90_000_000_000,
                           counts=dict.fromkeys(core_alerts.DENIALS, 0))

    def poll(self, packet):
        with patch.object(core_alerts, "counters", return_value=packet), \
                patch.object(core_alerts.time, "monotonic_ns", return_value=100_000_000_000):
            self.stream.poll(self.emit)

    def test_cumulative_changes_restart_and_loss(self):
        self.poll(None)
        self.poll(self.packet)
        self.emit.assert_not_called()
        changed = dict(self.packet, counts=self.packet["counts"] | {"ssh": 50})
        self.poll(changed)
        self.poll(changed)
        self.emit.assert_called_once_with("review", "Kernel policy", core_alerts.DENIALS["ssh"], rule_id="protect.ssh")
        self.poll(self.packet)  # A decrease in this generation is invalid.
        self.poll(None)
        self.assertEqual(self.emit.call_count, 2)
        self.assertEqual(self.stream.state, "unavailable")
        self.poll(dict(self.packet, generation=3))
        self.poll(dict(changed, generation=3))
        self.assertEqual(self.emit.call_count, 3)
        self.assertEqual(self.stream.state, "connected")

    def test_untrusted_and_historical(self):
        counts = self.packet["counts"]
        for malformed in (dict(v=True), dict(uid=-1), dict(ts=0), dict(counts={}),
                          dict(counts=counts | {"raw": 2}), dict(counts=counts | {"ssh": True}),
                          dict(counts=counts | {"ssh": 1 << 64}), dict(extra="private")):
            self.poll(self.packet | malformed)
        self.assertEqual(self.emit.call_count, 1)
        self.assertNotIn("private", str(self.emit.call_args))
        self.poll(dict(self.packet, ts=10, counts=counts | {"ssh": 1}))
        self.assertEqual(self.emit.call_args.args[0], "change")

    def test_versioned_denial_scopes_and_service_upgrade(self):
        old = dict.fromkeys(core_alerts.COUNTER_SCOPES[1], 0)
        self.poll(dict(self.packet, v=1, counts=old | {"ssh": 2}))
        self.emit.assert_called_once_with("review", "Kernel policy", core_alerts.DENIALS["ssh"], rule_id="protect.ssh")
        self.poll(self.packet)  # Cannot change schema in the same generation.
        self.assertEqual(self.stream.state, "unavailable")
        self.poll(dict(self.packet, generation=2, counts=self.packet["counts"] | {"developer": 1}))
        self.assertEqual(self.stream.state, "connected")
        self.assertEqual(self.emit.call_args.args[2], core_alerts.DENIALS["developer"])
        self.poll(dict(self.packet, generation=3, counts=old))
        self.assertEqual(self.stream.state, "unavailable")

    def test_regular_counter_file_only(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(core_alerts, "endpoint", return_value=(Path(temp), os.getuid())):
            path = Path(temp)/"denials"
            path.write_text(json.dumps(self.packet))
            path.chmod(0o644)
            self.assertEqual(core_alerts.counters(1000), self.packet)
            path.write_text('{"v":2,' + json.dumps(self.packet)[1:])
            with self.assertRaises(ValueError):
                core_alerts.counters(1000)
            path.write_text(json.dumps(self.packet))
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                core_alerts.counters(1000)
            target = path.rename(Path(temp)/"other")
            target.chmod(0o644)
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                core_alerts.counters(1000)


if __name__ == "__main__":
    unittest.main()
