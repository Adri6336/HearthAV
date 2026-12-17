# SPDX-License-Identifier: GPL-2.0-only
"""Service-independent checks for the desktop boundary and independent verifier."""
import hashlib
import json
import stat
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

import audit
import core_alerts
import guard
import monitor
import notify


class UnifiedAlerts(unittest.TestCase):
    def setUp(self):
        self.packet = [1, "lsm", "balanced", False, False, True, [[1, "fw.feed", 42, 90]]]

    def test_reject_unknown_fields_types_oversize_and_pid_reuse_hints(self):
        for field, bad in [(0, True), (0, 101), (1, "full"), (2, "arbitrary"), (3, 1), (4, "yes"), (5, 1),
                           (6, [[1, "fusion.major", 1, 101]]), (6, [[1, "/home/test/.ssh", 1, 91]]),
                           (6, [[1, "fw.feed", -1, 91]]), (6, [[True, "fw.feed", 1, 91]]),
                           (6, self.packet[6]*33), (6, self.packet[6]*2)]:
            packet = list(self.packet)
            packet[field] = bad
            with self.subTest(field=field, value=bad), self.assertRaises(ValueError):
                core_alerts.validate_unified(packet, 100)

    def test_partial_status_is_read_only(self):
        self.packet[4] = True
        with (patch("pwd.getpwnam", return_value=Mock(pw_uid=980)),
              patch.object(Path, "lstat", return_value=Mock(st_uid=980, st_mode=stat.S_IFDIR | 0o710)),
              patch.object(core_alerts.socket, "socket") as sock):
            peer = sock.return_value.__enter__.return_value
            peer.getsockopt.return_value = struct.pack("3i", 11, 980, 980)
            peer.recv.return_value = json.dumps(self.packet).encode("ascii")
            self.assertEqual(core_alerts.unified_snapshot(1000), self.packet)
            peer.connect.assert_called_once_with("/run/hearthd/uid-1000/alerts")
            peer.sendall.assert_not_called()
            peer.getsockopt.return_value = struct.pack("3i", 12, 1000, 1000)
            with self.assertRaises(ValueError):
                core_alerts.unified_snapshot(1000)

    def test_fixed_messages_reach_existing_audit_api(self):
        for rule, text in core_alerts.UNIFIED.items():
            level = "error" if rule.startswith("coverage.") else "review"
            self.assertEqual(audit.classify(level, text)[1], rule)

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_preview_and_redacted_explanations_only_for_matching_alert(self, clock):
        factors = [["target", 1.2], ["transition", 3], ["network", 1.0]]
        packet = [1, "lsm", "shadow", False, False, True, [[1, "fusion.major", 42, 90]], 12, [1, factors]]
        stream = core_alerts.Unified()
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(Mock())
            self.assertEqual(stream.status["preview_count"], 12)
            self.assertEqual(stream.status["factors"], ["target", "transition", "network"])
            packet[-1][0] = 2
            stream.poll(Mock())
            self.assertNotIn("factors", stream.status)
        for invalid in ([True, None], [-1, None], [1 << 64, None], [1, [1, factors[:2]]],
                        [1, [1, [["/home/alice/.ssh", 1], *factors[1:]]]],
                        [1, [1, [["network", float("nan")], *factors[1:]]]],
                        [1, [1, [["target", True], *factors[1:]]]]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                core_alerts.validate_unified(packet[:7]+invalid, 100)

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_repeated_packets_and_stale_pids(self, clock):
        stream = core_alerts.Unified()
        emit = Mock()
        with patch.object(core_alerts, "unified_snapshot", return_value=self.packet):
            stream.poll(emit)
            stream.poll(emit)
            emit.assert_called_once_with("review", "Firewall", core_alerts.UNIFIED["fw.feed"]+" (PID 42)")
            self.assertTrue(stream.status["control"])
            clock.return_value = 90_000_000_000
            self.packet[6].append([2, "fusion.major", 55, 99])
            stream.poll(emit)
            self.assertEqual(emit.call_args.args[0], "change")
            self.assertNotIn("55", emit.call_args.args[-1])
        with patch.object(core_alerts, "unified_snapshot", return_value=None):
            stream.poll(emit)
            self.assertEqual(stream.status, {"mode": "unavailable"})

    def test_fd_only_protocol_and_timeout(self):
        fast = monitor.FastWorker()
        fast.proc = Mock()
        fast.client = Mock()
        fast.client.recv.return_value = b"review"
        self.assertTrue(fast.check(4))
        self.assertEqual(fast.client.sendmsg.call_args.args[1][0][2], struct.pack("i", 4))
        fast.client.recv.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            fast.check(4)
        self.assertIsNone(fast.client)


class ScanPolicy(unittest.TestCase):
    @patch.object(monitor, "database_stamp", return_value=())
    @patch.object(monitor, "Engine")
    def test_fast_clean_hit_fallback_idle_and_manual(self, engine, stamp):
        engine.return_value.info = {"database": 42, "signatures": 100}
        engine.return_value.scan.return_value = None
        with monitor.OnDemand() as gate:
            with patch.object(gate.fast, "check", side_effect=[False, True, None, False]):
                gate.inspect(4, 30, [])
                engine.assert_not_called()
                findings = []
                gate.inspect(5, 10, findings)
                self.assertEqual(findings, [("review", core_alerts.UNIFIED["fusion.yara"])])
                gate.inspect(6, 5, [])
                gate.inspect(7, 5, [("review", "another warning")])
                self.assertEqual(engine.return_value.scan.call_count, 3)
                with patch.object(monitor.time, "monotonic", return_value=gate.used+61):
                    gate.idle()
                self.assertIsNone(gate.heavy)
        with tempfile.TemporaryDirectory() as work:
            file = Path(work)/"sample"
            file.write_bytes(b"plain text")
            monitor.inspect_file(file, engine.return_value)
        self.assertEqual(engine.return_value.scan.call_count, 4)


class PrivateReview(unittest.TestCase):
    @patch.object(notify, "review_job", None)
    @patch.object(notify.subprocess, "Popen")
    @patch.object(notify.select, "select", return_value=([], [], []))
    def test_unresponsive_action_falls_back(self, wait, launch):
        self.assertFalse(notify.review_notice())
        launch.return_value.kill.assert_called_once()
        self.assertEqual(launch.call_args.args[0], ["/usr/bin/python3", "-IB", "/usr/lib/hearthav/notify.py", "--review"])

    @patch.object(notify, "review_job")
    @patch.object(notify.subprocess, "Popen")
    def test_at_most_one_pending_action(self, launch, existing):
        existing.poll.return_value = None
        self.assertFalse(notify.review_notice())
        launch.assert_not_called()


class IndependentGuard(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))

    def test_rolling_proof_detects_changed_or_missing_history(self):
        zero = bytes(40)
        first = hashlib.sha256(b"event one").digest()
        next_leaf = hashlib.sha256(b"event two").digest()
        old = guard.unified_proof(None, zero+first)
        head = hashlib.sha256(bytes([1])+bytes(32)+first).digest()
        self.assertEqual(old, {"sequence": 1, "head": head.hex()})
        expected = guard.unified_proof(old, zero+first+next_leaf)
        self.assertEqual(guard.unified_proof(old, struct.pack("<Q", 1)+head+next_leaf), expected)
        for raw in (b"", zero, zero+next_leaf, zero+first+next_leaf[:-1], struct.pack("<Q", 2)+head+next_leaf):
            with self.assertRaises(ValueError):
                guard.unified_proof(old, raw)
        with self.assertRaises(ValueError):
            guard.unified_proof(expected, zero+first)

    def test_transition_is_bounded_and_digest_specific(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root/guard.CORE_TRANSITION
            path.parent.mkdir()
            a, b = "a"*64, "b"*64
            path.write_text(f"{a} {b} 100 220\n")
            path.chmod(0o644)
            with patch.object(guard.time, "clock_gettime", return_value=110) as clock:
                self.assertTrue(guard.approved_transition(a, b, root, os.getuid()))
                self.assertFalse(guard.approved_transition(b, a, root, os.getuid()))
                for clock.return_value in (99, 220, 1000):
                    self.assertFalse(guard.approved_transition(a, b, root, os.getuid()))

    def test_unified_inventory_cannot_mix_with_legacy(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            entries = []
            for item in sorted(guard.UNIFIED_FILES):
                file = root/item
                file.parent.mkdir(exist_ok=True, parents=True)
                file.write_bytes(b"fixture")
                file.chmod(0o755 if item in guard.UNIFIED_COMMANDS else 0o644)
                entries.append(f"{guard.sha(file.read_bytes())}  {item}\n")
            manifest = root/guard.CORE_MANIFEST
            manifest.write_text("".join(entries))
            manifest.chmod(0o644)
            self.assertFalse(guard.verify_core(root, os.getuid())["failures"])
            (root/"usr/lib/systemd/system/hearthav-sensor@.service").write_bytes(b"old")
            self.assertTrue(guard.verify_core(root, os.getuid())["failures"])
            (root/guard.CORE_LIB/"hearth-gate").write_bytes(b"old")
            self.assertTrue(guard.verify_core(root, os.getuid())["failures"])
            (root/guard.CORE_LIB/"hearthd").write_bytes(b"changed")
            self.assertIn("content", [row["cause"] for row in guard.verify_core(root, os.getuid())["failures"]])


if __name__ == "__main__":
    unittest.main()
