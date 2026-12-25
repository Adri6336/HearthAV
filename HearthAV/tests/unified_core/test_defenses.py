# SPDX-License-Identifier: GPL-2.0-only
"""HearthWall and HearthGate status, authentication, delivery and audit."""
from copy import deepcopy
import json
from pathlib import Path
import stat
import struct
import sys
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import core_alerts as alerts


def report():
    return [1, "lsm", "balanced", False, False, True, [], 0, None, False, False, {
        "gate": dict(configured=True, healthy=True, active=True, mode="enforce",
                     scopes=1, checked=7, denied=1, reviews=2, incomplete=0, timeouts=0),
        "wall": dict(configured=True, healthy=True, active=True, mode="shadow",
                     reviews=2, throttled=0, blocked=0, isolated=0),
        "notices": dict(missed=0, rows=[[1, "gate.denied", 42, 3], [2, "wall.review", 99, 4]]),
    }]


class DefenseTests(unittest.TestCase):
    def test_status_is_per_user_and_redacted(self):
        packet = alerts.validate_unified(report(), 5)
        data = alerts._status(packet)
        self.assertEqual(data["gate"]["checked"], 7)
        self.assertNotIn("notices", data)
        text = alerts.coverage_summary(dict(active=True, unified=data))
        self.assertIn("HearthWall · Observe only", text)
        self.assertIn("HearthGate · Check and block", text)
        self.assertNotIn("42", text)
        self.assertIn("Checked 7", alerts.defense_detail(data, "gate"))
        self.assertIn("Reviewed 2", alerts.defense_detail(data, "wall"))
        for key in ("wall", "gate"):
            self.assertFalse(alerts.defense_gap(data, key))
            data[key].update(active=False, healthy=False)
            self.assertTrue(alerts.defense_gap(data, key))
            self.assertIn("Hearth", alerts.defense_detail(data, key))
            self.assertEqual(alerts.defense_summary(data, key), "Unavailable")
            data[key].update(configured=False, mode="off")
            self.assertEqual(alerts.defense_summary(data, key), "Off")
            self.assertFalse(alerts.defense_gap(data, key))

    def test_gate_retains_valid_timeout_and_degraded_status(self):
        packet = report()
        packet[11]["gate"].update(healthy=False, incomplete=1, timeouts=1)
        status = alerts._status(alerts.validate_unified(packet, 5))
        self.assertTrue(alerts.defense_gap(status, "gate"))
        self.assertEqual(alerts.defense_snapshot(status)["gate"]["timeouts"], 1)

    def test_invalid_or_inconsistent_defense_status_is_rejected(self):
        for key, changes in (
            ("gate", {"healthy": 1}), ("gate", {"mode": ["off"]}), ("gate", {"mode": "off"}),
            ("gate", {"scopes": 65}), ("gate", {"scopes": 0}), ("gate", {"timeouts": True}),
            ("gate", {"incomplete": 1}), ("gate", {"timeouts": 1}), ("gate", {"active": False}),
            ("gate", {"reviews": 7}), ("gate", {"denied": (1<<64)-1}), ("wall", {"active": False}),
            ("gate", {"path": "/tmp"}), ("wall", {"active": 0}), ("wall", {"blocked": -1}),
            ("wall", {"mode": "enforce"}), ("wall", {"reviews": 1<<64}), ("wall", {"configured": False}),
            ("notices", {"missed": -1}), ("notices", {"rows": [[0, "wall.review", 1, 1]]}),
            ("notices", {"rows": [[2, "wall.review", 1, 1], [2, "gate.denied", 1, 1]]}),
            ("notices", {"rows": [[1, "wall.review", 0, 5], [2, "gate.denied", 1, 3]]}),
            ("notices", {"rows": [[1, "wall.review", 1, 6]]}),
            ("notices", {"rows": [[1, "fw.feed", 1, 1]]}), ("notices", {"rows": [[1, {}, 1, 1]]}),
            ("notices", {"rows": [[i+1, "gate.denied", 1, 2] for i in range(257)]}),
        ):
            bad = report()
            bad[11][key].update(changes)
            with self.subTest(key=key, changes=changes), self.assertRaises(ValueError):
                alerts.validate_unified(bad, 5)
        for mode in ("cgroup", "firewall", "safe"):
            bad = report()
            bad[1] = mode
            with self.assertRaises(ValueError):
                alerts.validate_unified(bad, 5)

    @patch("pwd.getpwnam", return_value=Mock(pw_uid=980))
    @patch.object(Path, "lstat", return_value=Mock(st_uid=980, st_mode=stat.S_IFDIR | 0o710))
    @patch.object(alerts.socket, "socket")
    def test_request_has_no_cursor_before_authentication(self, sock, folder, owner):
        peer = sock.return_value.__enter__.return_value
        peer.getsockopt.return_value = struct.pack("3i", 11, 1000, 1000)
        with self.assertRaises(ValueError):
            alerts.unified_snapshot(1000, (1, 2))
        peer.send.assert_not_called()
        peer.getsockopt.return_value = struct.pack("3i", 11, 980, 980)
        peer.send.return_value = 16
        packet = json.dumps(report()).encode()
        peer.recv.return_value = packet
        self.assertEqual(alerts.unified_snapshot(1000, (1, 2)), report())
        peer.send.assert_called_once_with(struct.pack("<QQ", 1, 2))
        for bad in [packet.replace(b'"missed":', b'"missed":0,"missed":'), b"x"*32769, b"[]"]:
            peer.recv.return_value = bad
            with self.assertRaises(ValueError):
                alerts.unified_snapshot(1000)
        self.assertEqual(set(c.args[0] for c in peer.connect.call_args_list),
                         {"/run/hearthd/uid-1000/alerts-v3"})

    @patch.object(alerts.os, "getuid", return_value=1000)
    @patch.object(alerts.time, "monotonic_ns", return_value=101)
    def test_monitor_acknowledges_only_processed_rows_and_flags_losses(self, clock, uid):
        stream, emit = alerts.Unified(), Mock()
        data = report()
        with patch.object(alerts, "unified_snapshot", return_value=data) as poll:
            stream.poll(emit)
            stream.poll(emit)
            self.assertEqual(poll.call_args_list, [call(1000, (0, 0)), call(1000, (1, 2))])
            data[11]["notices"] = dict(missed=1, rows=[[4, "coverage.gate", 0, 7]])
            stream.poll(emit)
            stream.poll(emit)
            restarted = deepcopy(data)
            restarted[0] = 90
            restarted[11]["notices"] = dict(missed=0, rows=[[1, "wall.blocked", 27, 96]])
            poll.return_value = restarted
            stream.poll(emit)
            self.assertEqual((stream.generation, stream.defense_cursor, stream.missed), (90, 1, 0))
        self.assertEqual([c.kwargs["rule_id"] for c in emit.call_args_list],
            ["gate.denied", "wall.review", "coverage.unified_gap", "coverage.gate", "wall.blocked"])

    @patch.object(alerts.time, "monotonic_ns", return_value=101)
    def test_failed_persistence_does_not_acknowledge_the_notice(self, clock):
        stream, emit = alerts.Unified(), Mock(side_effect=[None, OSError("disk full")])
        with patch.object(alerts, "unified_snapshot", return_value=report()):
            with self.assertRaises(OSError):
                stream.poll(emit)
        self.assertEqual(stream.defense_cursor, 1)

    def test_every_rule_has_activity_guidance(self):
        for rule in alerts.DEFENSE_RULES:
            level = "error" if rule.startswith("coverage.") else "review"
            kind, ident, text, _ = audit.classify(level, alerts.UNIFIED[rule])
            self.assertEqual(ident, rule)
            self.assertIn(kind, ("coverage", "kernel_policy"))
            self.assertTrue(audit.kernel_guidance(rule))
            self.assertEqual(text, alerts.UNIFIED[rule])
