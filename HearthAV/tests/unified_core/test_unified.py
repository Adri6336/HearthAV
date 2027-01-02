# SPDX-License-Identifier: GPL-2.0-only
"""Service-independent checks for the desktop boundary and independent verifier."""
import hashlib
import json
import stat
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import core_alerts
import events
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
            peer.connect.side_effect = [FileNotFoundError(), FileNotFoundError(), None] * 2
            peer.getsockopt.return_value = struct.pack("3i", 11, 980, 980)
            peer.recv.return_value = json.dumps(self.packet).encode("ascii")
            self.assertEqual(core_alerts.unified_snapshot(1000), self.packet)
            self.assertEqual([c.args[0] for c in peer.connect.call_args_list],
                             ["/run/hearthd/uid-1000/alerts-v3", "/run/hearthd/uid-1000/alerts-v2",
                              "/run/hearthd/uid-1000/alerts"])
            peer.sendall.assert_not_called()
            peer.getsockopt.return_value = struct.pack("3i", 12, 1000, 1000)
            with self.assertRaises(ValueError):
                core_alerts.unified_snapshot(1000)

    @patch("pwd.getpwnam", return_value=Mock(pw_uid=980))
    @patch.object(Path, "lstat", return_value=Mock(st_uid=980, st_mode=stat.S_IFDIR | 0o710))
    def test_no_silent_protocol_downgrade(self, folder, account):
        packet = self.packet + [0, None, False, True]
        with patch.object(core_alerts, "_read_unified", side_effect=[FileNotFoundError(), json.dumps(packet).encode()]) as read:
            self.assertEqual(core_alerts.unified_snapshot(1000), packet)
            read.assert_called_with(Path("/run/hearthd/uid-1000/alerts-v2"), 980)
            for failure in (PermissionError(), TimeoutError(), ValueError(), b"{}", json.dumps(self.packet).encode()):
                read.reset_mock()
                read.side_effect = [failure, json.dumps(self.packet).encode()]
                self.assertEqual(core_alerts.current_status(), {"mode": "unavailable"})
                read.assert_called_once()
            read.side_effect = [FileNotFoundError(), FileNotFoundError(), json.dumps(packet).encode()]
            self.assertEqual(core_alerts.current_status(), {"mode": "unavailable"})

    def test_cached_enforcement_does_not_survive_a_failed_live_check(self):
        cache = dict(pid=os.getpid(), updated=core_alerts.time.time(),
                     unified=dict(mode="lsm", file_policy=True, partial=False))
        with patch.object(guard, "read_file", return_value=json.dumps(cache).encode()), \
                patch.object(core_alerts, "unified_snapshot", return_value=None):
            status = events.status()
        self.assertEqual(status["unified"], {"mode": "unavailable"})
        self.assertNotIn("Active", core_alerts.coverage_summary(status))

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_per_account_enforcement_cannot_be_inferred_from_monitoring(self, clock):
        stream = core_alerts.Unified()
        packet = self.packet + [0, None, True, True]
        with patch.object(core_alerts, "unified_snapshot", return_value=packet) as read:
            for report, text in ((packet, "Active for this account"), (packet[:-1]+[False], "Off"),
                                 (packet[:-1], "Unconfirmed")):
                read.return_value = report
                stream.poll(Mock())
                self.assertTrue(stream.status["zones_unavailable"])
                self.assertIn(text, core_alerts.coverage_summary(dict(active=True, unified=stream.status)))
                self.assertNotIn("Active", core_alerts.coverage_summary(dict(active=False, unified=stream.status)))
        for index, invalid in [(10, 1), (10, "on"), (10, None), (9, 0), (4, True),
                               (1, "cgroup"), (1, "safe"), (1, "firewall")]:
            bad = list(packet)
            bad[index] = invalid
            with self.subTest(index=index, value=invalid), self.assertRaises(ValueError):
                core_alerts.validate_unified(bad, 100)

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_extended_daemon_vocabulary_and_evicted_explanation(self, clock):
        rows = [[1, "protect.privileged_activity", 0, 90], [2, "coverage.ledger", 0, 91],
                [3, "sensor.credential_egress", 42, 92], [4, "sensor.document_burst", 42, 93],
                [5, "fusion.major", 42, 94]]
        latest = [5, [["transition", 5.56], ["cadence", 4.16], ["target", 3.18]]]
        packet = [1, "lsm", "strict", False, False, True, rows, 0, latest, False, True]
        stream, emit = core_alerts.Unified(), Mock()
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(emit)
            self.assertTrue(stream.status["file_policy"])
            self.assertIn("cadence", stream.status["factors"])
            for call, row in zip(emit.call_args_list, rows):
                self.assertTrue(call.args[2].startswith(core_alerts.UNIFIED[row[1]]))
                self.assertEqual(call.kwargs["rule_id"], row[1])
            self.assertEqual(emit.call_count, len(rows))
            rows[:] = [[6, "fw.feed", 42, 95]]
            stream.poll(emit)
            self.assertEqual(stream.status["mode"], "lsm")
            self.assertNotIn("factors", stream.status)

    def test_fixed_messages_reach_existing_audit_api(self):
        for rule, text in core_alerts.UNIFIED.items():
            level = "error" if rule.startswith("coverage.") else "review"
            self.assertEqual(audit.classify(level, text)[1], rule)

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_distinguish_a_limited_initial_timeline_from_an_actual_sensor_loss(self, clock):
        stream, emit = core_alerts.Unified(), Mock()
        packet = self.packet[:6] + [[[17, "fw.feed", 42, 90]]]
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(emit)
            stream.poll(emit)
            packet[6] = [[20, "sensor.telemetry_loss", 0, 95]]
            stream.poll(emit)
            packet[0] = 96
            packet[6] = [[4, "fw.feed", 42, 97]]
            stream.poll(emit)
        self.assertEqual([c.kwargs["rule_id"] for c in emit.call_args_list],
                         ["coverage.unified_backlog", "fw.feed", "coverage.unified_gap",
                          "coverage.telemetry_loss", "coverage.unified_backlog", "fw.feed"])
        for c in emit.call_args_list:
            if c.args[0] == "error":
                self.assertEqual(audit.classify(c.args[0], c.args[2])[1], c.kwargs["rule_id"])
                self.assertTrue(audit.kernel_guidance(c.kwargs["rule_id"]))

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_initial_absence_is_visible_before_logging_and_disconnect_is_immediate(self, clock):
        stream, emit = core_alerts.Unified(), Mock()
        with patch.object(core_alerts, "unified_snapshot", return_value=None) as read:
            stream.poll(emit)
            self.assertEqual(stream.status, {})
            stream.poll(emit, expected=True)
            self.assertEqual(stream.status, {"mode": "unavailable"})
            read.side_effect = ConnectionRefusedError
            clock.return_value += 29_999_999_999
            stream.poll(emit, expected=True)
            emit.assert_not_called()
            clock.return_value += 1
            stream.poll(emit, expected=True)
            stream.poll(emit, expected=True)
            self.assertEqual(emit.call_count, 1)
            self.assertEqual(emit.call_args.kwargs["rule_id"], "coverage.unified_initial")
            read.side_effect = None
            read.return_value = self.packet
            stream.poll(emit, expected=True)
            self.assertEqual(stream.status["mode"], "lsm")
            read.return_value = None
            stream.poll(emit, expected=True)
            self.assertEqual(emit.call_args.kwargs["rule_id"], "coverage.unified")
            self.assertEqual(stream.status, {"mode": "unavailable"})

    def test_invalid_first_packet_is_never_given_startup_grace(self):
        for bad in (PermissionError(), ValueError(), [], {"mode": "lsm"}):
            stream, emit = core_alerts.Unified(), Mock()
            with patch.object(core_alerts, "unified_snapshot", side_effect=[bad]):
                stream.poll(emit, expected=True)
            self.assertEqual(emit.call_args.kwargs["rule_id"], "coverage.unified_initial")
            self.assertEqual(stream.status, {"mode": "unavailable"})

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_zone_hold_is_current_even_without_recent_alerts(self, clock):
        packet = self.packet[:6]+[[], 0, None, True]
        stream = core_alerts.Unified()
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(Mock())
            self.assertTrue(stream.status["zones_unavailable"])
            packet[9] = False
            stream.poll(Mock())
            self.assertFalse(stream.status["zones_unavailable"])
        for invalid in (0, 1, None, [], "yes"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                core_alerts.validate_unified(packet[:9]+[invalid], 100)
        with self.assertRaises(ValueError):
            core_alerts.validate_unified(packet+[False, False], 100)

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_service_advisories_are_private_actionable_and_delivered_once(self, clock):
        levels = {
            "journal.ssh_unattributed": "review", "coverage.journal_loss": "error", "coverage.audit_loss": "error",
            "coverage.learning_expired": "change", "coverage.learning_integrity": "error",
            "coverage.zone_paused": "error", "coverage.zone_ready": "change",
            "coverage.udp_reporting": "error",
            "fw.network_refresh": "change", "fw.network_review": "review",
            "fw.network_rollback": "change",
        }
        rows = [[i, rule, 57 if rule.startswith("journal.") else 0, 90]
                for i, rule in enumerate(levels, 1)]
        packet = self.packet[:6]+[rows, 0, None, False]
        stream = core_alerts.Unified()
        emit = Mock()
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(emit)
            stream.poll(emit)
        self.assertEqual(len(emit.call_args_list), len(levels))
        for (rule, level), call in zip(levels.items(), emit.call_args_list):
            self.assertEqual(call.args[0], level)
            self.assertEqual(call.args[2], core_alerts.UNIFIED[rule])
            self.assertEqual(call.kwargs["rule_id"], rule)
            self.assertIsNotNone(audit.kernel_guidance(rule))
            self.assertEqual(audit.classify(level, call.args[2])[1], rule)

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
            emit.assert_called_once_with("review", "Firewall", core_alerts.UNIFIED["fw.feed"]+" (PID 42)", rule_id="fw.feed")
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
    @patch.object(notify, "review_jobs", {})
    @patch.object(notify.subprocess, "Popen")
    @patch.object(notify.select, "select", return_value=([], [], []))
    def test_unresponsive_action_falls_back(self, wait, launch):
        self.assertFalse(notify.review_notice())
        launch.return_value.kill.assert_called_once()
        self.assertEqual(launch.call_args.args[0], ["/usr/bin/python3", "-IB", "/usr/lib/hearthav/notify.py", "--review", "Review activity"])

    @patch.object(notify.subprocess, "Popen", side_effect=OSError())
    def test_at_most_one_pending_action_per_notice(self, launch):
        existing = Mock()
        existing.poll.return_value = None
        with patch.object(notify, "review_jobs", {"Review activity": existing}):
            self.assertFalse(notify.review_notice())
            self.assertFalse(notify.review_notice("untrusted data"))
            launch.assert_not_called()
            self.assertFalse(notify.review_notice("Major intrusion alert"))
        launch.assert_called_once()

    @patch.object(notify, "MANAGED", True)
    @patch.object(notify.voices, "play")
    @patch.object(notify, "review_notice", return_value=True)
    @patch.object(notify.subprocess, "run")
    def test_warning_actions_and_delivery_fallback(self, fallback, action, play):
        with patch("builtins.print"):
            for title, (critical, _) in notify.NOTICES.items():
                with self.subTest(title=title):
                    self.assertTrue(notify.fixed_notice(title))
                    action.assert_called_with(title, False)
                    self.assertNotIn("journalctl", notify.notice_body(title))
            fallback.assert_not_called()
            action.return_value = False
            self.assertTrue(notify.fixed_notice("Possible threat"))
            self.assertIn("critical", fallback.call_args.args[0])
            self.assertIn("Keep the file closed", fallback.call_args.args[0][-1])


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

    def test_learning_exception_is_exact_and_narrow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = "/etc/systemd/system/hearthd.service.d/learning.conf"
            file = root/name[1:]
            file.parent.mkdir(parents=True, mode=0o755)
            for directory in file.parents:
                if directory == root:
                    break
                directory.chmod(0o755)
            file.write_text("[Service]\nLoadCredential=learning.key:/etc/hearthd-secrets/learning.key\n")
            file.chmod(0o644)
            self.assertTrue(guard.learning_override(name, root, os.getuid()))
            self.assertFalse(guard.learning_override(name+" /tmp/other.conf", root, os.getuid()))
            file.chmod(0o664)
            self.assertFalse(guard.learning_override(name, root, os.getuid()))
            file.chmod(0o644)
            file.write_text(file.read_text()+"ExecStart=/bin/false\n")
            self.assertFalse(guard.learning_override(name, root, os.getuid()))

    def test_signed_transition_cannot_be_replaced_with_legacy_or_replayed(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            seed = root/"test.pem"
            public = root/"etc/hearthd/upgrade.pub"
            public.parent.mkdir(parents=True)
            private = ["/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519", "-out", seed]
            subprocess.run(private, check=True)
            der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-in", seed, "-pubout", "-outform", "DER"])
            public.write_text(der[-32:].hex()+"\n")
            public.chmod(0o644)
            boot = root/"proc/sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True)
            boot.write_text("73349225-20a5-4b5f-a513-d4ac7ac70004")
            record = root/guard.CORE_TRANSITION
            record.parent.mkdir()
            a, b = "a"*64, "b"*64
            body = f"hearth-upgrade-v1 {boot.read_text()} {a} {b} 100 220\n"
            record.write_text(body)
            record.chmod(0o644)
            sign = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", seed, "-in", record])
            signed = body+sign.hex()+"\n"
            with patch.object(guard.time, "clock_gettime", return_value=110) as now:
                record.write_text(signed)
                self.assertTrue(guard.approved_transition(a, b, root, os.getuid()))
                self.assertFalse(guard.approved_transition(b, a, root, os.getuid()))
                for bad in (f"{a} {b}\n", signed.replace("220", "219"), body+"00"*64+"\n"):
                    record.write_text(bad)
                    self.assertFalse(guard.approved_transition(a, b, root, os.getuid()))
                record.write_text(signed)
                removal = body.replace(b+" ", "absent ")
                record.write_text(removal)
                signature = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", seed, "-in", record])
                record.write_text(removal+signature.hex()+"\n")
                self.assertTrue(guard.approved_transition(a, None, root, os.getuid(), True))
                self.assertFalse(guard.approved_transition(a, b, root, os.getuid(), True))
                record.write_text(signed)
                now.return_value = 220
                self.assertFalse(guard.approved_transition(a, b, root, os.getuid()))
                now.return_value = 110
                boot.write_text("bb349225-20a5-4b5f-a513-d4ac7ac70004")
                self.assertFalse(guard.approved_transition(a, b, root, os.getuid()))

    def test_missing_key_and_unified_package_never_enable_unsigned_removal(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root/guard.CORE_TRANSITION
            path.parent.mkdir(mode=0o755)
            old = "a"*64
            path.write_text(old+" absent\n")
            path.chmod(0o644)
            prior = dict(core_manifest=old, core_unified=True)
            with patch.object(guard, "verify", return_value={"ok":True, "failures":[]}), patch.object(guard,"report"):
                new = guard.inspect_packages(prior, root, os.getuid())
                self.assertEqual(new["core_manifest"], old)
                self.assertTrue(new["core_unified"] and new["core_drift"])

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

    @patch.object(core_alerts.time, "monotonic_ns", return_value=100)
    def test_fusion_ai_cadence_factor_delivers_all_alerts(self, clock):
        rows = [
            [1, "sensor.credential_egress", 42, 90],
            [2, "sensor.persistence_write", 42, 91],
            [3, "fw.uncategorized", 42, 92],
            [4, "fusion.major", 42, 94],
        ]
        latest = [4, [["transition", 4.2], ["cadence", 3.1], ["fusion.ai_cadence", 1.0]]]
        packet = [1, "lsm", "strict", False, False, True, rows, 0, latest, False, True]
        core_alerts.validate_unified(packet, 100)
        stream, emit = core_alerts.Unified(), Mock()
        with patch.object(core_alerts, "unified_snapshot", return_value=packet):
            stream.poll(emit)
        self.assertEqual(emit.call_count, 4)
        self.assertEqual([c.kwargs["rule_id"] for c in emit.call_args_list], [r[1] for r in rows])
        self.assertIn("fusion.ai_cadence", stream.status["factors"])
        self.assertIn("fusion.ai_cadence", core_alerts.FACTORS)


if __name__ == "__main__":
    unittest.main()
