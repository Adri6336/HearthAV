#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only verifier status is a bounded hint, never a quarantine decision."""
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import notify
import preferences
import scanner


class VerifierStatus(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        mock = patch.object(preferences, "STATE", state)
        mock.start()
        self.addCleanup(mock.stop)
        self.status = state/"responder.json"
        now = int(time.time())
        self.report = dict(updated=now, ready=True, pid=os.getpid())
        self.monitor = dict(updated=now, pid=os.getpid(), phase="Monitoring", protections=dict(auto_quarantine=True),
                            engine="1.5.5", db_time=now, audit=dict(valid=True))
        self.health = dict(healthy=True, checked_at=now, unit_checks_pending=False)

    def test_invalid_numeric_reports_are_unavailable(self):
        with patch.object(guard, "heartbeat", return_value=dict(boot_id="fixture", monotonic=5.)):
            for invalid in (10**400, float("inf"), float("nan"), True, None, -1, "5"):
                with self.subTest(value=type(invalid).__name__):
                    self.assertFalse(scanner.current_definitions(invalid))
                    self.assertFalse(guard.fresh(dict(monotonic=invalid, boot_id="fixture"), "updated", 30, 5.))
                    self.assertEqual(events.format_time(invalid), "Unknown")
        self.assertTrue(scanner.current_definitions(time.time()))
        self.assertNotEqual(events.format_time(time.time()), "Unknown")

    def test_ineligible_snapshot_never_checks_a_process(self):
        folder = self.status.parent
        path = folder / "status.json"
        with patch.object(events, "STATE", folder), patch.object(os, "kill") as liveness:
            for bad in ([], None, "stale", {"pid": 1}, {"pid": True}, {"pid": -99},
                        {"pid": 10**400}, {"pid": 3.5}):
                if isinstance(bad, dict):
                    bad = self.monitor | bad
                events.save("status.json", bad)
                with self.subTest(report=type(bad).__name__):
                    self.assertFalse(events.status()["active"])
            for payload in (b"{", b" " * 65536 + json.dumps(self.monitor).encode()):
                path.write_bytes(payload)
                self.assertFalse(events.status()["active"])
            events.save("status.json", self.monitor)
            path.chmod(0o644)
            self.assertFalse(events.status()["active"])
            path.chmod(0o600)
            previous = folder / "previous"
            path.rename(previous)
            path.symlink_to(previous)
            self.assertFalse(events.status()["active"])
            liveness.assert_not_called()
            path.unlink()
            previous.rename(path)
            self.assertTrue(events.status()["active"])
            liveness.assert_called_once_with(os.getpid(), 0)

    def test_ready_guard_does_not_mask_unavailable_downloads_volume(self):
        cli = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))
        status = dict(active=True, phase="Monitoring", engine="1.5.5", database=1, signatures=1,
                      db_time=int(time.time()), landlock=4, watches=1, startup=1, checked_processes=1,
                      counts={}, pending=0, coverage_errors=0, last_drained=None, audit={"valid": True})
        shield = dict(state="off", directories=0, blocked=0, system_changes=0)
        with patch.object(scanner, "HERE", Path("/usr/lib/hearthav")), \
             patch.object(events, "status", return_value=status), \
             patch.object(guard, "health", return_value=self.health), \
             patch.object(guard, "shield_status", return_value=shield), \
             patch.object(audit, "downloads_policy", side_effect=["ready", "unavailable", "ready"]), \
             patch("builtins.print"):
            self.assertEqual(cli["show_status"](), 0)
            self.assertEqual(cli["show_status"](), 2)
            with patch.object(audit, "downloads_policy", return_value="ready"):
                for phase in ("Loading signatures", "Scanner stopped"):
                    status["phase"] = phase
                    self.assertEqual(cli["show_status"](), 2)
            status["phase"] = "Monitoring"
            status["browser"] = dict(state="partial", files=1, gaps=1)
            self.assertEqual(cli["show_status"](), 2)

    def test_regular_queue_and_prior_walk_checkpoint_have_distinct_labels(self):
        cli = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))
        checkpoint = self.monitor["updated"] - 60
        data = self.monitor | dict(active=True, database=1, signatures=1, landlock=4,
                                   watches=3, startup=2, checked_processes=1,
                                   counts=dict(checked=5, unknown=4, unchecked=2, interrupted=1),
                                   power=dict(economy=False), baseline={}, pending=3,
                                   enumerating=False, coverage_errors=0, last_drained=checkpoint)
        with patch.object(events, "status", return_value=data), \
             patch.object(guard, "managed_status", return_value=None), \
             patch.object(audit, "downloads_policy", return_value="ready"), patch("builtins.print") as output:
            cli["show_status"]()
            messages = [" ".join(str(v) for v in call.args) for call in output.call_args_list]
            self.assertTrue(any("5 checks · 3 queued or scanning" in line for line in messages))
            self.assertTrue(any("Incomplete file inspections · 4" in line for line in messages))
            self.assertIn("2 unchecked · 1 interrupted", messages)
            self.assertIn("Last scheduled walk with an empty queue " + events.format_time(checkpoint), messages)
            self.assertFalse(any("Last queue completion" in line for line in messages))

    def test_incomplete_display_does_not_claim_coverage_or_hide_existing_alerts(self):
        cli = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))
        data = self.monitor | dict(active=True, database=1, signatures=1, landlock=4,
                                   watches=3, startup=2, checked_processes=1, counts={},
                                   power=dict(economy=False), baseline={}, pending=0,
                                   enumerating=False, coverage_errors=0, last_drained=None)
        with patch.object(events, "status", return_value=data), \
             patch.object(guard, "managed_status", return_value=None), \
             patch.object(audit, "downloads_policy", return_value="ready"), patch("builtins.print") as output:
            self.assertEqual(cli["show_status"](), 0)
            for key in ("db_time", "signatures", "landlock", "database", "watches", "counts",
                        "pending", "coverage_errors", "audit", "power"):
                with self.subTest(missing=key), patch.dict(data):
                    data.pop(key)
                    self.assertEqual(cli["show_status"](), 2)
            for change in (dict(counts={"checked": [1]}), dict(database=True), dict(signatures=0),
                           dict(engine="\x1b[2J"), dict(folders=[17]), dict(browser={"files": "many"}),
                           dict(mappings=[]), dict(power=None), dict(audit=[]), dict(started=10**400),
                           dict(phase="Loading signatures", pending=[]), dict(deception={"managed_decoys": "many"}),
                           dict(baseline={"file": {"samples": "one", "ready": True}}),
                           dict(baseline={"file": {"samples": 1, "ready": True, "last": {"factors": [None]}}})):
                with self.subTest(field=next(iter(change))), patch.dict(data, change):
                    self.assertEqual(cli["show_status"](), 2)
                    self.assertTrue(events.display_status()["report_incomplete"])
            data.update(counts={"match": 1}, pending=[], deception={"major_alert": True}, audit={"valid": False})
            output.reset_mock()
            self.assertEqual(cli["show_status"](), 2)
            self.assertIn("Intrusion trap threshold", str(output.call_args_list))
            self.assertIn("Activity journal verification failed", str(output.call_args_list))
            self.assertEqual(events.display_status()["counts"]["match"], 1)
            data["active"] = False
            self.assertNotIn("deception", events.display_status())

    def test_partial_snapshot_rendered_and_cold_scan_modes_preserved(self):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        import desktop
        window = Mock(closed=False, stopping=False, watch_ready=False)
        window.watcher.pid = os.getpid()
        window.safe_list.get_active.return_value = window.limits.get_active.return_value = False
        window.zone_warning.get_visible.return_value = False
        data = dict(pid=os.getpid(), active=True, phase="Monitoring", database=0, signatures=0,
                    on_demand=True, watches=3, pending=0, counts={}, checked_processes=0,
                    startup=1, coverage_errors=0, audit={"valid": True})
        with patch.object(events, "status", return_value=data), patch.object(desktop.voices, "play") as play:
            for change, headline in (({}, "Limited background scanning"),
                                      (dict(phase="Loading signatures"), "Getting ready"),
                                      (dict(on_demand=False), "incomplete")):
                data["phase"] = "Monitoring"
                data.update(change)
                desktop.Window.apply_status(window, (False, False), None, [], events.display_status(),
                                            "portable", False)
                self.assertIn(headline, window.title_line.set_text.call_args.args[0])
            play.assert_not_called()

    def test_intrusion_gap_is_visible_without_changing_response_authority(self):
        cli = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))
        status = self.monitor | dict(active=True, database=1, signatures=1, landlock=4,
                                      watches=1, startup=1, checked_processes=1, counts={}, baseline={},
                                      power=dict(economy=False),
                                      pending=0, coverage_errors=0, last_drained=None)
        now = self.monitor["updated"]
        with patch.object(events, "status", return_value=status), \
             patch.object(guard, "managed_status", return_value=None), \
             patch.object(audit, "downloads_policy", return_value="ready"), \
             patch("builtins.print") as output, patch.object(notify, "send", return_value=True) as send:
            for active in (False, True):
                status["deception"] = dict(active=active, coverage_incomplete=True)
                output.reset_mock()
                self.assertEqual(cli["show_status"](), 2)
                self.assertIn("Intrusion trap coverage incomplete", str(output.call_args_list))
                self.assertFalse(notify.issues(self.health, status, now))
                cursor = {}
                send.reset_mock()
                notify.alarms(cursor, self.health, status, now)
                notify.alarms(cursor, self.health, status, now+1)
                send.assert_called_once()
                self.assertEqual(send.call_args.args[:2], (False, "Intrusion trap coverage incomplete"))
            status["deception"]["coverage_incomplete"] = False
            self.assertEqual(cli["show_status"](), 0)
            notify.alarms(cursor, self.health, status, now+2)
            self.assertNotIn("trap_alert", cursor)
            status["deception"].update(active=False, major_alert=True, coverage_incomplete=True)
            self.assertEqual(cli["show_status"](), 2)
            self.assertIn("CRITICAL", str(output.call_args_list))

    def test_desktop_intrusion_gap_and_major_alert_priority(self):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        import desktop
        window = Mock(closed=False, stopping=False, watch_ready=False)
        window.watcher.pid = os.getpid()
        window.safe_list.get_active.return_value = window.limits.get_active.return_value = False
        window.zone_warning.get_visible.return_value = False
        status = self.monitor | dict(active=True, signatures=1, pending=0, enumerating=False)
        with patch.object(desktop.voices, "play") as play:
            for active in (True, False):
                status["deception"] = dict(active=active, coverage_incomplete=True)
                desktop.Window.apply_status(window, (False, False), None, [], status, "portable", False)
                self.assertIn("incomplete", window.title_line.set_text.call_args.args[0])
                self.assertIn("Incomplete", window.shield_info.set_text.call_args.args[0])
                play.assert_not_called()
            status["deception"]["major_alert"] = True
            desktop.Window.apply_status(window, (False, False), None, [], status, "pending", False)
            self.assertIn("Critical", window.title_line.set_text.call_args.args[0])

    def test_stopped_worker_with_recent_heartbeat(self):
        self.write()
        status = self.monitor | dict(phase="Scanner stopped")
        self.assertEqual(audit.verifier_status(status, self.health), "unconfirmed")
        self.assertTrue(notify.issues(self.health, status, int(time.time())))
        status["phase"] = "Loading signatures"
        self.assertEqual(audit.verifier_status(status, self.health), "unconfirmed")

    def test_reloading_holds_requests_and_recovery_tones_but_not_incidents(self):
        now = self.monitor["updated"]
        status = self.monitor | dict(phase="Loading signatures", request_id=10,
                                     started=now-600, loading_since=350.)
        cursor = dict(title="Scanner heartbeat missing")
        with patch.object(notify.time, "monotonic", return_value=400.), \
             patch.object(notify, "job", None), patch.object(notify, "MANAGED", True), \
             patch.object(notify, "warm_relay", notify.WarmRelay()), \
             patch.object(notify, "send", return_value=True) as send, \
             patch.object(notify.voices, "play") as play, patch.object(notify, "launch") as launch, \
             patch.object(guard, "verify", return_value={"ok": True}):
            self.assertTrue(notify.issues(self.health, status, now))
            notify.respond(cursor, self.health, status, now)
            self.assertNotIn("response_id", cursor)
            launch.assert_not_called()
            notify.alarms(cursor, self.health, status, now)
            self.assertEqual(cursor["title"], "Scanner heartbeat missing")
            send.assert_not_called()
            play.assert_not_called()
            notify.alarms({}, self.health | dict(last_incident={"time": now-1}), status, now)
            self.assertEqual(send.call_args.args[1], "Earlier protection failure")
            notify.alarms(cursor, self.health, self.monitor, now)
            play.assert_called_once_with("resumed")
            status.update(loading_since=250.)
            notify.alarms({}, self.health, status, now)
            self.assertEqual(send.call_args.args[1], "Scanning engine unavailable")

    def test_relay_rejects_absent_or_unknown_phase_and_missing_definition_date(self):
        for change in (dict(phase=None), dict(phase="other"), dict(db_time=None), dict(pid=1),
                       dict(pid=True), dict(pid=3.5), dict(pid=2**31), dict(pid="4")):
            with self.subTest(change=change):
                self.assertTrue(notify.issues(self.health, self.monitor | change, self.monitor["updated"]))

    def test_desktop_waits_for_monitoring_before_announcing_activation(self):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        import desktop
        window = Mock(closed=False, stopping=False, watch_ready=False, scan_attention=False)
        window.watcher.pid = os.getpid()
        window.safe_list.get_active.return_value = window.limits.get_active.return_value = False
        window.zone_warning.get_visible.return_value = False
        status = self.monitor | dict(active=True, signatures=1, pending=0, enumerating=False)
        with patch.object(desktop.voices, "play") as play:
            for report in (status, dict(status, folders=["Downloads"], coverage_errors=1),
                           dict(status, folders=["Downloads"], audit={"valid": False})):
                desktop.Window.apply_status(window, (False, False), None, [], report, "portable", False)
                self.assertFalse(window.watch_ready)
                play.assert_not_called()
            status["folders"] = ["Downloads"]
            for phase in ("Scanner stopped", "Loading signatures", "Monitoring"):
                status["phase"] = phase
                desktop.Window.apply_status(window, (False, False), None, [], status, "portable", False)
                if phase != "Monitoring":
                    self.assertNotIn("is checking", window.sub.set_text.call_args.args[0])
                    play.assert_not_called()
                else:
                    play.assert_called_once_with("activate")

    def test_opted_in_relay_shortens_the_coalescing_window(self):
        for worker, opted, expected in ((None, False, 0.5), (None, True, 0.025),
                                        (SimpleNamespace(stdout=22), True, 0.1)):
            with patch.object(notify.warm_relay, "worker", worker), \
                 patch.object(notify.warm_relay, "opted_in", opted), \
                 patch.object(notify.select, "poll") as factory, \
                 patch.object(notify.os, "read", return_value=b""), \
                 patch.object(notify.time, "monotonic", return_value=30), \
                 patch.object(notify.time, "sleep") as sleep:
                factory.return_value.poll.return_value = [(11, 1)]
                notify.wait_status(11)
                self.assertAlmostEqual(sleep.call_args.args[0], expected)
                factory.return_value.poll.assert_called_once_with(10000)

    def write(self, **changes):
        self.status.write_text(json.dumps(self.report | changes))
        self.status.chmod(0o600)

    def test_settings_and_health_gate_the_advisory(self):
        self.write()
        self.assertEqual(audit.verifier_status(self.monitor, self.health), "warm")
        for changes in (dict(config_error=True), dict(xdg_changed=True),
                        dict(engine=None), dict(audit=dict(valid=False)), dict(updated=0)):
            self.assertEqual(audit.verifier_status(self.monitor | changes, self.health), "unconfirmed")
        for changes in (dict(healthy=False), dict(unit_checks_pending=True), dict(checked_at=0)):
            self.assertEqual(audit.verifier_status(self.monitor, self.health | changes), "unconfirmed")
        self.monitor["protections"]["auto_quarantine"] = False
        self.assertEqual(audit.verifier_status(self.monitor, self.health), "off")

    def test_no_claim_on_missing_stale_or_unsafe_report(self):
        def check():
            self.assertEqual(audit.verifier_status(self.monitor, self.health), "unconfirmed")
        check()
        for changes in (dict(updated=self.report["updated"]-45), dict(updated=self.report["updated"]+90),
                        dict(ready=False), dict(ready=1), dict(pid=-1), dict(pid=True), dict(extra="a"*1024)):
            self.write(**changes)
            check()
        self.write()
        self.status.chmod(0o644)
        check()
        moved = self.status.rename(self.status.with_name("other"))
        moved.chmod(0o600)
        self.status.symlink_to(moved)
        check()

    def test_status_cli_header_baseline_rescue_and_json_output(self):
        import io
        from contextlib import redirect_stdout
        cli = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))
        data = self.monitor | dict(
            active=True, database=1, signatures=100, landlock=4,
            watches=3, startup=2, checked_processes=1, counts={"checked": 5},
            power=dict(economy=False),
            baseline={"file": {"ready": True, "samples": 120}, "process": {"ready": False, "samples": 12}},
            pending=0, enumerating=False, coverage_errors=0, last_drained=None,
        )
        with patch.object(events, "status", return_value=data), \
             patch.object(guard, "managed_status", return_value=None), \
             patch.object(audit, "downloads_policy", return_value="ready"):
            text_buf = io.StringIO()
            with redirect_stdout(text_buf):
                rc = cli["show_status"]()
            self.assertEqual(rc, 0)
            text = text_buf.getvalue()
            self.assertTrue(text.splitlines()[0].startswith("HearthAV Status · Active"))
            self.assertIn("Offline recovery ·", text)
            self.assertIn("File: 120 samples (ready)", text)
            self.assertNotIn("{'file':", text)
            json_buf = io.StringIO()
            with redirect_stdout(json_buf):
                rc_json = cli["show_status"](as_json=True)
            self.assertEqual(rc_json, 0)
            parsed = json.loads(json_buf.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertIn("offline_recovery", parsed)
            self.assertIn("File: 120 samples (ready)", parsed["baseline_summary"])

    def test_desktop_specific_amber_headlines_and_recovery_posture(self):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        import desktop
        window = Mock(closed=False, stopping=False, watch_ready=False, scan_attention=False)
        window.watcher.pid = os.getpid()
        window.safe_list.get_active.return_value = window.limits.get_active.return_value = False
        window.zone_warning.get_visible.return_value = False
        base = self.monitor | dict(active=True, signatures=1, pending=0, enumerating=False, folders=["Downloads"])
        with patch.object(desktop.voices, "play"):
            desktop.Window.apply_status(window, (False, False), None, [], base | {"config_error": True}, "portable", False)
            self.assertEqual(window.title_line.set_text.call_args.args[0], "Settings need review")
            desktop.Window.apply_status(window, (False, False), None, [], base | {"coverage_errors": 2}, "portable", False)
            self.assertEqual(window.title_line.set_text.call_args.args[0], "Folder watch limit (2 errors)")
            desktop.Window.apply_status(
                window, (False, False), None, [],
                base | {"browser": {"state": "partial", "files": 3, "gaps": 1}}, "portable", False,
            )
            self.assertEqual(window.title_line.set_text.call_args.args[0], "Browser extension check incomplete")


if __name__ == "__main__":
    unittest.main()
