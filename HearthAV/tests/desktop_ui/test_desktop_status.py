#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""GTK-free dashboard status selection and precedence combination tests."""
import os
from pathlib import Path
import runpy
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop_status


def _healthy_monitor(**overrides):
    base = {
        "active": True,
        "pid": 4242,
        "phase": "Monitoring",
        "engine": "1.5.5",
        "signatures": 1000,
        "db_time": int(time.time()),
        "folders": ["/home/user/Downloads"],
        "pending": 0,
        "enumerating": False,
        "counts": {"checked": 10},
        "protections": {"watch_processes": True, "learn": True},
        "power": {"economy": False},
        "audit": {"valid": True},
    }
    base.update(overrides)
    return base


class DashboardStatusSelectionTests(unittest.TestCase):
    def test_fresh_heartbeat_with_stopped_scanner_never_reports_active_scanning(self):
        for phase in ("Scanner stopped", "Stopped"):
            with self.subTest(phase=phase):
                view = desktop_status.select_dashboard_status(
                    _healthy_monitor(phase=phase), "ready", False, definitions_current=True
                )
                self.assertEqual(view.title, "Background checks have stopped")
                self.assertEqual(view.severity, "attention")
                self.assertFalse(view.quiet)
                self.assertFalse(view.watching)
                self.assertEqual(view.context_action, ("Open Activity", "Activity"))

    def test_incomplete_report_warns_without_claiming_unavailable_coverage(self):
        view = desktop_status.select_dashboard_status(
            _healthy_monitor(report_incomplete=True), "ready", False, definitions_current=True
        )
        self.assertEqual(view.title, "Monitor report incomplete")
        self.assertEqual(view.sidebar_text, "Status unavailable")
        self.assertFalse(view.quiet)
        self.assertEqual(view.severity, "attention")
        self.assertEqual(view.context_action, ("Open Activity", "Activity"))

    def test_pending_startup_check_does_not_mask_hit_major_trap_or_invalid_history(self):
        # Pending alone shows startup check banner.
        pending_only = desktop_status.select_dashboard_status(
            _healthy_monitor(), "pending", False, definitions_current=True
        )
        self.assertEqual(pending_only.title, "Checking startup services")
        self.assertFalse(pending_only.quiet)
        self.assertEqual(pending_only.severity, "attention")

        # Current signature hit beats pending startup check.
        with_hit = desktop_status.select_dashboard_status(
            _healthy_monitor(), "pending", "clamav.match", definitions_current=True
        )
        self.assertEqual(with_hit.title, "Review a signature match")
        self.assertEqual(with_hit.severity, "critical")

        # Major intrusion trap beats pending startup check.
        with_trap = desktop_status.select_dashboard_status(
            _healthy_monitor(deception={"active": True, "major_alert": True}),
            "pending",
            False,
            definitions_current=True,
        )
        self.assertEqual(with_trap.title, "Critical · Intrusion traps triggered")
        self.assertTrue(with_trap.crisis)
        self.assertTrue(with_trap.major_trap)

        # Invalid history beats pending startup check.
        with_invalid = desktop_status.select_dashboard_status(
            _healthy_monitor(audit={"valid": False}), "pending", False, definitions_current=True
        )
        self.assertEqual(with_invalid.title, "Critical · Can’t verify activity")
        self.assertTrue(with_invalid.crisis)
        self.assertTrue(with_invalid.audit_invalid)

    def test_boot_alert_invalid_history_and_major_trap_precedence(self):
        data = _healthy_monitor(
            audit={"valid": False},
            deception={"active": True, "major_alert": True},
        )
        view = desktop_status.select_dashboard_status(data, "alert", "clamav.match", definitions_current=True)
        # Boot alert wins the headline.
        self.assertEqual(view.title, "Critical · Protection check failed")
        self.assertEqual(view.severity, "critical")
        self.assertTrue(view.crisis)
        self.assertTrue(view.boot_alert)
        self.assertTrue(view.audit_invalid)
        self.assertTrue(view.major_trap)
        # Major trap still determines crisis instructions and dismissal controls.
        self.assertEqual(view.first_step, "Disconnect Wi-Fi or unplug Ethernet now.")
        self.assertEqual(view.crisis_review_label, "Review trap alerts in Activity")
        self.assertTrue(view.show_crisis_dismiss)
        self.assertFalse(view.show_alert_shortcut)
        self.assertFalse(view.show_context_shortcut)

        # Once the major trap is acknowledged, boot alert controls the crisis checklist.
        acked = desktop_status.select_dashboard_status(
            data, "alert", False, decoy_acknowledged=True, definitions_current=True
        )
        self.assertEqual(acked.title, "Critical · Protection check failed")
        self.assertFalse(acked.major_trap)
        self.assertFalse(acked.show_crisis_dismiss)
        self.assertIn("Keep new files closed", acked.first_step)

    def test_healthy_watcher_activation_requires_intended_pid_and_quiet_state(self):
        # Matching PID and quiet state allows activation notice.
        quiet_view = desktop_status.select_dashboard_status(
            _healthy_monitor(pid=777),
            "portable",
            False,
            has_watcher=True,
            stopping=False,
            watcher_pid=777,
            definitions_current=True,
            system_install_present=False,
        )
        self.assertEqual(quiet_view.title, "Background checks are on")
        self.assertEqual(quiet_view.severity, "active")
        self.assertTrue(quiet_view.quiet)
        self.assertTrue(quiet_view.watching)

        # Different PID does not qualify as our watcher.
        other_pid = desktop_status.select_dashboard_status(
            _healthy_monitor(pid=888),
            "portable",
            False,
            has_watcher=True,
            stopping=False,
            watcher_pid=777,
            definitions_current=True,
            system_install_present=False,
        )
        self.assertFalse(other_pid.watching)

        # Stale definitions makes status non-quiet even if PID matches.
        stale = desktop_status.select_dashboard_status(
            _healthy_monitor(pid=777),
            "portable",
            False,
            has_watcher=True,
            stopping=False,
            watcher_pid=777,
            definitions_current=False,
            system_install_present=False,
        )
        self.assertFalse(stale.quiet)
        self.assertEqual(stale.title, "Threat list needs an update")

    def test_delayed_refresh_after_filter_change_or_close_does_not_paint_stale_data(self):
        gtk = SimpleNamespace(Window=object, TreePath=SimpleNamespace(new_from_indices=tuple))
        repository = SimpleNamespace(
            Gtk=gtk, Pango=None, Gdk=None, Gio=None,
            GLib=SimpleNamespace(Error=RuntimeError, idle_add=lambda fn, *args: fn(*args)),
        )
        voices_mock = Mock()
        no_ui = {
            "gi": Mock(repository=repository), "gi.repository": repository, "alloy": Mock(),
            "bash_inspector": Mock(), "offline_ui": Mock(), "voices": voices_mock, "vault": Mock(),
        }
        with patch.dict(sys.modules, no_ui):
            window_cls = runpy.run_path(str(_paths.source_path("desktop.py")))["Window"]

        # Closed window ignores delayed refresh completely.
        closed_win = Mock(closed=True, loading=True)
        self.assertFalse(window_cls.apply_status(closed_win, (False, False), [], [], _healthy_monitor(), "portable", False))
        closed_win.title_line.set_text.assert_not_called()
        voices_mock.play.assert_not_called()

        # Filter mismatch triggers a fresh refresh without painting stale state.
        stale_win = Mock(closed=False, loading=True)
        stale_win.safe_list.get_active.return_value = True
        stale_win.limits.get_active.return_value = False
        stale_win.needs_attention.get_active.return_value = False
        stale_win.stack.get_visible_child_name.return_value = "Overview"
        self.assertFalse(window_cls.apply_status(stale_win, (False, False), [], [], _healthy_monitor(), "portable", False))
        stale_win.refresh.assert_called_once_with()
        stale_win.title_line.set_text.assert_not_called()

        # Matching watcher + quiet state triggers one-shot activation chime.
        live_win = Mock(
            closed=False, loading=True, stopping=False, watch_ready=False,
            scan_attention=False, network_profile="balanced", records=[], record_filter=None,
        )
        live_win.watcher = SimpleNamespace(pid=os.getpid())
        live_win.safe_list.get_active.return_value = False
        live_win.limits.get_active.return_value = False
        live_win.needs_attention.get_active.return_value = False
        live_win.zone_warning.get_visible.return_value = False
        live_win.stack.get_visible_child_name.return_value = "Overview"
        live_win.result.get_text.return_value = "Starting checks…"
        live_win._deception_acknowledged = lambda *_: False
        data = _healthy_monitor(pid=os.getpid())
        window_cls.apply_status(live_win, (False, False), None, [], data, "portable", False)
        voices_mock.play.assert_called_once_with("activate")
        self.assertTrue(live_win.watch_ready)
        # Second apply does not replay the one-shot chime.
        window_cls.apply_status(live_win, (False, False), None, [], data, "portable", False)
        voices_mock.play.assert_called_once_with("activate")


if __name__ == "__main__":
    unittest.main()
