#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Managed watchdog admission fixtures. Never query or change the host service manager."""
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import monitor

NOW = 1700000000
GEN = "e"*64
REPORT = f"HAV2 98 4 1 {'a'*64} 0 {'b'*64} 222 {NOW} {GEN} ready"
SCANNER = "hearthav-monitor@alex.service"
TIMER = "hearthav-verify@alex.timer"
SERVICE = "hearthav-verify@alex.service"


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.accounts = {1000: "alex"}
        self.units = {
            SCANNER: dict(User="alex", Type="simple", MainPID="222", NotifyAccess="main", WatchdogUSec="1min 15s",
                          ActiveState="active", SubState="running", UnitFileState="enabled", StatusText=REPORT,
                          ExecMainStartTimestampMonotonic="1000000"),
            TIMER: dict(Unit=SERVICE, Result="success", UnitFileState="enabled", ActiveState="active",
                        SubState="waiting", InvocationID="f"*32, ActiveEnterTimestampMonotonic="1000000",
                        LastTriggerUSecMonotonic="1min 30s"),
            SERVICE: dict(User="alex", Type="oneshot", Result="success", ActiveState="inactive", SubState="dead",
                          InactiveEnterTimestampMonotonic="93000000", ExecMainStartTimestampMonotonic="90000000",
                          ExecMainExitTimestampMonotonic="92000000", ExecMainCode="1", ExecMainStatus="0"),
        }
        for name, values in self.units.items():
            template = name.replace("@alex", "@")
            values.update(Id=name, LoadState="loaded", DropInPaths="", NeedDaemonReload="no",
                          FragmentPath="/usr/lib/systemd/system/"+template)
        self.run = self.enter(patch.object(guard.subprocess, "run"))
        self.clock = self.enter(patch.object(guard.time, "monotonic_ns", return_value=100_000_000_000))
        self.enter(patch.object(guard.time, "time", return_value=NOW))
        self.enter(patch.object(guard, "_VERIFIED_TIMERS", {}))

    def enter(self, change):
        self.addCleanup(change.stop)
        return change.start()

    def check(self):
        self.run.return_value.stdout = "\n\n".join("\n".join(f"{k}={v}" for k, v in fields.items())
                                                  for fields in self.units.values())+"\n"
        return guard.managed_service_issues(self.accounts, GEN)

    def test_success_and_partial_roster(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.run.call_count, 1)
        self.assertEqual(set(self.run.call_args.args[0][-3:]), set(self.units))
        self.accounts[1002] = "sam"
        self.assertEqual(self.check(), ["managed_lifecycle_unavailable"])
        for unit, props in list(self.units.items()):
            self.units[unit.replace("alex", "sam")] = {k: v.replace("alex", "sam") for k, v in props.items()}
        self.assertEqual(self.check(), [])
        self.units[SCANNER.replace("alex", "sam")]["User"] = "alex"
        self.assertEqual(self.check(), ["monitor_identity_or_state"])

    def test_missing_duplicate_untrusted_or_inaccessible_data(self):
        for changes in (dict(Id=SERVICE), dict(NeedDaemonReload="yes"), dict(DropInPaths="/override"),
                        dict(FragmentPath="/tmp/replaced"), dict(LoadState="masked")):
            with self.subTest(changes=changes), patch.dict(self.units[TIMER], changes):
                self.assertEqual(self.check(), ["managed_lifecycle_unavailable"])
        self.run.side_effect = subprocess.TimeoutExpired("systemctl", 6)
        self.assertEqual(self.check(), ["managed_lifecycle_unavailable"])
        self.assertFalse(guard._VERIFIED_TIMERS)

    def test_status_requires_current_pid_generation_and_active_watchdog(self):
        for changes in (dict(WatchdogUSec="0"), dict(ActiveState="activating"), dict(SubState="auto-restart"),
                        dict(ExecMainStartTimestampMonotonic="99000000"), dict(MainPID="333"),
                        dict(StatusText=REPORT.replace(GEN, "d"*64)), dict(NotifyAccess="all")):
            with self.subTest(changes=changes), patch.dict(self.units[SCANNER], changes):
                self.assertEqual(self.check(), ["monitor_identity_or_state"])

    def test_reject_stale_loading_legacy_or_degraded_reports_without_advancing(self):
        good = guard.monitor_anchors({}, {SCANNER: REPORT}, [], True, 100, True)
        self.assertEqual(len(good), 1)
        samples = [
            ("HAV1 "+" ".join(REPORT.split()[1:7]), "monitor_status_missing"),
            (REPORT.replace(" 98 ", " 64 "), "monitor_stalled"),
            (REPORT.replace(str(NOW), str(NOW-72*3600)), "monitor_definitions_unavailable"),
            (REPORT.replace(str(NOW), str(NOW+3601)), "monitor_definitions_unavailable"),
            (REPORT.replace(" 4 ", " 0 "), "monitor_definitions_unavailable"),
            (REPORT.replace("ready", "on_demand"), "monitor_on_demand_incomplete"),
            (REPORT.replace("ready", "queue"), "monitor_queue_incomplete"),
            (REPORT.replace("ready", "unknown"), "monitor_status_missing"),
            (REPORT.replace(" 1 ", " 0 "), "activity_integrity"),
        ]
        for report, issue in samples:
            with self.subTest(issue=issue):
                self.units[SCANNER]["StatusText"] = report
                self.assertEqual(self.check(), [issue])
                errors = []
                result = guard.monitor_anchors({"audit_anchors": good}, {SCANNER: report}, errors, True, 100, True)
                self.assertEqual(result, good)
                self.assertEqual(errors, [issue])

    def test_enabled_timer_alone_is_insufficient(self):
        for who, changes in (
                (TIMER, dict(LastTriggerUSecMonotonic="0")), (TIMER, dict(InvocationID="0"*32)),
                (TIMER, dict(ActiveState="inactive")), (TIMER, dict(ActiveEnterTimestampMonotonic="94000000")),
                (TIMER, dict(Unit="other.service")), (TIMER, dict(Result="resources")),
                (SERVICE, dict(Result="exit-code")), (SERVICE, dict(ExecMainCode="0")),
                (SERVICE, dict(ExecMainStatus="1")), (SERVICE, dict(ActiveState="failed")),
                (SERVICE, dict(ExecMainStartTimestampMonotonic="0", ExecMainExitTimestampMonotonic="0")),
                (SERVICE, dict(ExecMainStartTimestampMonotonic="3000000", ExecMainExitTimestampMonotonic="4000000"))):
            with self.subTest(changes=changes), patch.dict(self.units[who], changes):
                self.assertEqual(self.check(), ["managed_verifier_unconfirmed"])
        self.assertEqual(self.check(), [])

    def test_live_oneshot_needs_previous_verified_completion_in_same_timer(self):
        busy = dict(ActiveState="activating", SubState="start", InactiveExitTimestampMonotonic="98000000")
        with patch.dict(self.units[SERVICE], busy):
            self.assertEqual(self.check(), ["managed_verifier_unconfirmed"])
        self.assertEqual(self.check(), [])
        with patch.dict(self.units[SERVICE], busy):
            self.assertEqual(self.check(), [])
            self.units[TIMER]["InvocationID"] = "1"*32
            self.assertEqual(self.check(), ["managed_verifier_unconfirmed"])
            self.units[TIMER]["InvocationID"] = "f"*32
            self.assertEqual(self.check(), ["managed_verifier_unconfirmed"])
        self.assertEqual(self.check(), [])
        self.units[SERVICE].update(busy)
        self.clock.return_value = 339_000_000_000
        self.units[SCANNER]["StatusText"] = REPORT.replace(" 98 ", " 338 ")
        self.assertEqual(self.check(), ["managed_verifier_unconfirmed"])


class Coverage(unittest.TestCase):
    def setUp(self):
        self.info = dict(engine="test", db_time=time.time(), signatures=10, database=4)
        m = self.monitor = monitor.Monitor(Mock(), processes=False)
        self.addCleanup(m.watches.close)
        m.worker.is_alive = m.quick.is_alive = Mock(return_value=True)
        m.integrity = {"valid": True}
        m.unified.status = dict(file_policy=True, mode="lsm", partial=False, control=True, pending=False,
                                profile="strict")
        m.worker.phase = "Monitoring"
        m.browser.status = dict(state="observed", gaps=0)
        m.watch_checked = True
        m.watches.paths = dict(enumerate(Path.home()/name for name in ("Downloads", "Documents", "Desktop")))
        self.assertEqual(m.scanner_state(self.info), "ready")

    def test_lease_pauses_learning_without_blocking_first_admission(self):
        m = self.monitor
        with patch.object(guard, "managed_generation", return_value=GEN), \
                patch.object(guard, "managed_lease", return_value=False):
            m.refresh_learning(self.info)
            self.assertTrue(m.managed_gap)
            self.assertTrue(m.profile.paused)
            self.assertEqual(m.scanner_state(self.info), "ready")

    def test_trap_failure_pauses_learning_without_revoking_scanner_checkpoint(self):
        m = self.monitor
        m.deception_enabled = False
        with patch.object(monitor.deception, "DeceptionManager", side_effect=OSError) as start, \
                patch.object(monitor.events, "save") as save:
            m.start_traps()
            start.assert_not_called()
            m.publish()
            self.assertEqual(save.call_args.args[1]["deception"], {})
            m.deception_enabled = True
            m.start_traps()
            m.refresh_learning(self.info, periodic=False)
            m.publish()
            self.assertTrue(m.profile.paused)
            self.assertEqual(m.scanner_state(self.info), "ready")
            self.assertEqual(save.call_args.args[1]["deception"],
                             dict(active=False, coverage_incomplete=True))
        m.resume_after = 0.
        m.deception = Mock(coverage_incomplete=True)
        m.refresh_learning(self.info, periodic=False)
        self.assertTrue(m.profile.paused)
        m.deception.coverage_incomplete = False
        m.refresh_learning(self.info, periodic=False)
        self.assertFalse(m.profile.paused)

    def test_incomplete_stopped_stalled_or_stale_engine(self):
        m = self.monitor
        for changes, expected in ((dict(on_demand=True), "on_demand"), (dict(signatures=0), "engine"),
                                  (dict(db_time=0), "definitions"), (dict(database=0), "engine")):
            self.assertEqual(m.scanner_state(self.info | changes), expected)
        with patch.object(m.worker, "last_progress", time.monotonic()-181):
            self.assertEqual(m.scanner_state(self.info), "engine")
        m.worker.phase = "Loading signatures"
        self.assertEqual(m.scanner_state(self.info), "engine")

    def test_idle_engine_exit_detected_without_queued_scan(self):
        m = self.monitor
        with patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor, "Engine") as engine, patch.object(m.tasks, "next") as wait:
            engine.return_value.__enter__.return_value.proc.poll.return_value = 1
            wait.side_effect = AssertionError("waited after worker exit")
            m.worker.run()
            wait.assert_not_called()
        self.assertIn("engine exited", m.worker.fatal)
        self.assertEqual(m.scanner_state(self.info), "engine")

    def test_lost_roots_browser_coverage_settings_and_policy(self):
        m = self.monitor
        for wd in tuple(m.watches.paths):
            path = m.watches.paths.pop(wd)
            self.assertEqual(m.scanner_state(self.info), "watch")
            m.watches.paths[wd] = path
            self.assertEqual(m.scanner_state(self.info), "ready")
        with patch.object(m, "watch_checked", False):
            self.assertEqual(m.scanner_state(self.info), "watch")
        with patch.dict(m.browser.status, state="pending"):
            self.assertEqual(m.scanner_state(self.info), "browser")
        with patch.object(m, "config_error", True):
            self.assertEqual(m.scanner_state(self.info), "settings")
        for changes in (dict(file_policy=False), dict(pending=True), dict(mode="cgroup"), dict(partial=True)):
            with patch.dict(m.unified.status, changes):
                self.assertEqual(m.scanner_state(self.info), "kernel")

    def test_pending_startup_retry_holds_recovery_until_accepted_and_drained(self):
        m = self.monitor
        m.deception_enabled = False
        m.tasks.dropped = 1
        m.refresh_learning(self.info, periodic=False)
        self.assertTrue(m.profile.paused)
        self.assertEqual(m.tasks.take_drops(), 1)
        m.startup.retry.add("login entry")
        m.recheck_until = time.monotonic()-1
        m.refresh_learning(self.info, periodic=False)
        self.assertTrue(m.profile.paused)
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.startup.retry.clear()
        m.tasks.busy = True
        m.refresh_learning(self.info, periodic=False)
        self.assertTrue(m.profile.paused)
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.tasks.busy = False
        m.refresh_learning(self.info, periodic=False)
        self.assertEqual(m.scanner_state(self.info), "ready")
        self.assertFalse(m.profile.paused)

    def test_drops_block_until_quiet_reconciled_and_drained_then_recover(self):
        m = self.monitor
        m.event_losses = m.quick.dropped = 1
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.refresh_learning(self.info, periodic=False)
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.tasks.busy = True
        m.recheck_until = time.monotonic()-1
        m.refresh_learning(self.info, periodic=False)
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.tasks.busy = False
        m.watch_checked = False
        m.refresh_learning(self.info, periodic=False)
        self.assertEqual(m.scanner_state(self.info), "queue")
        m.watch_checked = True
        m.refresh_learning(self.info, periodic=False)
        self.assertEqual((m.event_losses, m.early_drops), (1, 1))
        self.assertEqual(m.scanner_state(self.info), "ready")


if __name__ == "__main__":
    unittest.main()
