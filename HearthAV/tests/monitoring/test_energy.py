#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Power fixtures and a simulated monitor clock. No threads, watches or host observations."""
from contextlib import ExitStack
import itertools
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import monitor
import preferences as p


class SourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def supply(self, name, status=None, scope=None):
        node = self.root / name
        node.mkdir()
        if status:
            (node / "status").write_bytes(status.encode("ascii") + b"\n")
        if scope:
            (node / "scope").write_bytes(scope.encode("ascii") + b"\n")
        return node

    def test_optional_scope(self):
        self.assertFalse(p.battery(self.root / "unavailable"))
        self.assertFalse(p.battery(self.root))
        self.supply("AC")
        self.supply("BAT0", "Charging")
        self.assertFalse(p.battery(self.root))
        self.supply("BAT1", "Discharging")
        self.assertTrue(p.battery(self.root))

    def test_peripheral_does_not_set_host_power_mode(self):
        built_in = self.supply("BAT0", "Full", "System")
        peripheral = self.supply("Wireless mouse", "Discharging", "Device")
        for order in ((built_in, peripheral), (peripheral, built_in)):
            with self.subTest(first=order[0].name):
                self.assertFalse(p.battery(SimpleNamespace(iterdir=lambda: iter(order))))
        (built_in / "status").write_bytes(b"Discharging\n")
        self.assertTrue(p.battery(self.root))

    def test_unavailable_sibling_in_either_order(self):
        spare = self.supply("Dock", "Unknown", "System")
        built_in = self.supply("BAT0", "Discharging", "System")
        original = Path.open

        def read(path, *args, **kwargs):
            if path == spare / "status":
                raise OSError("No reading available")
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", read):
            for order in ((built_in, spare), (spare, built_in)):
                with self.subTest(first=order[0].name):
                    self.assertTrue(p.battery(SimpleNamespace(iterdir=lambda: iter(order))))

    def test_all_schedule_choices(self):
        for energy, power, minutes, batch, seconds in itertools.product(
            p.CHOICES["energy"], (False, True), p.CHOICES["sweep_minutes"],
            p.CHOICES["batch_size"], p.CHOICES["process_seconds"],
        ):
            settings = p.validate(dict(energy=energy, sweep_minutes=minutes, batch_size=batch,
                                       process_seconds=seconds))
            save = {"adaptive": power, "performance": False, "economy": True}[energy]
            expected = dict(economy=save, sweep=minutes * (120 if save else 60),
                            batch=min(batch, 75) if save else batch,
                            interval=seconds * (2 if save else 1),
                            mappings=6 if save else 18, idle=.025 if save else 0)
            self.assertEqual(p.schedule(settings, power), expected)


class SchedulingTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        home = enter(tempfile.TemporaryDirectory())
        enter(patch.dict(os.environ, HOME=home, HEARTHAV_BOOT="0"))
        enter(patch.object(monitor, "xdg_dirs", return_value=[]))
        enter(patch.object(monitor.bh, "Watches", return_value=SimpleNamespace(paths={})))
        enter(patch.object(monitor.bh, "_startup_snapshot", return_value={}))
        self.processes = SimpleNamespace(check=Mock(return_value=12), rapid=Mock(), pending={},
                                         stats={"inspected": 4})
        enter(patch.object(monitor.bh, "Processes", return_value=self.processes))
        self.source = enter(patch.object(p, "battery", return_value=False))
        self.verified = enter(patch.object(p, "snapshot"))
        self.clock = enter(patch.object(monitor.time, "monotonic", return_value=1))
        enter(patch.object(monitor.guard, "heartbeat", return_value={}))
        self.saved = enter(patch.object(monitor.events, "save"))
        self.service = monitor.Monitor(Mock(), roots=[], bulk=[], startup=(), deception_enabled=False)

    def configure(self, **changes):
        self.verified.return_value = (dict(valid=True), p.validate(changes))
        self.service.configure()
        self.assertEqual(self.service.worker.economy, self.service.power["economy"])

    def report(self):
        self.service.publish()
        return self.saved.call_args.args[1]

    def test_explicit_choices_need_no_power_reads(self):
        for energy in ("economy", "performance"):
            self.configure(energy=energy)
            self.assertIs(self.report()["power"]["economy"], energy == "economy")
        self.source.assert_not_called()

    def test_automatic_follows_fresh_reading_and_preserves_settings(self):
        for state in (False, True, False):
            self.source.return_value = state
            self.configure()
            result = self.report()
            self.assertEqual(result["protections"], p.DEFAULTS)
            self.assertIs(result["power"]["economy"], state)
            self.assertEqual(self.processes.batch, 6 if state else 18)
        self.assertEqual(self.source.call_count, 3)

    def test_disabling_observation_retires_current_count(self):
        self.configure()
        self.service.sample_processes(1)
        self.assertEqual(self.report()["checked_processes"], 12)
        self.configure(watch_processes=False)
        self.service.sample_processes(2)
        result = self.report()
        self.assertFalse(result["protections"]["watch_processes"])
        self.assertEqual(result["checked_processes"], 0)
        self.assertEqual(result["mappings"]["inspected"], 4)
        self.processes.check.assert_called_once()
        self.configure()
        self.service.sample_processes(3)
        self.assertEqual(self.report()["checked_processes"], 12)

    def test_preserve_earlier_deadline_and_ignore_unchanged_preferences(self):
        self.configure(energy="performance", process_seconds=10)
        self.service.sample_processes(1)
        for now, mode in ((2, "economy"), (3, "performance"), (4, "performance"), (6, "economy")):
            self.clock.return_value = now
            self.configure(energy=mode, process_seconds=10)
            self.service.sample_processes(now)
            self.assertEqual(self.service.process_at, 11)
        self.processes.check.assert_called_once()
        self.service.sample_processes(11)
        self.assertEqual(self.service.process_at, 31)

    def test_restore_shorter_interval(self):
        self.configure(energy="economy", process_seconds=10)
        self.service.sample_processes(1)
        self.assertEqual(self.service.process_at, 21)
        self.clock.return_value = 6
        self.configure(energy="performance", process_seconds=2)
        self.assertEqual(self.report()["power"]["interval"], 2)
        self.service.sample_processes(6)
        self.assertEqual(self.processes.check.call_count, 2)
        self.assertEqual(self.service.process_at, 8)

    def test_earlier_regular_deadline_is_independent_of_extra_pass(self):
        self.configure(process_seconds=10)
        self.service.sample_processes(1)
        self.service.quick.urgent.set()
        self.service.sample_processes(3)
        self.assertEqual(self.processes.check.call_count, 2)
        self.configure(process_seconds=5)
        self.assertEqual(self.service.process_at, 6)
        self.assertEqual(self.service.extra_at, 13)

    def test_power_changes_keep_live_events_and_completed_files(self):
        queue = self.service.tasks
        worker = self.service.worker
        worker.cache["Completed agenda"] = (1, 2, 3)
        queue.submit("Long catalogue", size=2*1024**2)
        queue.submit("Small note", size=512)
        queue.submit("Edited agenda", size=512)
        queue.submit("Edited agenda", live=True)
        for choice, name in (("economy", "Edited agenda"), ("performance", "Small note"),
                             ("adaptive", "Long catalogue")):
            self.configure(energy=choice)
            self.assertEqual(queue.next(), name)
            self.assertTrue(worker.cached("Completed agenda", (1, 2, 3)))
        self.assertFalse(queue.dropped)

    def test_browser_returns_to_one_minute_cadence(self):
        browser = self.service.browser
        browser.check = Mock(side_effect=lambda: iter(()))
        browser.step(True, 1, True)
        self.assertEqual(browser.next_at, 301)
        for tick in (11, 21, 60):
            browser.step(True, tick, False)
            browser.check.assert_called_once()
        browser.step(True, 61, False)
        self.assertEqual(browser.check.call_count, 2)
        self.assertEqual(browser.next_at, 121)

    def test_browser_completes_in_progress_pass_with_existing_budget(self):
        browser = self.service.browser
        browser.gaps = 0
        seen = []

        def work():
            for i in range(160):
                seen.append(i)
                yield True
            browser.status = dict(state="observed", files=len(seen), gaps=0)

        browser.check = Mock(side_effect=work)
        browser.step(True, 1, False)
        self.assertEqual(len(seen), 96)
        browser.step(True, 2, True)
        self.assertEqual(len(seen), 128)
        browser.step(True, 3, False)
        self.assertEqual(seen, list(range(160)))
        self.assertEqual(browser.status["files"], 160)
        browser.step(True, 33, True)
        browser.check.assert_called_once()
        browser.step(True, 63, True)
        self.assertEqual(browser.check.call_count, 2)
        self.assertEqual(len(seen), 192)


if __name__ == "__main__":
    unittest.main()
