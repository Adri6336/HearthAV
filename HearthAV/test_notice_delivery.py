# SPDX-License-Identifier: GPL-2.0-only
"""Private log, no desktop or external notification calls."""
from contextlib import ExitStack
import subprocess
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import events
import scanner
import voices


class DirectDelivery(unittest.TestCase):
    def setUp(self):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        state = self.home / ".local/state/hearthav"
        stack.enter_context(patch.multiple(scanner, HOME=self.home, STATE=state))
        stack.enter_context(patch.object(events, "STATE", state))
        self.voice = stack.enter_context(patch.object(voices, "play"))
        self.send = stack.enter_context(patch.object(events.subprocess, "run"))
        self.now = stack.enter_context(patch.object(events, "time"))
        self.now.time.return_value = time.time()
        self.now.monotonic.return_value = 1.
        exists = Path.exists
        stack.enter_context(patch.object(Path, "exists",
                                        lambda p: str(p) == "/usr/bin/notify-send" or exists(p)))

    def logger(self, **kw):
        self.log = events.Log(desktop=True, **kw)
        self.addCleanup(self.log.close)

    def emit(self, name="private-note", **kwargs):
        return self.log.emit("match", self.home / name, "Inert control", "0" * 64, **kwargs)

    def test_failed_send_does_not_start_the_successful_duplicate_cooldown(self):
        self.logger()
        failures = (subprocess.CalledProcessError(1, "notify-send"),
                    subprocess.TimeoutExpired("notify-send", 3), OSError("unavailable"))
        self.send.side_effect = [*failures, None, None]
        for elapsed, expected in ((1, 1), (2, 1), (11, 2), (21, 3), (31, 4), (76, 4), (3630, 4), (3631, 5)):
            self.now.monotonic.return_value = elapsed
            self.assertTrue(self.emit())
            self.assertEqual(self.send.call_count, expected)
        self.assertTrue(self.send.call_args.kwargs["check"])
        self.assertEqual(self.voice.call_count, 2)
        self.assertEqual(len(self.log.recent()), 1)
        self.assertTrue(self.log.integrity()["valid"])

    def test_successful_aggregation_uses_elapsed_time_not_wall_clock(self):
        self.logger()
        self.emit()
        self.now.time.return_value += 7200
        self.emit("another-note")
        self.assertEqual(self.send.call_count, 1)
        self.now.time.return_value -= 14400
        self.now.monotonic.return_value += 45
        self.emit("third-note")
        self.assertEqual(self.send.call_count, 2)

    def test_voice_unavailable_does_not_hide_visual_warning(self):
        self.logger()
        self.voice.side_effect = RuntimeError("No threads")
        self.assertTrue(self.emit())
        self.send.assert_called_once()
        command = self.send.call_args.args[0]
        self.assertEqual(command[command.index("-t") + 1], "0")
        self.assertNotIn("private-note", str(command))
