#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch, Mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import browser
import monitor
import audit
import guard
import preferences
import events


class Observers(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.home = Path(td.name)
        self.emit = Mock()
        self.submit = Mock()
        self.watch = browser.Browser(self.emit, self.submit, self.home)
        self.ext = self.home/".config/chromium/Default/Extensions/example/1"
        self.ext.mkdir(parents=True)
        self.state = self.home/"state"
        self.state.mkdir(mode=0o700)
        for module in (preferences, events):
            replacement = patch.object(module,"STATE",self.state)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.manifest = self.ext/"manifest.json"

    def collect(self):
        list(self.watch.check())

    def test_sensitive_manifest(self):
        self.manifest.write_text('{"permissions":["cookies"],"host_permissions":["<all_urls>"]}')
        self.collect()
        self.assertEqual(self.emit.call_args.args[2], browser.BROAD)
        self.assertEqual(len(self.emit.call_args.args[3]),64)
        self.assertEqual(audit.classify("review", browser.BROAD)[:2], ("browser","browser.permissions"))
        self.collect()
        self.assertEqual(self.emit.call_count,1)
        self.assertNotIn("example",(self.state/browser.CHECKPOINT).read_text())

    def test_change_and_privacy(self):
        (self.ext.parents[2]/"History").write_text("excluded")
        self.manifest.write_text('{"permissions":["activeTab"]}')
        self.collect()
        self.assertFalse(self.emit.called)
        self.assertEqual(self.submit.call_count,1)
        self.assertEqual(self.submit.call_args.args[0], self.manifest)
        code = self.ext/"service.js"
        code.write_text("// fixture")
        self.collect()
        self.emit.assert_called_once_with("change",code,browser.CODE)
        self.assertEqual(self.submit.call_count,2)
        self.watch = browser.Browser(self.emit,self.submit,self.home)
        self.collect()
        self.assertEqual(self.submit.call_count,4)
        code.write_text("// new revision")
        self.collect()
        self.assertEqual(self.submit.call_count,5)

    def test_bridge(self):
        directory = self.home/".mozilla/native-messaging-hosts"
        directory.mkdir(parents=True)
        self.collect()
        path = directory/"test.json"
        path.write_text("{}")
        self.collect()
        self.emit.assert_called_once_with("change",path,browser.BRIDGE)

    def test_link_and_special_files_are_not_submitted(self):
        (self.ext/"skip.js").symlink_to("/nonexistent")
        os.mkfifo(self.ext/"pipe.js")
        self.collect()
        self.assertFalse(self.submit.called)
        self.assertEqual(self.watch.status["state"],"partial")

    def test_partial_manifest_still_scanned_until_repaired(self):
        self.collect()
        self.manifest.write_bytes(b"{bad")
        self.collect()
        self.assertEqual(self.watch.status["gaps"], 1)
        self.submit.assert_called_once_with(self.manifest, False, 4)
        self.emit.assert_any_call("change", self.manifest, browser.CODE)
        self.emit.reset_mock()
        self.collect()
        self.assertEqual(self.watch.status["state"], "partial")
        self.submit.assert_called_once()
        self.emit.assert_called_once_with("error", "Browser extensions", browser.PARTIAL)

        self.watch = browser.Browser(self.emit, self.submit, self.home)
        self.collect()
        self.assertEqual(self.watch.status["state"], "partial")
        self.assertEqual(self.submit.call_count, 2)
        self.manifest.write_text('{"permissions":["cookies","<all_urls>"]}')
        self.collect()
        self.assertEqual(self.watch.status["state"], "observed")
        self.assertEqual(self.submit.call_count, 3)
        self.assertIn(browser.BROAD, [c.args[2] for c in self.emit.call_args_list])

    def test_vanished_entry_does_not_end_directory_walk(self):
        gone = SimpleNamespace(name="old.js", stat=Mock(side_effect=FileNotFoundError))
        denied = SimpleNamespace(name="locked.js", stat=Mock(side_effect=PermissionError))
        script = self.ext/"current.js"
        script.write_bytes(b"")
        kept = SimpleNamespace(name=script.name, stat=script.stat)
        self.watch.gaps = self.watch.entries = 0
        with patch.object(browser.os, "scandir") as entries:
            entries.return_value.__enter__.return_value = [gone, denied, kept]
            self.assertEqual(list(self.watch.children(self.ext)), [(script, script.stat().st_mode)])
        self.assertEqual(self.watch.gaps, 1)

    def test_disable_resumes(self):
        self.manifest.write_text("{}")
        self.watch.step(False,0,False)
        self.assertFalse(self.submit.called)
        self.assertEqual(self.watch.status["state"],"off")
        for i in range(8):
            self.watch.step(True,i,False)
        self.assertEqual(self.watch.status["state"],"observed")
        self.submit.assert_called_once()

    def test_budget(self):
        self.manifest.write_bytes(b" " * 270000)
        self.collect()
        self.assertEqual(self.watch.status["gaps"],1)
        self.collect()
        self.assertEqual(self.watch.status["gaps"], 1)
        self.submit.assert_called_once()
        with patch.object(browser,"MAX_ENTRIES",1):
            self.collect()
        self.assertEqual(self.watch.status["state"],"partial")

    def test_custom_roots_do_not_expand_scope(self):
        obj = monitor.Monitor(Mock(), [self.home], [], [], False)
        self.addCleanup(obj.watches.close)
        self.assertFalse(obj.watch_profile)

    def test_startup_gap_is_debounced(self):
        obj = SimpleNamespace(shield={}, shield_misses=0, log=SimpleNamespace(emit=self.emit))
        with patch.dict(os.environ,HEARTHAV_BOOT="1"), patch.object(guard,"shield_status") as sample:
            sample.return_value = dict(state="stale", blocked=0, system_changes=0)
            for _ in range(2):
                monitor.Monitor.check_shield(obj)
            self.emit.assert_not_called()
            monitor.Monitor.check_shield(obj)
            self.assertEqual(self.emit.call_count,1)

    def test_shield(self):
        obj = SimpleNamespace(shield={},log=SimpleNamespace(emit=self.emit))
        with patch.dict(os.environ,HEARTHAV_BOOT="1"), patch.object(guard,"shield_status") as sample:
            sample.return_value = dict(state="active",blocked=2,system_changes=0)
            monitor.Monitor.check_shield(obj)
            monitor.Monitor.check_shield(obj)
            self.assertEqual(self.emit.call_count,1)
            self.assertEqual(audit.classify(*self.emit.call_args.args[::2])[1],"shield.blocked")
            self.assertEqual(self.emit.call_args.kwargs["rule_id"], "shield.blocked")
            sample.return_value = dict(state="degraded",blocked=2,system_changes=1)
            monitor.Monitor.check_shield(obj)
            self.assertEqual(self.emit.call_count,3)
            self.assertEqual(self.emit.call_args_list[1].kwargs["rule_id"], "shield.configuration")
            sample.return_value = dict(state="off",blocked=0,system_changes=0)
            monitor.Monitor.check_shield(obj)
            self.assertEqual(self.emit.call_count,3)

    def test_status_ownership_and_freshness(self):
        data=dict(monotonic=int(time.monotonic()),directories=1,gaps=0,watches=14,
                  overflows=0,system_changes=1,blocked=3)
        with patch.object(guard.pwd,"getpwuid",return_value=SimpleNamespace(pw_name="test")), \
             patch.object(guard.pwd,"getpwnam",return_value=SimpleNamespace(pw_uid=980)), \
             patch.object(guard.os.path,"lexists",return_value=True), \
             patch.object(Path,"lstat",return_value=SimpleNamespace(st_mode=0o40755, st_uid=980)), \
             patch.object(guard,"read_file") as read:
            read.return_value=json.dumps(data)
            self.assertEqual(guard.shield_status()["state"],"active")
            for diff in (dict(monotonic=0),dict(blocked=True),dict(extra=3),dict(overflows=-1)):
                read.return_value=json.dumps(data|diff)
                self.assertEqual(guard.shield_status()["state"],"stale")
            read.return_value=json.dumps(data|dict(gaps=1))
            self.assertEqual(guard.shield_status()["state"],"degraded")

if __name__=="__main__":
    unittest.main()
