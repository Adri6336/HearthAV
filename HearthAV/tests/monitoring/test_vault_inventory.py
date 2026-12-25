#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary incomplete vault records, no real GUI or external scanner."""
from contextlib import closing, ExitStack, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import scanner
import vault


@unittest.skipUnless(0 < os.getuid() == os.geteuid(), "Needs an ordinary desktop account")
class Inventory(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        self.addCleanup(os.umask, os.umask(0o077))
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        state = self.home / ".local/state/hearthav"
        enter(patch.dict(os.environ, {"HOME": str(self.home)}, clear=True))
        enter(patch.multiple(scanner, HOME=self.home, STATE=state))
        enter(patch.multiple(vault, HOME=self.home, STATE=state, VAULT=state / "quarantine"))
        enter(patch.object(events, "STATE", state))
        enter(patch.object(vault, "_locations", return_value=[(vault.VAULT, None)]))
        enter(patch.object(guard, "managed_generation", return_value=None))
        enter(patch.object(guard, "local_anchor", return_value=None))

    def note(self, name, *, mode_failed=False):
        note = self.home / name
        note.write_bytes(b"harmless note")
        note.chmod(0o750)
        sha = hashlib.sha256(note.read_bytes()).hexdigest()
        if mode_failed:
            with patch.object(vault, "_apply_mode", side_effect=OSError("unavailable")), self.assertRaises(OSError):
                vault.isolate(note, sha)
        else:
            return vault.isolate(note, sha)

    def record_only(self, name):
        key = self.note(name)
        with patch.object(vault, "_discard_empty", return_value=False):
            self.assertEqual(vault.restore(key), self.home / name)
        self.assertTrue((vault.VAULT / key / "info.json").exists())
        return key

    def views(self):
        cli = str(ROOT / "hearthav")
        out, err = io.StringIO(), io.StringIO()
        gtk = Mock(Window=object)
        gtk.Dialog.return_value.run.return_value = gtk.ResponseType.CANCEL
        gi = SimpleNamespace(Gtk=gtk, Pango=Mock(), Gdk=Mock(), Gio=Mock(), GLib=Mock())
        no_ui = {"gi": Mock(repository=gi), "gi.repository": gi, "alloy": Mock(),
                 "bash_inspector": Mock(), "offline_ui": Mock(), "voices": Mock()}
        window = Mock()
        window.get_allocated_width.return_value = 980
        window.log.quarantine_history.return_value = {}
        labels = []
        with patch.object(vault, "restore", side_effect=AssertionError("Unexpected restore")), \
                patch.object(sys, "path", sys.path.copy()):
            with patch.object(sys, "argv", [cli, "vault"]), redirect_stdout(out), redirect_stderr(err), \
                    self.assertRaises(SystemExit) as exit_code:
                runpy.run_path(cli, run_name="__main__")
            self.assertEqual(exit_code.exception.code, 0)
            with patch.dict(sys.modules, no_ui):
                view = runpy.run_path(str(_paths.source_path("desktop.py")))["Window"]
            with patch.dict(view.restore.__globals__, {"label": lambda text, **kw: labels.append(text)}):
                window.background.side_effect = lambda load, complete: complete(load())
                window.restore_dialog.side_effect = lambda data: view.restore_dialog(window, data)
                view.restore(window)
        window.background.assert_called_once()
        window.confirm.assert_not_called()
        if window.result.set_text.called:
            labels.append(window.result.set_text.call_args.args[0])
        entries = list(vault.items())
        self.assertEqual(out.getvalue().splitlines(), [f"{key} {info['path']} {info['sha']}" for key, info in entries])
        self.assertEqual(gtk.ListStore.return_value.append.call_count, len(entries))
        if entries:
            self.assertEqual([call.args[0] for call in gtk.TreeViewColumn.call_args_list],
                             ["File", "Quarantined", "Original warning"])
        for message in (err.getvalue(), *labels):
            self.assertNotIn(str(self.home), message)
            self.assertNotIn("private-note", message)
        with closing(events.Log()) as log:
            self.assertTrue(log.integrity()["valid"])
        return err.getvalue(), " ".join(labels)

    def test_ordinary_and_empty_inventory_keep_the_original_listing(self):
        self.assertEqual(self.views(), ("", "Quarantine is empty."))
        self.note("private-note")
        self.assertEqual(self.views(), ("", ""))

    def test_history_matches_the_specific_quarantined_warning(self):
        path = self.home / "example"
        path.write_bytes(b"sample")
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        with closing(events.Log()) as log:
            log.emit("review", path, "Original warning", sha)
            ident = log.recent(with_ids=True)[0][5]
            log.emit("review", path, "Different rule", sha)
            key = vault.isolate(path, sha, event_id=ident)
            entries = list(vault.items())
            when, reason = log.quarantine_history(entries)[key]
            self.assertNotEqual(when, "Unknown")
            self.assertEqual(reason, "Original warning")
            self.assertFalse(log.quarantine_history([(key, dict(entries[0][1], path="other"))]))
            self.assertEqual(vault.restore(key), path)

    def test_no_payload_is_not_a_restore_choice_or_a_clean_empty_inventory(self):
        self.record_only("private-note")
        for message in self.views():
            self.assertIn("no file to restore", message)
            self.assertIn("permissions", message)
            self.assertIn("Activity", message)
            self.assertNotIn("empty", message)
        self.assertEqual((self.home / "private-note").read_bytes(), b"harmless note")

    def test_reusing_an_id_after_a_committed_restore_does_not_imply_isolation(self):
        key = self.record_only("private-note")
        original = self.home / "private-note"
        previous = original.stat()
        with self.assertRaisesRegex(ValueError, "Missing quarantine proof") as error:
            vault.restore(key)
        self.assertIn("original location", str(error.exception))
        self.assertIn("Activity", str(error.exception))
        self.assertNotIn("isolated", str(error.exception))
        self.assertTrue(os.path.samestat(original.stat(), previous))
        self.assertEqual(original.stat().st_mode, previous.st_mode)
        self.assertEqual(original.read_bytes(), b"harmless note")
        self.assertTrue((vault.VAULT / key / "info.json").exists())
        with closing(events.Log()) as log:
            self.assertTrue(log.integrity()["valid"])
            actions = log.db.execute("SELECT action FROM activity ORDER BY seq DESC LIMIT 3")
            self.assertEqual([row[0] for row in actions], ["restore_failed", "restore_requested", "restored"])

    def test_a_move_in_progress_is_neither_a_failure_nor_a_restore_choice(self):
        path = self.home / "private-note"
        path.write_bytes(b"ordinary")
        notices = set()

        def during_move():
            self.assertTrue(path.exists())
            self.assertEqual(list(vault.items(notices=notices)), [])

        key = vault.isolate(path, hashlib.sha256(b"ordinary").hexdigest(), before_move=during_move)
        self.assertEqual(len(notices), 1)
        [notice] = notices
        self.assertIn("no file to restore", notice)
        self.assertNotIn("failed", notice.lower())
        self.assertNotIn("restored", notice.lower())
        self.assertEqual(self.views(), ("", ""))
        self.assertEqual(vault.restore(key), path)

    def test_mixed_inventory_preserves_choices_and_bounds_notices(self):
        for index in range(2):
            self.record_only(f"private-note-returned-{index}")
            self.note(f"private-note-held-{index}", mode_failed=True)
        healthy = self.note("private-note-ordinary")
        self.assertEqual(len(list(vault.items())), 3)
        for message in self.views():
            self.assertEqual(message.count("unexpected permissions"), 1)
            self.assertEqual(message.count("no file to restore"), 1)
        self.assertEqual(len(list(vault.items())), 3)
        self.assertEqual(vault.restore(healthy), self.home / "private-note-ordinary")


if __name__ == "__main__":
    unittest.main()
