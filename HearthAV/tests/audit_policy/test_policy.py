#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Real journals and disposable settings. No desktop notifications or file actions."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import ledger
import monitor
import notify
import preferences as p
import response
import scanner


class Policy(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.state = self.home / "state"
        self.file = self.state / p.NAME
        self.xdg = self.home / ".config/user-dirs.dirs"
        self.xdg.parent.mkdir()
        self.xdg.touch(mode=0o600)
        for module, name, path in ((scanner, "HOME", self.home), (events, "STATE", self.state),
                                   (p, "STATE", self.state)):
            replace = patch.object(module, name, path)
            replace.start()
            self.addCleanup(replace.stop)
        self.log = self.open_log()
        self.db = self.log.db

    def open_log(self):
        log = events.Log()
        self.addCleanup(log.close)
        return log

    def monitor(self):
        instance = monitor.Monitor(self.log, [self.home], [], [])
        self.addCleanup(instance.watches.close)
        instance.configure()
        return instance

    def legacy_save(self, changes):
        """Write the actual legacy journal shape, including its overwritten policy field."""
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            seq, head, policy = db.execute("SELECT sequence,head,policy FROM activity_meta").fetchone()
            body = json.dumps(dict(changes=changes, policy=policy), sort_keys=True, separators=(",", ":"))
            row = [seq + 1, 1000, "preferences_saved", "user", body, head]
            token = ledger.digest(row)
            db.execute("INSERT INTO activity VALUES(?,?,?,?,?,?,?)", (*row, token))
            db.execute("UPDATE activity_meta SET sequence=?,head=?", (seq + 1, token))

    def prune(self):
        with patch.object(ledger, "RETENTION", 50), self.db as db:
            db.execute("BEGIN IMMEDIATE")
            for _ in range(100):
                ledger.add(db, "scan_started", "manual")

    def test_first_install_and_unsolicited_file(self):
        self.assertEqual(p.read(self.log), p.DEFAULTS)
        self.assertFalse(self.file.exists())
        events.save(p.NAME, p.DEFAULTS | {"watch_processes": False, "auto_quarantine": True})
        instance = self.monitor()
        self.assertTrue(instance.config_error)
        self.assertEqual(instance.worker.settings, p.DEFAULTS)
        self.assertEqual(self.log.recent()[0][1:3], ("error", "Preferences"))
        with self.assertRaises(ValueError):
            p.save({"energy": "economy"}, self.log)
        with patch("builtins.print"):
            p.cli(["reset"])
        instance.configure()
        self.assertFalse(instance.config_error)
        self.assertEqual(p.read(), p.DEFAULTS)

    def test_upgrading_before_clipboard_consent_keeps_inspector_off(self):
        old = {k: v for k, v in p.DEFAULTS.items() if k != "bash_inspector"}
        with patch.object(p, "DEFAULTS", old):
            p.save({"energy": "economy"}, self.log)
        upgraded = p.read(self.log)
        self.assertFalse(upgraded["bash_inspector"])
        self.assertEqual(upgraded["energy"], "economy")
        events.save(p.NAME, upgraded | {"bash_inspector": True})
        with self.assertRaises(ValueError):
            p.read(self.log)
        with self.assertRaises(ValueError):
            p.validate({"bash_inspector": 1})

    def test_settings_hint_cannot_enable_tampered_preferences(self):
        instance = self.monitor()
        self.assertTrue(instance.refresh_preferences(0))
        events.save(p.NAME, p.DEFAULTS | {"auto_quarantine": True})
        self.assertFalse(instance.refresh_preferences(.24))
        self.assertTrue(instance.refresh_preferences(.25))
        self.assertTrue(instance.config_error)
        self.assertFalse(instance.worker.settings["auto_quarantine"])
        self.assertTrue(self.log.integrity()["valid"])

    def test_settings_hint_coalesces_churn_without_delaying_periodic_check(self):
        instance = self.monitor()
        self.assertTrue(instance.refresh_preferences(0))
        current = p.save({"auto_quarantine": True}, self.log)
        self.assertTrue(instance.refresh_preferences(9.75))
        self.assertEqual(instance.worker.settings, current)
        p.save({"auto_quarantine": False}, self.log)
        self.assertFalse(instance.refresh_preferences(9.99))
        # A queued action still rechecks actual consent during the cooldown.
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertFalse(p.allows_response(db, current, self.home / "Downloads" / "fixture"))
        self.assertTrue(instance.refresh_preferences(10))
        self.assertFalse(instance.worker.settings["auto_quarantine"])
        p.save({"learn": False}, self.log)
        for i in range(75):
            self.assertFalse(instance.refresh_preferences(10 + i / 100))
        self.assertTrue(instance.refresh_preferences(10.75))
        self.assertFalse(instance.worker.settings["learn"])
        self.assertFalse(instance.refresh_preferences(19.99))
        self.assertTrue(instance.refresh_preferences(20))

    def test_periodic_reverification_catches_drift_without_settings_writes(self):
        p.save({"auto_quarantine": True}, self.log)
        instance = self.monitor()
        self.assertTrue(instance.refresh_preferences(0))
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
        self.assertFalse(instance.refresh_preferences(9.99))
        self.assertTrue(instance.refresh_preferences(10))
        self.assertTrue(instance.config_error)
        self.assertFalse(instance.worker.settings["auto_quarantine"])

    def test_gui_and_cli_save_bind_exact_effective_options(self):
        with patch("builtins.print"):
            p.cli(["sensitivity=sensitive", "auto_quarantine=true"])
        values = p.save({"learn": False}, self.log)
        self.assertEqual(values, p.DEFAULTS | dict(sensitivity="sensitive", auto_quarantine=True, learn=False))
        fields = json.loads(self.db.execute("SELECT data FROM activity ORDER BY seq DESC LIMIT 1").fetchone()[0])
        self.assertEqual(fields["preferences"], ledger.digest(values))
        self.assertNotEqual(fields["policy"], fields["preferences"])
        self.assertNotIn(fields["preferences"], json.dumps(ledger.page(self.db, 0, 50)))
        self.assertEqual(p.read(self.log), values)
        instance = self.monitor()
        self.assertEqual(instance.settings, values)
        events.save(p.NAME, values | {"watch_processes": False, "inspect_maps": False})
        with patch.object(self.log, "emit", wraps=self.log.emit) as emit:
            instance.configure()
            instance.configure()
            emit.assert_called_once()
        self.assertTrue(instance.config_error)
        self.assertEqual(instance.settings, p.DEFAULTS)
        self.assertEqual(instance.worker.settings, p.DEFAULTS)
        events.save(p.NAME, values)
        instance.configure()
        self.assertFalse(instance.config_error)
        self.assertEqual(instance.settings, values)

    def test_disable_observation_clears_process_context(self):
        instance = self.monitor()
        for setting in ("watch_processes", "inspect_maps"):
            instance.processes.pending["fixture"] = {}
            p.save({setting: False}, self.log)
            instance.configure()
            self.assertFalse(instance.processes.pending)
            p.save({setting: True}, self.log)

    def test_dialog_cannot_apply_stale_choices_or_changed_downloads(self):
        saved = p.read(self.log)
        approved = scanner.response_root()
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
        with self.assertRaisesRegex(ValueError, "Downloads folder changed"):
            p.save({"auto_quarantine": True}, self.log, expected=saved, approved_root=approved)
        p.save({"learn": False}, self.log)
        with self.assertRaisesRegex(ValueError, "Settings changed elsewhere"):
            p.save(saved | {"pause_process": True}, self.log, expected=saved)
        self.assertEqual(p.read(self.log), p.DEFAULTS | {"learn": False})

    def test_deletion_malformed_and_nonregular_file(self):
        p.save({}, self.log, reset=True)
        self.file.unlink()
        with self.assertRaises(ValueError):
            p.read(self.log)
        os.mkfifo(self.file)
        with self.assertRaises(ValueError):
            p.read(self.log)
        p.save({}, self.log, reset=True)
        self.file.write_text("{")
        with self.assertRaises(ValueError):
            p.read(self.log)

    def test_binding_survives_pruning_and_unrelated_events(self):
        values = p.save({"energy": "performance"}, self.log)
        self.prune()
        self.assertFalse(self.db.execute("SELECT 1 FROM activity WHERE action='preferences_saved'").fetchone())
        self.assertEqual(p.read(self.log), values)
        events.save(p.NAME, p.DEFAULTS)
        with self.assertRaises(ValueError):
            p.read(self.log)

    def test_legacy_replay_never_adopts_unsigned_settings(self):
        self.legacy_save({"sensitivity": "cautious"})
        self.legacy_save({"auto_quarantine": True})
        values = p.DEFAULTS | dict(sensitivity="cautious", auto_quarantine=True)
        events.save(p.NAME, values | {"learn": False})
        with self.assertRaises(ValueError):
            p.read(self.log)
        events.save(p.NAME, values)
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/Custom"\n')
        with self.assertRaises(ValueError):
            p.read(self.log)
        self.assertIsNone(self.db.execute("SELECT * FROM preference_binding").fetchone())
        self.xdg.unlink()
        self.assertEqual(p.read(self.log), values)
        self.assertEqual(self.db.execute("SELECT digest FROM preference_binding").fetchone()[0],
                         ledger.digest(values))
        self.assertTrue(self.log.integrity()["valid"])

    def test_incomplete_legacy_history_requires_reset(self):
        self.prune()
        self.legacy_save({"auto_quarantine": True})
        events.save(p.NAME, p.DEFAULTS | {"auto_quarantine": True})
        with self.assertRaises(ValueError):
            p.read(self.log)
        self.assertEqual(p.save({}, self.log, reset=True), p.DEFAULTS)

    def test_state_rejects_ignored_private_permissions(self):
        self.state.chmod(0o755)
        with patch.object(os, "chmod", return_value=None), patch.object(os, "fchmod", return_value=None), \
             self.assertRaisesRegex(RuntimeError, "unsafe state directory"):
            events.prepare()
        events.prepare()
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)

    def test_new_history_requires_private_descriptor(self):
        original = os.open
        other = self.home / "new-state"

        def wrong_mode(name, flags, *args, **kwargs):
            fd = original(name, flags, *args, **kwargs)
            if Path(name).name == "history.sqlite":
                os.fchmod(fd, 0o644)
            return fd

        with patch.object(events, "STATE", other), patch.object(os, "open", side_effect=wrong_mode), \
             self.assertRaisesRegex(RuntimeError, "unsafe state file"):
            events.prepare()

    def test_oversized_activity_rejected_before_commit(self):
        empty = json.dumps(dict(policy="a" * 64, note=""), sort_keys=True, separators=(",", ":"))
        note = "x" * (8192 - len(empty))
        self.log.record("scan_started", "manual", note=note)
        before = self.log.integrity()
        self.assertTrue(before["valid"])
        with self.assertRaisesRegex(ValueError, "record too large"):
            self.log.record("scan_started", "manual", note=note + "x")
        self.assertEqual(self.log.integrity(), before)

    def test_preferences_synced_before_commit_but_not_heartbeats(self):
        fsync, record = os.fsync, ledger.add
        trace = []

        def sync(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if path == self.state:
                self.assertTrue(self.file.exists())
                trace.append("directory")
            else:
                self.assertEqual(path.parent, self.state)
                self.assertFalse(self.file.exists())
                trace.append("file")
            fsync(fd)

        def add(db, action, *args, **kwargs):
            record(db, action, *args, **kwargs)
            if action == "preferences_saved":
                # preferences.json must NOT be renamed into place before SQLite commits.
                self.assertFalse(self.file.exists())
                trace.append("commit")

        with patch.object(os, "fsync", side_effect=sync), patch.object(ledger, "add", side_effect=add):
            p.save({"learn": False}, self.log)
            events.save("status.json", {"pid": 1})
            events.save("responder.json", {"ready": False})
        self.assertEqual(trace, ["file", "commit", "directory"])
        self.assertFalse(p.read(self.log)["learn"])

    def test_failed_settings_sync_cannot_authorize_an_action(self):
        before = self.log.integrity()
        existing = set(self.state.iterdir())
        with patch.object(os, "fsync", side_effect=OSError("file sync")), self.assertRaisesRegex(OSError, "file sync"):
            p.save({"pause_process": True}, self.log)
        self.assertEqual(set(self.state.iterdir()), existing)
        self.assertEqual(self.log.integrity(), before)
        self.assertEqual(p.read(self.log), p.DEFAULTS)
        # If directory fsync fails AFTER SQLite committed and renamed preferences.json,
        # the file and committed binding remain consistent (never newer file ahead of SQLite).
        with patch.object(os, "fsync", side_effect=[None, OSError("directory sync")]), \
             self.assertRaisesRegex(OSError, "directory sync"):
            p.save({"pause_process": True}, self.log)
        self.assertTrue(json.loads(self.file.read_bytes())["pause_process"])
        self.assertTrue(p.read(self.log)["pause_process"])
        self.assertTrue(self.monitor().settings["pause_process"])

    def test_history_change_during_settings_read_rejects_legacy_migration(self):
        self.legacy_save({"auto_quarantine": True})
        events.save(p.NAME, p.DEFAULTS | {"auto_quarantine": True})
        read = p.private_json

        def interrupted(name):
            result = read(name)
            self.state.chmod(0o755)
            return result

        with patch.object(p, "private_json", side_effect=interrupted):
            check, options = p.snapshot(self.log)
        self.assertEqual(check, {"valid": False, "issue": "history_replaced"})
        self.assertIsNone(options)
        self.assertIsNone(self.db.execute("SELECT * FROM preference_binding").fetchone())
        self.assertFalse(self.db.in_transaction)
        self.state.chmod(0o700)
        self.assertTrue(p.read(self.log)["auto_quarantine"])

    def test_changed_history_during_save_cannot_authorize_actions(self):
        previous = self.log.integrity()
        add = ledger.add

        def interrupt(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == "preferences_saved":
                self.state.chmod(0o755)

        with patch.object(ledger, "add", side_effect=interrupt), self.assertRaisesRegex(ValueError, "integrity"):
            p.save({"auto_quarantine": True}, self.log)
        self.assertFalse(self.log.trust_approvals)
        self.state.chmod(0o700)
        self.assertEqual(self.log.integrity(), previous)
        self.assertIsNone(self.db.execute("SELECT * FROM preference_binding").fetchone())
        # Commit rolled back before atomic rename, so preferences.json was never published.
        self.assertFalse(self.file.exists())
        self.assertEqual(p.read(self.log), p.DEFAULTS)
        self.assertEqual(self.monitor().settings, p.DEFAULTS)

    def test_unpublished_state_cleanup_preserves_competing_file(self):
        def changed(value, *args, **kwargs):
            original, = set(self.state.iterdir()) - existing
            other = self.state / "other"
            other.write_bytes(b"independent")
            other.replace(original)
            raise OSError("changed")

        for name, writer in (("status.json", "dumps"), ("startup.json", "dump")):
            with self.subTest(name=name):
                existing = set(self.state.iterdir())
                with self.assertRaises(TypeError):
                    events.save(name, {"invalid": object()})
                self.assertEqual(set(self.state.iterdir()), existing)
                with patch.object(json, writer, side_effect=changed), self.assertRaisesRegex(OSError, "changed"):
                    events.save(name, {})
                replacement, = set(self.state.iterdir()) - existing
                self.assertEqual(replacement.read_bytes(), b"independent")

    def test_torn_commit_cannot_authorize_a_file(self):
        original = ledger.add

        def fail(db, action, *args, **kwargs):
            if action == "preferences_saved":
                raise sqlite3.OperationalError("simulated write failure")
            original(db, action, *args, **kwargs)

        with patch.object(ledger, "add", side_effect=fail), self.assertRaises(sqlite3.OperationalError):
            p.save({"pause_process": True}, self.log)
        # Torn SQLite commit cleans up the staged temp file and never replaces preferences.json.
        self.assertFalse(self.file.exists())
        self.assertTrue(self.log.integrity()["valid"])
        self.assertEqual(p.read(self.log), p.DEFAULTS)
        self.assertEqual(self.monitor().settings, p.DEFAULTS)

    def test_concurrent_save_and_read_wait_for_commit(self):
        reader, writer = self.open_log(), self.open_log()
        staged_ev, release, started = threading.Event(), threading.Event(), threading.Event()
        reader.db.set_trace_callback(lambda sql: started.set() if sql == "BEGIN IMMEDIATE" else None)
        original = p._stage_preferences

        def pause(values, ev_mod):
            res = original(values, ev_mod)
            if not staged_ev.is_set():
                # preferences.json is NOT visible on disk yet while inside the uncommitted txn.
                self.assertFalse(self.file.exists())
                staged_ev.set()
                self.assertTrue(release.wait(5))
            return res

        with patch.object(p, "_stage_preferences", side_effect=pause), ThreadPoolExecutor(3) as pool:
            first = pool.submit(p.save, {"learn": False}, self.log)
            try:
                self.assertTrue(staged_ev.wait(3))
                snapshot = pool.submit(p.read, reader)
                self.assertTrue(started.wait(3))
                self.assertFalse(snapshot.done())
                second = pool.submit(p.save, {"energy": "performance"}, writer)
            finally:
                release.set()
            self.assertFalse(first.result()["learn"])
            self.assertFalse(snapshot.result()["learn"])
            self.assertEqual(second.result(), p.DEFAULTS | dict(learn=False, energy="performance"))
        self.assertEqual(p.read(self.log), second.result())

    def test_save_commits_sqlite_before_atomic_rename(self):
        """A separate reader connection already sees the committed binding when os.replace runs."""
        observer = self.open_log()
        real_replace = os.replace
        observed = []

        def check_on_replace(src, dst):
            if Path(dst) == self.file:
                row = observer.db.execute("SELECT digest FROM preference_binding WHERE id=1").fetchone()
                observed.append(row[0] if row else None)
            return real_replace(src, dst)

        with patch.object(os, "replace", side_effect=check_on_replace):
            saved = p.save({"sensitivity": "cautious"}, self.log)
        self.assertEqual(observed, [ledger.digest(saved)])
        self.assertEqual(p.read(observer), saved)

    def test_corrupt_binding_and_unavailable_checkpoint(self):
        p.save({"energy": "economy"}, self.log)
        with patch.object(guard, "local_anchor", side_effect=ValueError):
            instance = self.monitor()
            self.assertTrue(instance.config_error)
            self.assertEqual(instance.settings, p.DEFAULTS)
            self.assertFalse(instance.integrity["valid"])
            with self.assertRaises(ValueError):
                p.save({}, self.log, reset=True)
        with self.db:
            self.db.execute("UPDATE preference_binding SET digest=?", (ledger.digest(p.DEFAULTS),))
        events.save(p.NAME, p.DEFAULTS)
        self.assertFalse(self.log.integrity()["valid"])
        with self.assertRaises(ValueError):
            p.read(self.log)
        with self.db:
            self.db.execute("UPDATE activity_meta SET policy=?", (ledger.policy(self.db),))
        self.log.record("monitor_started", "monitor")
        self.assertEqual(self.log.integrity()["issue"], "policy_mismatch")

    def test_untrusted_binding_view_rejected(self):
        values = p.DEFAULTS | {"auto_quarantine": True}
        events.save(p.NAME, values)
        with self.db as db:
            db.execute("DROP TABLE preference_binding")
            db.execute(f"CREATE VIEW preference_binding AS SELECT 1 AS id, '{ledger.digest(values)}' AS digest")
        self.assertFalse(self.log.integrity()["valid"])
        with self.assertRaises(ValueError):
            p.read(self.log)

    def test_response_checks_policy_and_canonical_folder_together(self):
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
        root = self.home / "Inbox"
        source = root / "fixture"
        options = p.save({"auto_quarantine": True}, self.log)
        self.assertEqual(self.db.execute("SELECT digest FROM preference_binding").fetchone()[0],
                         ledger.digest([options, str(root)]))
        rule, sha = "ClamAV · Fixture", "f" * 64
        self.log.emit("match", source, rule, sha)
        events.save(p.NAME, p.DEFAULTS)
        self.assertFalse(response.request(self.log, source, sha, rule, options))
        events.save(p.NAME, options)
        ident = response.request(self.log, source, sha, rule, options)
        self.assertGreater(ident, 0)
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/Elsewhere"\n')
        with self.assertRaises(ValueError):
            p.read(self.log)
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertFalse(p.allows_response(db, options, self.home / "Elsewhere/fixture"))
            with patch.object(scanner, "response_root", return_value=root):
                self.assertFalse(p.allows_response(db, options, self.home / "Elsewhere/fixture"))
            with self.assertRaises(ValueError):
                response.confirm(db, ident, options, (source, sha, rule))

    def test_changed_desktop_coverage_is_reported(self):
        instance = monitor.Monitor(self.log, processes=False)
        self.addCleanup(instance.watches.close)
        instance.configure()
        self.assertFalse(instance.xdg_changed)
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME/New folder"\n')
        instance.configure()
        self.assertTrue(instance.xdg_changed)
        self.assertEqual(self.log.recent()[0][1:3], ("error", "Desktop folders"))
        self.assertNotIn(self.home/"New folder", instance.roots)

    def test_invalid_download_root_blocks_only_opt_in(self):
        self.xdg.write_text('XDG_DOWNLOAD_DIR="$HOME"\n')
        self.assertFalse(p.save({"learn": False}, self.log)["learn"])
        with self.assertRaises(ValueError):
            p.save({"pause_process": True}, self.log)
        self.assertFalse(p.read(self.log)["pause_process"])

    def test_relay_warns_and_withholds_response(self):
        health = dict(healthy=True, checked_at=100, unit_checks_pending=False)
        status = dict(pid=9, updated=100, started=90, audit={"valid": True}, config_error=True, request_id=1)
        cursor = {}
        with patch.object(notify, "send", return_value=True) as send, patch.object(notify, "job", None), \
             patch.object(notify.subprocess, "Popen") as spawn:
            notify.alarms(cursor, health, status, 100)
            notify.alarms(cursor, health, status, 101)
            notify.respond(cursor, health, status, 101)
            send.assert_called_once()
            self.assertTrue(send.call_args.args[0])
            self.assertIn("Preferences", send.call_args.args[1])
            spawn.assert_not_called()

    def test_preferences_store_schema_validation_rules(self):
        import preferences_store as store

        self.assertEqual(store.validate({}), store.DEFAULTS)
        for bad in (
            "not-a-dict",
            {"unknown_setting": True},
            {"bash_inspector": 1},
            {"auto_quarantine": 0},
            {"immune_heal": 1},
            {"energy": "turbo"},
            {"sweep_minutes": 7},
            {"pause_process": True, "watch_processes": False},
            {"immune_heal": True, "watch_processes": False},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                store.validate(bad)
        for opt_in in ("bash_inspector", "pause_process", "auto_quarantine", "immune_heal"):
            self.assertIs(store.DEFAULTS[opt_in], False)


if __name__ == "__main__":
    unittest.main()
