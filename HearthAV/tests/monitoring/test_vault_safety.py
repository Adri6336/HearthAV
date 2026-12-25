#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise interrupted moves with real, disposable files and a private journal."""
import errno
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import ledger
import scanner
import vault


class VaultSafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        state = home / ".local/state/hearthav"
        for module, attr, value in (
            (events, "STATE", state), (scanner, "STATE", state), (vault, "STATE", state),
            (scanner, "HOME", home), (vault, "HOME", home), (vault, "VAULT", state / "quarantine"),
            (guard, "managed_generation", lambda: None), (guard, "local_anchor", lambda: None),
            (vault, "_locations", lambda: [(vault.VAULT, None)]),
        ):
            swap = patch.object(module, attr, value)
            swap.start()
            self.addCleanup(swap.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.path = home / "Downloads" / "fixture"
        self.path.parent.mkdir()
        self.path.write_bytes(b"inert")
        self.path.chmod(0o750)
        self.sha = hashlib.sha256(b"inert").hexdigest()

    def check_restored(self, key):
        self.assertEqual(vault.restore(key), self.path)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o750)
        self.assertEqual(list(vault.items()), [])
        self.assertEqual(self.log.db.execute("SELECT count(*) FROM vault_proofs").fetchone()[0], 0)
        self.assertTrue(self.log.integrity()["valid"])

    def test_missing_atomic_move_api_preserves_each_original_location(self):
        with patch.object(vault.ctypes, "CDLL", return_value=object()), self.assertRaisesRegex(OSError, "renameat2"):
            vault.isolate(self.path, self.sha)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        key = vault.isolate(self.path, self.sha)
        with patch.object(vault.ctypes, "CDLL", return_value=object()), self.assertRaisesRegex(OSError, "renameat2"):
            vault.restore(key)
        self.assertFalse(self.path.exists())
        self.assertEqual((vault.VAULT / key / "payload").read_bytes(), b"inert")
        self.check_restored(key)

    def test_unsupported_filesystem_never_falls_back_to_overwriting(self):
        for code in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
            api = Mock()
            api.renameat2.return_value = -1
            with self.subTest(code=code), patch.object(vault.ctypes, "CDLL", return_value=api), \
                 patch.object(vault.ctypes, "get_errno", return_value=code), self.assertRaises(OSError) as failure:
                vault.isolate(self.path, self.sha)
            self.assertEqual(failure.exception.errno, code)
            self.assertEqual(api.renameat2.call_args.args[-1], 1)
            self.assertEqual(self.path.read_bytes(), b"inert")
            self.assertIsNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
            self.assertTrue(self.log.integrity()["valid"])

    def test_ignored_isolation_mode_preserves_prepared_proof(self):
        with patch.object(os, "fchmod", return_value=None), self.assertRaisesRegex(OSError, "permission"):
            vault.isolate(self.path, self.sha)
        [(key, _)] = vault.items()
        self.assertFalse(self.path.exists())
        self.assertFalse(self.log.db.execute("SELECT 1 FROM activity WHERE action='quarantined'").fetchone())
        self.check_restored(key)

    def test_restore_mode_failure_keeps_read_only_item_retryable(self):
        for error in (None, PermissionError("denied")):
            with self.subTest(error=error):
                key = vault.isolate(self.path, self.sha)
                with patch.object(os, "fchmod", side_effect=error), self.assertRaises(OSError):
                    vault.restore(key)
                self.assertFalse(self.path.exists())
                payload = vault.VAULT / key / "payload"
                self.assertEqual(stat.S_IMODE(payload.stat().st_mode), 0o400)
                self.assertEqual(payload.read_bytes(), b"inert")
                self.assertTrue(self.log.integrity()["valid"])
                self.check_restored(key)

    def test_restore_after_publication_explains_audit_failure(self):
        key = vault.isolate(self.path, self.sha)
        record = ledger.add

        def fail(db, action, *args, **fields):
            if action in {"restored", "restore_failed"}:
                raise sqlite3.OperationalError("simulated journal error")
            return record(db, action, *args, **fields)

        with patch.object(ledger, "add", side_effect=fail), self.assertRaisesRegex(RuntimeError, "left quarantine"):
            vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o750)
        self.assertTrue((vault.VAULT / key / "info.json").exists())
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(self.log.db.execute("SELECT 1 FROM activity WHERE action='restored'").fetchone())

    def interrupt_history(self, stage):
        add = ledger.add

        def interrupt(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == stage:
                events.STATE.chmod(0o755)

        return patch.object(ledger, "add", side_effect=interrupt)

    def test_history_change_rolls_back_preparation_before_move(self):
        with self.interrupt_history("quarantine_prepared"), self.assertRaisesRegex(ValueError, "integrity"):
            vault.isolate(self.path, self.sha)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertFalse(list(vault.VAULT.iterdir()))
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        events.STATE.chmod(0o700)
        self.assertTrue(self.log.integrity()["valid"])

    def test_history_change_before_rename_preserves_original(self):
        def interrupt():
            events.STATE.chmod(0o755)

        with self.assertRaisesRegex(ValueError, "integrity"):
            vault.isolate(self.path, self.sha, before_move=interrupt)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o750)
        [box] = vault.VAULT.iterdir()
        self.assertTrue((box / "info.json").exists())
        self.assertFalse((box / "payload").exists())
        self.assertIsNotNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        events.STATE.chmod(0o700)
        self.assertTrue(self.log.integrity()["valid"])

    def test_history_change_during_last_restore_check_keeps_payload(self):
        key = vault.isolate(self.path, self.sha)
        read = vault._metadata
        calls = 0

        def interrupt(*args):
            nonlocal calls
            result = read(*args)
            calls += 1
            if calls == 2:
                events.STATE.chmod(0o755)
            return result

        with patch.object(vault, "_metadata", side_effect=interrupt), self.assertRaisesRegex(ValueError, "integrity"):
            vault.restore(key)
        self.assertEqual(calls, 2)
        self.assertFalse(self.path.exists())
        payload = vault.VAULT / key / "payload"
        self.assertEqual(payload.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(payload.stat().st_mode), 0o400)
        events.STATE.chmod(0o700)
        self.check_restored(key)

    def test_history_change_after_move_preserves_prepared_record(self):
        with self.interrupt_history("quarantined"), self.assertRaisesRegex(RuntimeError, "File moved"):
            vault.isolate(self.path, self.sha)
        self.assertFalse(self.path.exists())
        self.assertIsNotNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM activity WHERE action='quarantined'").fetchone())
        events.STATE.chmod(0o700)
        [(key, _)] = vault.items()
        self.check_restored(key)

    def test_history_change_before_restore_commit_retains_metadata(self):
        key = vault.isolate(self.path, self.sha)
        record = vault.VAULT / key / "info.json"
        previous = record.read_bytes()
        with self.interrupt_history("restored"), self.assertRaisesRegex(RuntimeError, "left quarantine"):
            vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(record.read_bytes(), previous)
        self.assertIsNotNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM activity WHERE action='restored'").fetchone())
        events.STATE.chmod(0o700)
        self.assertTrue(self.log.integrity()["valid"])

    def test_failed_restore_cannot_retract_a_replacement(self):
        key = vault.isolate(self.path, self.sha)
        moved = self.path.with_suffix(".moved")

        def concurrent_save(fd, mode):
            self.path.rename(moved)
            self.path.write_bytes(b"new document")
            raise PermissionError("denied")

        with patch.object(os, "fchmod", side_effect=concurrent_save), self.assertRaisesRegex(RuntimeError, "left quarantine"):
            vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"new document")
        self.assertEqual(moved.read_bytes(), b"inert")
        self.assertFalse((vault.VAULT / key / "payload").exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_publication_checks_both_destinations_after_directory_sync(self):
        sync = os.fsync
        for restoring in (False, True):
            for change in ("replace", "edit", "link", "permissions"):
                with self.subTest(restoring=restoring, change=change):
                    path = self.path.with_name(f"test-{restoring}-{change}")
                    path.write_bytes(b"inert")
                    path.chmod(0o750)
                    key = vault.isolate(path, self.sha) if restoring else vault.secrets.token_hex(16)
                    box = vault.VAULT / key
                    source, target = (box / "payload", path) if restoring else (path, box / "payload")
                    calls = []

                    def concurrent_change(fd):
                        sync(fd)
                        if calls or Path(os.readlink(f"/proc/self/fd/{fd}")) != source.parent:
                            return
                        calls.append(fd)
                        self.assertTrue(target.exists())
                        if change == "replace":
                            target.rename(path.with_suffix(".saved"))
                            target.write_bytes(b"new")
                        elif change == "edit":
                            mode = stat.S_IMODE(target.stat().st_mode)
                            target.chmod(0o600)
                            target.write_bytes(b"other")
                            target.chmod(mode)
                            os.utime(target, (1, 1))
                        elif change == "link":
                            os.link(target, path.with_suffix(".link"))
                        else:
                            target.chmod(0o700)

                    with patch.object(vault.secrets, "token_hex", return_value=key), \
                         patch.object(os, "fsync", side_effect=concurrent_change), \
                         self.assertRaisesRegex((RuntimeError, OSError), "quarantine"):
                        if restoring:
                            vault.restore(key)
                        else:
                            vault.isolate(path, self.sha)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(target.read_bytes(), {"replace": b"new", "edit": b"other"}.get(change, b"inert"))
                    self.assertTrue((box / "info.json").exists())
                    self.assertTrue(self.log.db.execute("SELECT 1 FROM vault_proofs WHERE item=?",
                                                        (ledger.digest(key),)).fetchone())
                    self.assertTrue(self.log.integrity()["valid"])
                    last, = self.log.db.execute("SELECT action FROM activity ORDER BY seq DESC LIMIT 1").fetchone()
                    self.assertEqual(last, "restore_failed" if restoring else "quarantine_failed")

    def test_moved_file_never_commits_after_record_or_directory_change(self):
        apply_mode = vault._apply_mode
        for restoring in (False, True):
            for change in ("metadata", "directory", "copy"):
                with self.subTest(restoring=restoring, change=change):
                    path = self.path.with_name(f"test-{restoring}-{change}")
                    path.write_bytes(b"inert")
                    path.chmod(0o750)
                    key = vault.isolate(path, self.sha) if restoring else vault.secrets.token_hex(16)
                    box = vault.VAULT / key
                    record = box / "info.json"

                    def change_record(fd, mode):
                        apply_mode(fd, mode)
                        if change == "directory":
                            box.rename(box.with_suffix(".old"))
                            box.mkdir(mode=0o700)
                        if change == "copy":
                            other = box / "other"
                            other.write_bytes(record.read_bytes())
                            other.chmod(0o600)
                            other.replace(record)
                        else:
                            record.write_bytes(b"updated")

                    with patch.object(vault.secrets, "token_hex", return_value=key), \
                         patch.object(vault, "_apply_mode", side_effect=change_record), \
                         self.assertRaisesRegex((RuntimeError, OSError), "quarantine"):
                        if restoring:
                            vault.restore(key)
                        else:
                            vault.isolate(path, self.sha)
                    self.assertTrue(record.exists())
                    if change != "copy":
                        self.assertEqual(record.read_bytes(), b"updated")
                    self.assertTrue(self.log.db.execute("SELECT 1 FROM vault_proofs WHERE item=?",
                                                        (ledger.digest(key),)).fetchone())
                    self.assertTrue(self.log.integrity()["valid"])

    def test_restore_cleanup_ignores_metadata_replaced_during_commit(self):
        key = vault.isolate(self.path, self.sha)
        box = vault.VAULT / key
        record = box / "info.json"
        add = ledger.add

        def replace_metadata(db, action, *args, **fields):
            add(db, action, *args, **fields)
            if action == "restored":
                record.write_bytes(b"new metadata")

        with patch.object(ledger, "add", side_effect=replace_metadata):
            self.check_restored(key)
        self.assertEqual(record.read_bytes(), b"new metadata")

    def test_abort_before_rename_leaves_new_metadata_alone(self):
        key = vault.secrets.token_hex(16)
        record = vault.VAULT / key / "info.json"

        def cancel():
            record.write_bytes(b"edited")
            raise ValueError("cancel")

        with patch.object(vault.secrets, "token_hex", return_value=key), self.assertRaisesRegex(ValueError, "cancel"):
            vault.isolate(self.path, self.sha, before_move=cancel)
        self.assertEqual(record.read_bytes(), b"edited")
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])

    def test_restore_rejects_shared_and_nonprivate_record(self):
        key = vault.isolate(self.path, self.sha)
        box = vault.VAULT / key
        record = box / "info.json"
        peer = box / "other"
        os.link(record, peer)
        with self.assertRaises(ValueError):
            vault.restore(key)
        peer.unlink()
        for path, mode in ((record, 0o644), (box, 0o750)):
            original = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode)
            with self.assertRaises(ValueError):
                vault.restore(key)
            path.chmod(original)
        self.check_restored(key)

    def test_failed_parent_sync_keeps_evidence_in_both_directions(self):
        fsync = os.fsync

        def fail_downloads(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")) == self.path.parent:
                raise OSError("simulated storage failure")
            return fsync(fd)

        with patch.object(os, "fsync", side_effect=fail_downloads), self.assertRaisesRegex(OSError, "storage"):
            vault.isolate(self.path, self.sha)
        [(key, _)] = vault.items()
        self.assertFalse(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])
        self.check_restored(key)

        key = vault.isolate(self.path, self.sha)
        with patch.object(os, "fsync", side_effect=fail_downloads), self.assertRaisesRegex(RuntimeError, "left quarantine"):
            vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue((vault.VAULT / key / "info.json").exists())
        self.assertEqual(self.log.db.execute("SELECT count(*) FROM vault_proofs").fetchone()[0], 1)
        self.assertTrue(self.log.integrity()["valid"])

    def test_both_moves_sync_file_and_rename_parents_before_journal_success(self):
        trace = []
        fsync, record = os.fsync, ledger.add

        def sync(fd):
            fsync(fd)
            trace.append(Path(os.readlink(f"/proc/self/fd/{fd}")))

        def event(db, action, *args, **fields):
            if action in {"quarantined", "restored"}:
                trace.append(action)
            return record(db, action, *args, **fields)

        with patch.object(os, "fsync", side_effect=sync), patch.object(ledger, "add", side_effect=event):
            key = vault.isolate(self.path, self.sha)
            box = vault.VAULT / key
            self.assertEqual(trace[-4:], [box / "payload", box, self.path.parent, "quarantined"])
            trace.clear()
            self.check_restored(key)
            self.assertEqual(trace[:4], [self.path, self.path.parent, box, "restored"])


if __name__ == "__main__":
    unittest.main()
