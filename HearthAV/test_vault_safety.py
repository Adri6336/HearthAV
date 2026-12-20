#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise interrupted moves with real, disposable files and a private journal."""
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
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
