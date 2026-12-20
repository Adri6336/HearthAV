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
