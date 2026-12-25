#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary write failures on private inert fixtures. No volume is filled."""
from contextlib import closing, ExitStack, redirect_stderr, redirect_stdout
import errno
import hashlib
import io
import os
from pathlib import Path
import runpy
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import ledger
import scan_preflight
import scanner
import vault


def no_space():
    return OSError(errno.ENOSPC, "No space left on device")


def full():
    return sqlite3.OperationalError("database or disk is full")


class Storage(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.state = self.home / "state"
        self.path = self.home / "document"
        self.path.write_bytes(b"inert")
        self.path.chmod(0o600)
        self.sha = hashlib.sha256(b"inert").hexdigest()
        enter(patch.multiple(scanner, HOME=self.home, STATE=self.state))
        enter(patch.object(events, "STATE", self.state))
        enter(patch.multiple(vault, HOME=self.home, STATE=self.state, VAULT=self.state / "quarantine"))
        enter(patch.object(guard, "local_anchor", return_value=None))
        enter(patch.object(guard, "managed_generation", return_value=None))
        enter(patch.object(vault, "_locations", side_effect=lambda: [(vault.VAULT, None)]))
        enter(patch.object(scanner.mountpolicy, "quarantine", return_value=self.home / "external"))
        self.connections = []
        connect = sqlite3.connect

        def track(*args, **kwargs):
            db = connect(*args, **kwargs)
            self.connections.append(db)
            self.addCleanup(db.close)
            return db

        enter(patch.object(events.sqlite3, "connect", side_effect=track))

    def assert_closed(self):
        self.assertTrue(self.connections)
        for db in self.connections:
            with self.assertRaises(sqlite3.ProgrammingError):
                db.execute("SELECT 1")

    def assert_unchanged(self):
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def assert_verified(self):
        with closing(events.Log()) as log:
            self.assertTrue(log.integrity()["valid"])
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        for path in self.state.glob("history.sqlite*"):
            self.assertFalse(path.stat().st_mode & 0o077)

    def fail_records(self, *actions, failure=full):
        original = ledger.add

        def add(db, action, actor, **fields):
            if action in actions:
                raise failure()
            return original(db, action, actor, **fields)

        return patch.object(ledger, "add", side_effect=add)


class History(Storage):
    def test_schema_write_failure_releases_connection_before_retry(self):
        with patch.object(ledger, "initialize", side_effect=full()), self.assertRaises(sqlite3.OperationalError):
            events.Log()
        self.assert_closed()
        self.assert_verified()
        self.assert_unchanged()

    def test_initial_snapshot_failure_closes_existing_history(self):
        self.assert_verified()
        with patch.object(events.Log, "integrity", side_effect=no_space()), self.assertRaises(OSError):
            events.Log()
        self.assert_closed()
        self.assert_verified()
        self.assert_unchanged()

    def test_sqlite_full_rolls_back_only_the_current_detection_then_retries(self):
        with closing(events.Log()) as log:
            log.emit("review", self.path, "Earlier observation")
            with self.fail_records("detection"), self.assertRaises(sqlite3.OperationalError):
                log.emit("match", self.path, "Current observation", self.sha)
            self.assertFalse(log.db.in_transaction)
            self.assertEqual([item[3] for item in log.recent()], ["Earlier observation"])
            self.assertTrue(log.integrity()["valid"])
            log.emit("match", self.path, "Current observation", self.sha)
            self.assertEqual([item[3] for item in log.recent()], ["Current observation", "Earlier observation"])
        self.assert_closed()
        self.assert_verified()
        self.assert_unchanged()

    def test_sqlite_page_limit_trigger_and_retry_on_the_same_private_connection(self):
        with closing(events.Log()) as log:
            saved = ["Earlier observation"]
            log.emit("review", self.path, saved[0])
            db = log.db
            previous, = db.execute("PRAGMA max_page_count").fetchone()
            pages, = db.execute("PRAGMA page_count").fetchone()
            try:
                self.assertEqual(db.execute(f"PRAGMA max_page_count={pages}").fetchone(), (pages,))
                # Bound the intended record volume even if the page cap is ignored.
                # At 900 bytes per row this covers a 64 KiB SQLite page.
                with self.assertRaisesRegex(sqlite3.OperationalError, "database or disk is full") as error:
                    for n in range(128):
                        reason = f"Temporary {n} " + "a" * 900
                        log.emit("review", self.path, reason, self.sha)
                        saved.append(reason)
                if hasattr(error.exception, "sqlite_errorcode"):
                    self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
                self.assertFalse(db.in_transaction)
                self.assertEqual([row[3] for row in log.recent(130)], saved[::-1])
                self.assertTrue(log.integrity()["valid"])
            finally:
                self.assertEqual(db.execute(f"PRAGMA max_page_count={previous}").fetchone(), (previous,))
            log.emit("review", self.path, reason, self.sha)
            self.assertEqual([row[3] for row in log.recent(130)], [reason, *saved[::-1]])
            self.assertTrue(log.integrity()["valid"])
        self.assert_closed()
        self.assert_verified()
        self.assert_unchanged()


class ManualScan(Storage):
    def setUp(self):
        super().setUp()
        enter = self.stack.enter_context
        self.program = str(Path(__file__).resolve().parents[2] / "hearthav")
        enter(patch.object(sys, "path", sys.path.copy()))
        enter(patch.object(scanner, "HERE", self.home))
        self.engine = enter(patch.object(scanner, "Engine"))
        self.engine.return_value.__enter__.return_value.info = {"db_time": time.time()}
        self.review = "Document name with a second, executable extension"
        self.inspect = enter(patch.object(scanner, "inspect_file", return_value=(
            [("match", "Synthetic warning"), ("review", self.review)], self.sha, None)))
        self.out = enter(redirect_stdout(io.StringIO()))
        self.err = enter(redirect_stderr(io.StringIO()))

    def cli(self, *paths):
        previous = os.umask(0o077)
        try:
            with patch.object(sys, "argv", [self.program, "scan", *map(str, paths)]), \
                    self.assertRaises(SystemExit) as caught:
                runpy.run_path(self.program, run_name="__main__")
            return caught.exception.code
        finally:
            os.umask(previous)

    def retry(self):
        self.assert_closed()
        self.assert_unchanged()
        self.assertEqual(self.cli(self.path), 1)
        self.assertIn("Checked 1 file · 1 signature hits", self.out.getvalue())
        self.assert_closed()
        self.assert_verified()
        self.assert_unchanged()

    def test_second_load_defers_without_touching_files_or_issuing_a_verdict(self):
        for phase in ("Loading signatures", "Monitoring"):
            with self.subTest(phase=phase), patch.object(scan_preflight, "memory_headroom", return_value=540 << 20):
                events.prepare()
                events.save("status.json", {"pid": os.getpid(), "phase": phase, "updated": time.time(),
                                            "engine": "1.5.5", "unified": {"mode": "lsm"}})
                with patch("core_alerts.current_status", side_effect=AssertionError("unnecessary query")):
                    self.assertEqual(self.cli(self.path), 2)
                    with self.assertRaisesRegex(RuntimeError, "memory"):
                        scanner.test_engine()
                self.engine.assert_not_called()
                self.inspect.assert_not_called()
                self.assertIn("memory", self.err.getvalue())
                self.assertNotIn("Checked", self.out.getvalue())
                self.assert_unchanged()
        with closing(events.Log()) as log:
            self.assertTrue(log.integrity()["valid"])
            self.assertEqual(log.recent(), [])
            actions = [r[0] for r in log.db.execute("SELECT action FROM activity WHERE actor='manual' ORDER BY seq")]
            self.assertEqual(actions, ["scan_started", "scan_interrupted"] * 2)
        with patch.object(scan_preflight, "memory_headroom", return_value=1024**3):
            self.retry()

    def test_no_refusal_for_stale_reports_or_unknown_memory(self):
        events.prepare()
        for phase, age, available in (("Monitoring", 120, 0), ("Stopped", 0, 0), ("Monitoring", 0, None)):
            events.save("status.json", {"pid": os.getpid(), "phase": phase, "updated": time.time() - age,
                                        "engine": "1.5.5"})
            with self.subTest(phase=phase, age=age), patch.object(scan_preflight, "memory_headroom", return_value=available):
                self.assertEqual(self.cli(self.path), 1)

    def test_memory_estimate_includes_a_database_still_loading(self):
        gib = 1024**3
        events.prepare()
        for phase, minimum in (("Loading signatures", 2 * gib), ("Monitoring", gib)):
            events.save("status.json", {"pid": os.getpid(), "updated": time.time(), "phase": phase})
            with self.subTest(phase=phase), patch.object(scan_preflight, "memory_headroom") as estimate:
                estimate.return_value = minimum - 1
                with self.assertRaisesRegex(RuntimeError, "memory"):
                    scanner.check_manual_memory()
                estimate.assert_called_once_with(manual=True)
                estimate.return_value = minimum
                scanner.check_manual_memory()

    def test_history_cannot_open_or_record_start(self):
        for action in ("history_baseline", "scan_started"):
            with self.subTest(action=action), self.fail_records(action):
                self.assertEqual(self.cli(self.path), 2)
                self.assertIn("incomplete", self.err.getvalue().lower())
                self.assertNotIn(str(self.path), self.err.getvalue())
                self.assert_closed()
                self.engine.assert_not_called()
                self.err.seek(0)
                self.err.truncate()
        self.retry()

    def test_completion_failed_after_observations(self):
        with self.fail_records("scan_completed"):
            self.assertEqual(self.cli(self.path), 2)
        self.assertIn("Synthetic warning", self.out.getvalue())
        self.assertNotIn("Checked 1 file", self.out.getvalue())
        self.assertIn("incomplete", self.err.getvalue().lower())
        with closing(events.Log()) as log:
            self.assertEqual(len(log.recent()), 2)
            self.assertIsNone(log.db.execute("SELECT 1 FROM activity WHERE action='scan_completed'").fetchone())
        self.retry()

    def test_secondary_write_failure_preserves_engine_failure_and_keyboard_interrupt(self):
        for err, code in ((RuntimeError("worker interrupted"), 2), (KeyboardInterrupt(), 130)):
            with self.subTest(err=err), self.fail_records("scan_interrupted"):
                self.inspect.side_effect = err
                self.assertEqual(self.cli(self.path), code)
                self.assertIn("history", self.err.getvalue().lower())
                if code == 2:
                    self.assertIn("worker interrupted", self.err.getvalue())
                self.assertNotIn(str(self.path), self.err.getvalue())
                self.assert_closed()
                self.err.seek(0)
                self.err.truncate()
        self.inspect.side_effect = None
        self.retry()

    def test_detection_storage_failure_keeps_all_current_findings_and_stops(self):
        other = self.home / "second"
        other.write_bytes(b"inert")
        for failure in (full, no_space):
            with self.subTest(failure=failure), self.fail_records("detection", failure=failure):
                self.inspect.reset_mock()
                for stream in (self.out, self.err):
                    stream.seek(0)
                    stream.truncate()
                self.assertEqual(self.cli(self.path, other), 2)
                self.inspect.assert_called_once()
                self.assertEqual(self.inspect.call_args.args[0], self.path)
                output = self.out.getvalue()
                for fragment in ("[MATCH]", "Synthetic warning", "[REVIEW]", self.review, self.sha):
                    self.assertIn(fragment, output)
                self.assertNotIn("[ERROR]", output)
                self.assertNotIn("Checked 1 file", output)
                self.assertNotIn(str(other), output)
                self.assertIn("incomplete", self.err.getvalue().lower())
                self.assertNotIn(str(self.path), self.err.getvalue())
                self.assert_closed()
                with closing(events.Log()) as log:
                    self.assertEqual(log.recent(), [])
                    action, data = log.db.execute("SELECT action,data FROM activity ORDER BY seq DESC LIMIT 1").fetchone()
                    self.assertEqual(action, "scan_interrupted")
                    self.assertNotIn(str(self.path), data)
                    self.assertNotIn(self.sha, data)
                    self.assertNotIn(self.review, data)
                    self.assertTrue(log.integrity()["valid"])
        self.retry()

    def test_exact_approval_still_suppresses_after_an_unsaved_match(self):
        with closing(events.Log()) as log:
            log.emit("review", self.path, self.review, self.sha)
            ident, info = log.recent(with_ids=True)[0][-2:]
            log.decide(ident, info["review_token"], True)
        with self.fail_records("detection"):
            self.assertEqual(self.cli(self.path), 2)
        self.assertIn("Synthetic warning", self.out.getvalue())
        self.assertNotIn(self.review, self.out.getvalue())
        self.assert_closed()
        with closing(events.Log()) as log:
            saved = log.recent(with_ids=True, safe_only=True)
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0][-1]["suppressed_observations"], 1)
            self.assertEqual(log.recent(), [])
        self.retry()
        self.assertNotIn(self.review, self.out.getvalue())

    def test_worker_and_storage_failure_keep_prior_evidence_without_an_actionable_hash(self):
        self.inspect.side_effect = scanner.ScanInterrupted(RuntimeError("worker stopped"), [("review", self.review)])
        with self.fail_records("detection", "scan_interrupted"):
            self.assertEqual(self.cli(self.path), 2)
        self.assertIn(self.review, self.out.getvalue())
        self.assertNotIn("SHA-256", self.out.getvalue())
        self.assertIn("worker stopped", self.err.getvalue())
        self.assertIn("incomplete", self.err.getvalue().lower())
        self.inspect.side_effect = None
        self.retry()


class Quarantine(Storage):
    def setUp(self):
        super().setUp()
        self.original = self.path.stat()

    def assert_private_box(self, box):
        self.assertEqual(stat.S_IMODE(box.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((box / "info.json").stat().st_mode), 0o600)

    def assert_home(self):
        self.assert_unchanged()
        self.assertTrue(os.path.samestat(self.original, self.path.stat()))

    def assert_proofs(self, expected):
        with closing(events.Log()) as log:
            self.assertEqual(log.db.execute("SELECT count(*) FROM vault_proofs").fetchone()[0], expected)
            self.assertTrue(log.integrity()["valid"])
        self.assert_closed()

    def round_trip(self, remaining=0):
        key = vault.isolate(self.path, self.sha)
        self.assertEqual(vault.restore(key), self.path)
        self.assert_home()
        self.assert_proofs(remaining)
        self.assert_verified()

    def test_metadata_write_failure_removes_only_our_unpublished_prefix(self):
        for size in (0, 7):
            def fail(info, output):
                output.write(vault.json.dumps(info)[:size])
                output.flush()
                raise no_space()

            with self.subTest(size=size), patch.object(vault.json, "dump", side_effect=fail), \
                    self.assertRaises(OSError) as caught:
                vault.isolate(self.path, self.sha)
            self.assertEqual(caught.exception.errno, errno.ENOSPC)
            self.assert_home()
            self.assertFalse(list(vault.VAULT.iterdir()))
            self.assert_proofs(0)
        self.round_trip()

    def test_metadata_write_failure_keeps_changed_or_replaced_content(self):
        for replaced in (False, True):
            key = vault.secrets.token_hex(16)
            record = vault.VAULT / key / "info.json"

            def fail(info, output):
                output.write(vault.json.dumps(info)[:7])
                output.flush()
                if replaced:
                    record.rename(record.with_suffix(".old"))
                record.write_bytes(b"altered")
                record.chmod(0o600)
                raise no_space()

            with self.subTest(replaced=replaced), patch.object(vault.json, "dump", side_effect=fail), \
                    patch.object(vault.secrets, "token_hex", return_value=key), self.assertRaises(OSError):
                vault.isolate(self.path, self.sha)
            self.assert_home()
            self.assertEqual(record.read_bytes(), b"altered")
            self.assert_private_box(record.parent)
            self.assert_proofs(0)
        self.round_trip()

    def test_failed_prefix_read_retains_unverified_record_and_original_error(self):
        read = os.pread

        def unreadable(fd, size, offset):
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name == "info.json":
                raise OSError(errno.EIO, "Read failed")
            return read(fd, size, offset)

        def fail(info, output):
            output.write(vault.json.dumps(info)[:7])
            raise no_space()

        with patch.object(vault.json, "dump", side_effect=fail), patch.object(vault.os, "pread", side_effect=unreadable), \
                self.assertRaises(OSError) as caught:
            vault.isolate(self.path, self.sha)
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        [box] = vault.VAULT.iterdir()
        self.assert_private_box(box)
        self.assertEqual((box / "info.json").stat().st_size, 7)
        self.assert_home()
        self.assert_proofs(0)
        self.round_trip()

    def test_sync_or_preparation_failure_stops_before_rename(self):
        sync = os.fsync

        def fail(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name == "info.json":
                raise no_space()
            return sync(fd)

        for fault, expected in ((patch.object(vault.os, "fsync", side_effect=fail), OSError),
                                (self.fail_records("quarantine_prepared"), sqlite3.OperationalError)):
            with self.subTest(expected=expected), fault, self.assertRaises(expected):
                vault.isolate(self.path, self.sha)
            self.assert_home()
            self.assertFalse(list(vault.VAULT.iterdir()))
            self.assert_proofs(0)
        self.round_trip()

    def test_full_before_rename_and_successful_cancellation(self):
        abort = Mock(side_effect=no_space())
        with self.assertRaises(OSError) as caught:
            vault.isolate(self.path, self.sha, before_move=abort)
        abort.assert_called_once()
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.assert_home()
        self.assertFalse(list(vault.VAULT.iterdir()))
        self.assert_proofs(0)
        self.round_trip()

    def test_failed_cancellation_retains_preparation_and_reports_the_move_error(self):
        with self.fail_records("quarantine_cancelled"), self.assertRaises(OSError) as caught:
            vault.isolate(self.path, self.sha, before_move=Mock(side_effect=no_space()))
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.assertIn("closed", str(caught.exception).lower())
        self.assertNotIn(str(self.path), str(caught.exception))
        self.assert_home()
        [box] = vault.VAULT.iterdir()
        self.assert_private_box(box)
        self.assertFalse((box / "payload").exists())
        self.assertEqual(list(vault.items()), [])
        info, original, _ = vault._metadata(box, None)
        self.assertEqual(original, self.path)
        with closing(events.Log()) as log:
            proof = vault.proof(log, ledger.digest(box.name))
            self.assertEqual(proof, ledger.digest(["prepared", box.name, info, self.original.st_ino]))
            self.assertIsNone(log.db.execute("SELECT 1 FROM activity WHERE action='quarantine_cancelled'").fetchone())
        self.assert_proofs(1)
        self.round_trip(remaining=1)

    def test_cancellation_does_not_retire_metadata_changed_during_commit(self):
        key = vault.secrets.token_hex(16)
        record = vault.VAULT / key / "info.json"
        add = ledger.add

        def change(db, action, actor, **fields):
            add(db, action, actor, **fields)
            if action == "quarantine_cancelled":
                record.write_bytes(b"altered")

        with patch.object(vault.secrets, "token_hex", return_value=key), patch.object(ledger, "add", side_effect=change), \
                self.assertRaisesRegex(ValueError, "cancel before move"):
            vault.isolate(self.path, self.sha, before_move=Mock(side_effect=ValueError("cancel before move")))
        self.assert_home()
        self.assert_private_box(record.parent)
        self.assertEqual(record.read_bytes(), b"altered")
        self.assert_proofs(1)
        self.round_trip(remaining=1)

    def test_full_after_isolation_keeps_recoverable_copy_and_never_overwrites_a_new_file(self):
        with self.fail_records("quarantined", "quarantine_failed"), self.assertRaisesRegex(RuntimeError, "moved"):
            vault.isolate(self.path, self.sha)
        self.assertFalse(self.path.exists())
        [(key, _)] = vault.items()
        box = vault.VAULT / key
        self.assert_private_box(box)
        payload = box / "payload"
        self.assertEqual(payload.read_bytes(), b"inert")
        self.assertTrue(os.path.samestat(self.original, payload.stat()))
        self.assertEqual(stat.S_IMODE(payload.stat().st_mode), 0o400)
        self.assert_proofs(1)
        self.path.write_bytes(b"new document")
        with self.assertRaises(FileExistsError):
            vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"new document")
        self.assertEqual(payload.read_bytes(), b"inert")
        self.assert_proofs(1)
        self.path.rename(self.home / "other")
        self.assertEqual(vault.restore(key), self.path)
        self.assert_home()
        self.assert_proofs(0)

    def test_restore_start_failure_preserves_private_payload_until_retry(self):
        key = vault.isolate(self.path, self.sha)
        with self.fail_records("restore_requested"), self.assertRaises(sqlite3.OperationalError):
            vault.restore(key)
        self.assertFalse(self.path.exists())
        self.assert_proofs(1)
        self.assert_private_box(vault.VAULT / key)
        payload = vault.VAULT / key / "payload"
        self.assertEqual(payload.read_bytes(), b"inert")
        self.assertEqual(stat.S_IMODE(payload.stat().st_mode), 0o400)
        self.assertEqual(vault.restore(key), self.path)
        self.assert_home()
        self.assert_proofs(0)

    def test_full_after_restore_keeps_the_returned_file_and_explains_missing_item_on_retry(self):
        key = vault.isolate(self.path, self.sha)
        with self.fail_records("restored", "restore_failed"), self.assertRaisesRegex(RuntimeError, "left quarantine"):
            vault.restore(key)
        self.assert_home()
        self.assert_proofs(1)
        self.assert_private_box(vault.VAULT / key)
        self.assertFalse(list(vault.items()))
        with self.assertRaises(FileNotFoundError) as caught:
            vault.restore(key)
        self.assertEqual(caught.exception.errno, errno.ENOENT)
        self.assertIn("original location", str(caught.exception))
        self.assertNotIn(str(self.home), str(caught.exception))
        self.assert_home()
        self.assert_proofs(1)
        self.round_trip(remaining=1)

    def test_missing_destination_does_not_report_an_absent_quarantine_file(self):
        key = vault.isolate(self.path, self.sha)
        missing = FileNotFoundError(errno.ENOENT, "destination missing")
        with patch.object(vault, "move_once", side_effect=missing), self.assertRaises(FileNotFoundError) as caught:
            vault.restore(key)
        self.assertIs(caught.exception, missing)
        self.assert_proofs(1)
        self.assertEqual(vault.restore(key), self.path)
        self.assert_home()
        self.assert_proofs(0)


if __name__ == "__main__":
    unittest.main()
