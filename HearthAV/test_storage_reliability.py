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
sys.path.insert(0, str(Path(__file__).resolve().parent))
import events
import guard
import ledger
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
