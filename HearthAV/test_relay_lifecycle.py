#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent desktop relay with private histories and no real notifications or actions."""
from contextlib import closing, ExitStack
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import deception
import events
import notify
import scanner

NOW = 2_000_000_000
OLD_MAJOR = next(reason for reason, rule in deception.SIGNALS.items()
                 if rule == "deception.major" and reason != deception.MAJOR_ALERT)


class Relay(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.state = self.home / "state"
        self.state.mkdir(mode=0o700)
        self.history = self.state / "history.sqlite"
        self.status = dict(updated=NOW, started=NOW-60, pid=17, audit={"valid": True},
                           phase="Monitoring", engine="fixture", db_time=NOW)
        self.health = dict(healthy=True, checked_at=NOW, unit_checks_pending=False)
        enter(patch.multiple(scanner, STATE=self.state, HOME=self.home))
        enter(patch.object(events, "STATE", self.state))
        enter(patch.multiple(notify, STATE=self.state, CURSOR=self.state / "relay.json",
                             MANAGED=False, ON_DEMAND=False, job=None, warm_relay=notify.WarmRelay()))
        enter(patch.object(notify.time, "time", return_value=NOW))
        enter(patch.object(notify.guard, "health", return_value=self.health))
        enter(patch.object(notify.guard, "local_anchor", return_value=None))
        enter(patch.object(notify.guard, "verify", side_effect=AssertionError("unexpected verifier")))
        enter(patch.object(notify, "launch", side_effect=AssertionError("unexpected worker")))
        enter(patch.object(notify, "review_notice", side_effect=AssertionError("unexpected desktop")))
        self.voice = enter(patch.object(notify.voices, "play"))
        self.send = enter(patch.object(notify, "send", return_value=True))
        events.save("status.json", self.status)

    def log(self):
        log = events.Log()
        self.addCleanup(log.close)
        return log

    def messages(self):
        return [call.args[:2] for call in self.send.call_args_list]

    def legacy(self, reason):
        self.history.touch(mode=0o600)
        with closing(sqlite3.connect(self.history)) as db, db:
            db.execute("""CREATE TABLE events(id INTEGER PRIMARY KEY, at INTEGER, level TEXT,
                          path BLOB, reason TEXT, sha TEXT)""")
            db.execute("INSERT INTO events VALUES(1,?,'match',?,?,'')", (NOW, b"private-document", reason))


class SchemaAndDelivery(Relay):
    def test_original_history_without_approval_tables(self):
        self.legacy(OLD_MAJOR)
        for verified in (False, True):
            with self.subTest(verified=verified):
                self.send.reset_mock()
                cursor = {}
                notify.findings(cursor, verified=verified)
                notify.findings(cursor, verified=verified)
                self.assertEqual(self.messages(), [(True, "Major intrusion alert")])
                self.assertEqual(cursor["event_id"], 1)
                self.assertNotIn("private-document", str(self.send.call_args))

    def test_migrated_null_rule_uses_exact_old_message(self):
        self.legacy(OLD_MAJOR)
        self.log()
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Major intrusion alert")])

    def test_similar_text_is_not_a_major_trap(self):
        self.legacy(OLD_MAJOR + " example")
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Possible threat")])

    def test_explicit_id_wins_over_text(self):
        log = self.log()
        log.emit("match", "document", OLD_MAJOR, rule_id="file.example")
        notify.tick()
        log.emit("match", "document", "Updated wording", rule_id="deception.major")
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Possible threat"), (True, "Major intrusion alert")])

    def test_approved_review_across_sessions_and_unverified_snapshot(self):
        log = self.log()
        reason = "Document name with a second, executable extension"
        log.emit("review", "document", reason, "a"*64)
        ident, decision = log.recent(with_ids=True)[0][-2:]
        log.decide(ident, decision["review_token"], True)
        notify.tick()
        self.send.assert_not_called()
        self.assertEqual(notify.load(notify.CURSOR)["event_id"], ident)
        # A separate session lacking verification cannot rely on the approval.
        notify.findings({}, verified=False)
        self.assertEqual(self.messages(), [(False, "New security activity")])
        self.send.reset_mock()
        decision = log.recent(with_ids=True, safe_only=True)[0][-1]
        log.decide(ident, decision["review_token"], False)
        log.close()
        log = self.log()
        # Use a new version. Identical findings are coalesced for a day by the writer.
        log.emit("review", "document", reason, "b"*64)
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(False, "New security activity")])

    def test_failed_send_and_concurrent_new_finding(self):
        log = self.log()
        log.emit("review", "document", "Private advisory")
        self.send.return_value = False
        notify.tick()
        self.assertFalse(notify.load(notify.CURSOR).get("event_id"))

        def deliver(*args):
            log.emit("match", "second", "Private match")
            return True

        with patch.object(self.send, "side_effect", deliver):
            notify.tick()
        self.assertEqual(notify.load(notify.CURSOR)["event_id"], 1)
        self.send.return_value = True
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(False, "New security activity")] * 2 + [(True, "Possible threat")])
        self.assertEqual(notify.load(notify.CURSOR)["event_id"], 2)
        self.assertNotIn("Private", str(self.send.call_args_list))

    def test_missing_history_warns_once_then_recovers(self):
        notify.tick()
        notify.tick()
        self.assertFalse(self.history.exists())
        self.assertEqual(self.messages(), [(True, "Detection history unavailable")])
        self.log().emit("match", "document", "Synthetic match")
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages()[1:], [(True, "Possible threat")])
        self.assertNotIn("unreadable", notify.load(notify.CURSOR))


class IndependentWarnings(Relay):
    def test_returning_guard_does_not_repeat_an_earlier_incident(self):
        self.log()
        self.health["last_incident"] = {"time": NOW-40}
        notify.tick()
        with patch.object(notify.guard, "health", return_value={}):
            notify.tick()
        notify.tick()
        notify.tick()
        self.health["last_incident"] = {"time": NOW-1}
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Earlier protection failure"),
                                           (True, "Protection or integrity check failed"),
                                           (True, "Earlier protection failure")])
        self.assertEqual(notify.load(notify.CURSOR)["incident"], NOW-1)

    def test_checkpoint_grace_defers_only_that_alarm(self):
        self.status.update(started=NOW-24, audit={"valid": False, "issue": "checkpoint_unavailable"})
        self.health.update(unit_checks_pending=True, last_incident={"time": NOW-10},
                           platform={"last_critical": {"time": NOW-7}}, last_sensitive_change=NOW-4)
        cursor = {}
        notify.alarms(cursor, self.health, self.status, NOW)
        notify.alarms(cursor, self.health, self.status, NOW)
        self.assertEqual(self.messages(), [(True, "Earlier protection failure"),
                                           (True, "Review system integrity"),
                                           (True, "Sensitive system configuration changed")])
        self.voice.assert_not_called()
        self.assertEqual(notify.issues(self.health, self.status, NOW), "Activity verification failed")
        notify.alarms(cursor, self.health, self.status, NOW+1)
        self.assertEqual(self.messages()[3:], [(True, "Activity verification failed")])

    def test_partial_reports_cannot_rewind_separate_warning_timestamps(self):
        cursor = dict(platform_event=NOW-3, change=NOW-5)
        self.health.update(platform={"last_critical": {"time": NOW-10}, "last_event": {"time": NOW-3}},
                           last_sensitive_change=NOW-20, last_change=NOW-5)
        notify.alarms(cursor, self.health, self.status, NOW)
        notify.alarms(cursor, self.health, self.status, NOW)
        self.assertEqual(self.messages(), [(True, "Review system integrity"),
                                           (True, "Sensitive system configuration changed")])
        self.assertEqual(cursor["platform_event"], NOW-3)
        self.assertEqual(cursor["change"], NOW-5)


class Persistence(Relay):
    def test_interrupted_publication_retries_without_leaking_cursor(self):
        log = self.log()
        log.emit("review", "first", "Fixture review")
        notify.tick()
        before = notify.CURSOR.read_bytes()
        log.emit("match", "second", "Fixture match")
        names = set(self.state.iterdir())
        with patch.object(notify.os, "replace", side_effect=OSError("publication interrupted")):
            with self.assertRaises(OSError):
                notify.tick()
        self.assertEqual(notify.CURSOR.read_bytes(), before)
        self.assertEqual(set(self.state.iterdir()), names)
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(False, "New security activity")] + [(True, "Possible threat")] * 2)
        self.assertEqual(notify.load(notify.CURSOR)["event_id"], 2)
        self.assertEqual(notify.CURSOR.stat().st_mode & 0o777, 0o600)
