#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent desktop relay with private histories and no real notifications or actions."""
from contextlib import closing, ExitStack
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import deception
import events
import notify
import scanner
import trap_alerts

NOW = 2_000_000_000
OLD_MAJOR = next(reason for reason, rule in deception.SIGNALS.items()
                 if rule == "deception.major" and reason != deception.MAJOR_ALERT)


class RelayImports(unittest.TestCase):
    def test_compatibility_exports_preserve_historical_and_current_signals(self):
        self.assertIs(deception.SIGNALS, trap_alerts.SIGNALS)
        for message in (OLD_MAJOR, deception.MAJOR_ALERT):
            self.assertEqual(trap_alerts.SIGNALS[message], "deception.major")

    def test_major_notice_needs_no_monitor_or_history_modules(self):
        code = """
import sys
sys.path.insert(0, sys.argv[1])
import _paths
import notify
print(notify.notice_body("Major intrusion alert"))
unexpected = {"scanner", "deception", "events", "decisions", "response"} & sys.modules.keys()
if unexpected:
    raise RuntimeError(sorted(unexpected))
"""
        result = subprocess.check_output([sys.executable, "-IBS", "-c", code,
                                          str(Path(__file__).resolve().parents[1])], text=True)
        self.assertEqual(result.strip(), deception.MAJOR_NOTICE)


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
                             MANAGED=False, ON_DEMAND=False, job=None, job_history=None,
                             warm_relay=notify.WarmRelay()))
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


class Histories(Relay):
    def replace(self, log):
        log.close()
        self.history.rename(self.state / "previous.sqlite")
        return self.log()

    def test_collector_restart_keeps_progress_and_catches_new_activity(self):
        first = self.log()
        first.emit("match", "first", "Fixture match")
        notify.tick()
        first.close()
        same = self.log()
        with patch.object(notify.os, "replace", side_effect=AssertionError("idle cursor rewrite")):
            notify.tick()
        same.emit("review", "second", "Fixture review")
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Possible threat"), (False, "New security activity")])

    def replacement(self, before, after):
        first = self.log()
        self.health["last_incident"] = {"time": NOW-50}
        for i in range(before):
            first.emit("review", str(i), "Fixture review")
        notify.tick()
        second = self.replace(first)
        second.emit("match", "new", "Fixture match")
        for i in range(after-1):
            second.emit("review", str(i), "Fixture review")
        self.send.reset_mock()
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Possible threat")])
        cursor = notify.load(notify.CURSOR)
        self.assertEqual(cursor["event_id"], after)
        self.assertEqual(cursor["incident"], NOW-50)

    def test_reused_ids_after_recovery(self):
        self.replacement(1, 1)

    def test_shorter_history_after_recovery(self):
        self.replacement(3, 1)

    def test_longer_history_after_recovery_includes_low_ids(self):
        self.replacement(2, 3)

    def test_legacy_cursor_is_migrated_once_without_repeating_a_response(self):
        log = self.log()
        log.emit("review", "first", "Private review")
        log.emit("match", "second", "Private match")
        events.save("relay.json", dict(event_id=2, response_id=2))
        events.save("status.json", dict(self.status, request_id=2, protections={"auto_quarantine": True}))
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages(), [(True, "Possible threat")])
        self.assertIn("retained", self.send.call_args.args[2].lower())
        cursor = notify.load(notify.CURSOR)
        self.assertEqual((cursor["event_id"], cursor["response_id"]), (2, 2))

    def test_changed_identity_during_read_does_not_acknowledge(self):
        self.log().emit("match", "document", "Fixture match")
        identity = notify.history_identity()
        with patch.object(notify, "history_identity", side_effect=[identity, [0, 0]]):
            notify.tick()
        self.assertEqual(self.messages(), [(True, "Detection history unavailable")])
        self.assertNotIn("event_id", notify.load(notify.CURSOR))
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages()[1:], [(True, "Possible threat")])

    def test_failed_replacement_delivery_does_not_mix_histories(self):
        first = self.log()
        first.emit("review", "document", "Fixture review")
        notify.tick()
        original = notify.load(notify.CURSOR)
        second = self.replace(first)
        second.emit("match", "new", "Fixture match")
        self.send.return_value = False
        notify.tick()
        self.assertEqual(notify.load(notify.CURSOR), original)
        self.send.return_value = True
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages()[1:], [(True, "Possible threat")] * 2)

    def test_private_state_required_again_after_open(self):
        log = self.log()
        log.emit("review", "document", "Fixture review")
        notify.tick()
        log.emit("match", "document", "Fixture match")
        # Keep the outer temporary home private for the entire test.
        self.state.chmod(0o755)
        try:
            notify.tick()
            self.assertEqual(notify.load(notify.CURSOR)["event_id"], 1)
        finally:
            self.state.chmod(0o700)
        notify.tick()
        self.assertEqual(self.messages()[1:], [(True, "Detection history unavailable"), (True, "Possible threat")])


class SimulatedResponses(Relay):
    """Only a synthetic queue marker and mocked workers. No response code executes."""
    def setUp(self):
        super().setUp()
        self.status["protections"] = {"auto_quarantine": True}
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(notify.guard, "verify", return_value={"ok": True}))
        self.launch = self.stack.enter_context(patch.object(notify, "launch"))
        self.launch.return_value.poll.return_value = None

    def queue(self, log, claimed=0):
        log.emit("match", "document", "Synthetic match")
        with log.db:
            log.db.execute("CREATE TABLE responses(event_id INTEGER PRIMARY KEY, created INTEGER, claimed INTEGER)")
            log.db.execute("INSERT INTO responses VALUES(1,?,?)", (NOW, claimed))
        events.save("status.json", dict(self.status, request_id=1))

    def first_session(self):
        log = self.log()
        self.queue(log)
        notify.tick()
        self.launch.assert_called_once_with()
        notify.job = None  # A new relay session has no in-memory job handle.
        self.launch.reset_mock()
        notify.tick()
        self.launch.assert_not_called()
        log.close()
        self.history.rename(self.state / "first.sqlite")

    def test_reused_request_needs_current_opt_in_and_readiness(self):
        self.first_session()
        self.status["protections"]["auto_quarantine"] = False
        self.queue(self.log())
        notify.tick()
        self.launch.assert_not_called()
        self.status["protections"]["auto_quarantine"] = True
        events.save("status.json", dict(self.status, request_id=1))
        self.health["unit_checks_pending"] = True
        notify.tick()
        self.launch.assert_not_called()
        self.health["unit_checks_pending"] = False
        notify.tick()
        self.launch.assert_called_once_with()
        self.assertEqual(notify.load(notify.CURSOR)["response_id"], 1)

    def test_missing_or_claimed_request_never_reconsiders_a_reused_number(self):
        self.first_session()
        notify.tick()
        second = self.log()
        notify.tick()
        self.queue(second, claimed=1)
        notify.tick()
        notify.tick()
        self.launch.assert_not_called()
        self.assertIn((True, "Possible threat"), self.messages())

    def warm_session(self):
        self.stack.enter_context(patch.object(notify, "MANAGED", True))
        read_fd, writer = os.pipe()
        reader, ack_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, ack_fd)
        os.set_blocking(read_fd, False)
        worker = Mock(stdin=self.stack.enter_context(os.fdopen(writer, "wb", buffering=0)),
                      stdout=self.stack.enter_context(os.fdopen(reader, "rb", buffering=0)))
        worker.poll.return_value = None
        self.launch.side_effect = [worker, self.launch.return_value]
        first = self.log()
        events.save("status.json", self.status)
        notify.tick()
        self.launch.assert_called_once_with(warm=True)
        self.queue(first)
        notify.tick()
        self.assertEqual(os.read(read_fd, 1), b"R")
        return first, worker, ack_fd

    def test_previous_worker_acknowledgement_cannot_consume_new_request(self):
        first, worker, ack_fd = self.warm_session()
        first.close()
        self.history.rename(self.state / "first.sqlite")
        self.queue(self.log())
        os.write(ack_fd, b"1")
        notify.tick()
        self.assertFalse(notify.load(notify.CURSOR).get("response_id"))
        self.assertTrue(worker.stdin.closed)
        self.assertNotIn((False, "Response review finished"), self.messages())
        self.assertIn((False, "Earlier response review finished"), self.messages())
        worker.poll.return_value = 0
        notify.tick()
        self.assertEqual(self.launch.call_count, 2)
        self.launch.assert_called_with()
        self.assertEqual(notify.load(notify.CURSOR)["response_id"], 1)


    def test_no_start_or_creation_without_history_on_first_poll(self):
        events.save("status.json", dict(self.status, request_id=1))
        notify.tick()
        self.launch.assert_not_called()
        self.assertFalse(self.history.exists())
        self.assertIn((True, "Detection history unavailable"), self.messages())
        self.queue(self.log())
        notify.tick()
        self.launch.assert_called_once_with()

    def test_new_request_without_a_queue_or_consent_does_not_launch(self):
        log = self.log()
        events.save("status.json", dict(self.status, request_id=1))
        notify.tick()
        self.launch.assert_not_called()
        self.status["protections"]["auto_quarantine"] = False
        self.queue(log)
        notify.tick()
        self.launch.assert_not_called()
        self.status["protections"]["pause_process"] = True
        events.save("status.json", dict(self.status, request_id=1))
        notify.tick()
        self.launch.assert_called_once_with()

    def test_legacy_cursor_allows_a_newer_queued_request(self):
        log = self.log()
        log.emit("review", "earlier", "Earlier review")
        log.emit("match", "new", "New match")
        with log.db:
            log.db.execute("CREATE TABLE responses(event_id INTEGER PRIMARY KEY, created INTEGER, claimed INTEGER)")
            log.db.execute("INSERT INTO responses VALUES(2,?,0)", (NOW,))
        events.save("relay.json", dict(event_id=1, response_id=1))
        events.save("status.json", dict(self.status, request_id=2))
        notify.tick()
        self.launch.assert_called_once_with()
        self.assertEqual(notify.load(notify.CURSOR)["response_id"], 2)

    def test_missing_history_retires_active_worker_with_delayed_ack(self):
        log, worker, ack_fd = self.warm_session()
        log.close()
        self.history.rename(self.state / "previous.sqlite")
        os.write(ack_fd, b"1")
        notify.tick()
        self.assertTrue(worker.stdin.closed)
        self.assertFalse(notify.load(notify.CURSOR).get("response_id"))
        self.assertIn((True, "Detection history unavailable"), self.messages())
        self.launch.assert_called_once_with(warm=True)

    def test_expired_status_retires_worker_and_waits_for_fresh_request(self):
        _, worker, _ = self.warm_session()
        events.save("status.json", dict(self.status, request_id=1, updated=NOW-45))
        notify.tick()
        self.assertTrue(worker.stdin.closed)
        worker.poll.return_value = 1
        notify.tick()
        self.launch.assert_called_once_with(warm=True)
        self.assertFalse(notify.load(notify.CURSOR).get("response_id"))
        self.assertIn((True, "Scanner heartbeat missing"), self.messages())
        events.save("status.json", dict(self.status, request_id=1))
        notify.tick()
        self.assertEqual(self.launch.call_count, 2)
        self.launch.assert_called_with()

    def test_previous_worker_failure_stays_visible_without_advancing(self):
        log, worker, ack_fd = self.warm_session()
        log.close()
        self.history.rename(self.state / "previous.sqlite")
        self.queue(self.log())
        os.write(ack_fd, b"0")
        notify.tick()
        self.assertTrue(worker.stdin.closed)
        self.assertFalse(notify.load(notify.CURSOR).get("response_id"))
        self.assertIn((True, "Earlier automatic response incomplete"), self.messages())
        self.assertNotIn((True, "Automatic response incomplete"), self.messages())

    def test_cold_completion_after_history_change_is_labeled_earlier(self):
        first = self.log()
        self.queue(first)
        notify.tick()
        first.close()
        self.history.rename(self.state / "previous.sqlite")
        self.log()
        events.save("status.json", self.status)
        self.launch.return_value.returncode = self.launch.return_value.poll.return_value = 0
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages().count((False, "Earlier response review finished")), 1)
        self.assertNotIn((False, "Response review finished"), self.messages())
        self.launch.assert_called_once_with()

    def test_cold_completion_for_unchanged_history_retains_normal_label(self):
        self.queue(self.log())
        notify.tick()
        self.launch.return_value.returncode = self.launch.return_value.poll.return_value = 0
        notify.tick()
        notify.tick()
        self.assertEqual(self.messages().count((False, "Response review finished")), 1)
        self.assertNotIn((False, "Earlier response review finished"), self.messages())
        self.launch.assert_called_once_with()


class CategoryModel(unittest.TestCase):
    def test_every_subset_across_legacy_and_current_tables(self):
        # Keep an independent oracle for the SQL projection. A NULL rule
        # permits an exact legacy label, while an explicit rule takes precedence.
        records = [
            ("limit", None, "Limit"),
            ("change", "fixture.change", "Change"),
            ("error", None, "Error"),
            ("review", "fixture.advisory", "Advisory"),
            ("match", "fixture.match", "Match"),
            ("match", "deception.major", "Updated wording"),
            ("match", None, OLD_MAJOR),
            ("match", "future.fixture", OLD_MAJOR),
            ("match", None, OLD_MAJOR + " sample"),
            ("match", None, deception.MAJOR_ALERT),
        ]
        for rule, key, approvals in ((False, False, False), (False, True, True),
                                     (True, True, False), (True, True, True)):
            with closing(sqlite3.connect(":memory:")) as db:
                columns = ["id INTEGER PRIMARY KEY", "level TEXT", "reason TEXT"]
                if rule:
                    columns.append("rule_id TEXT")
                if key:
                    columns.append("safety_key TEXT")
                db.execute("CREATE TABLE events(" + ",".join(columns) + ")")
                if approvals:
                    db.execute("CREATE TABLE approvals(key TEXT PRIMARY KEY, event_id INTEGER UNIQUE)")
                    db.executemany("INSERT INTO approvals VALUES(?,?)", ((str(i), i) for i in range(2, 11, 2)))
                insert = "INSERT INTO events VALUES(" + ",".join("?" for _ in columns) + ")"
                for mask in range(1 << len(records)):
                    db.execute("DELETE FROM events")
                    batch = []
                    for i, (level, ident, reason) in enumerate(records, 1):
                        if not mask & (1 << (i-1)):
                            continue
                        row = [i, level, reason]
                        if rule:
                            row.append(ident)
                        if key:
                            row.append(str(i))
                        db.execute(insert, row)
                        if level != "limit":
                            major = ident == "deception.major" if rule and ident else (
                                level == "match" and reason in (OLD_MAJOR, deception.MAJOR_ALERT))
                            category = level if level in ("match", "review") else "other"
                            batch.append((i, "major" if major else category))
                    for after in (0, 5):
                        for verified in (False, True):
                            expected = {kind for i, kind in batch if i > after
                                        and not (verified and approvals and i % 2 == 0)}
                            self.assertEqual(notify.finding_categories(db, after, verified), expected,
                                             (rule, key, approvals, mask, after, verified))


if __name__ == "__main__":
    unittest.main()
